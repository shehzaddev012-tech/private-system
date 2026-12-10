//! Host device registry: enrolment tokens, enrolment, listing, policy, revocation,
//! session requests.

use std::time::Duration;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use harbor_proto::{
    api::{
        ApiErrorBody, ConnectCodeResponse, CreateEnrollmentTokenRequest, DeviceDto, DeviceStatus,
        EnrollRequest, EnrollResponse, EnrollmentTokenResponse, GrantObject, GrantSubject,
        ListDevicesQuery, RedeemConnectCodeRequest, RedeemConnectCodeResponse,
        RequestSessionResponse, Severity, UpdateDeviceRequest, UserRole,
    },
    ws::DeviceServerMessage,
};
use uuid::Uuid;

use crate::{
    audit::{self, Entry, SecurityEvent},
    auth::{extract::ReqCtx, Admin, AuthUser},
    authz, db,
    error::{ApiError, ApiResult},
    state::AppState,
    store::RateLimit,
    ws,
};

/// Create a one-time enrolment token.
#[utoipa::path(post, path = "/devices/enrollment-tokens", tag = "devices", request_body = CreateEnrollmentTokenRequest, security(("bearer" = [])),
    responses((status = 201, body = EnrollmentTokenResponse)))]
pub async fn create_enrollment_token(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Json(req): Json<CreateEnrollmentTokenRequest>,
) -> ApiResult<(StatusCode, Json<EnrollmentTokenResponse>)> {
    let ttl = req
        .ttl_secs
        .map(std::time::Duration::from_secs)
        .unwrap_or(state.config.enrollment_token_default_ttl);
    if ttl.as_secs() < 60 || ttl > state.config.enrollment_token_max_ttl {
        return Err(ApiError::validation(format!(
            "ttl_secs must be between 60 and {}",
            state.config.enrollment_token_max_ttl.as_secs()
        )));
    }
    let mut tx = state.db.begin().await?;
    if let Some(g) = req.group_id {
        db::groups::find(&mut *tx, g)
            .await?
            .ok_or_else(|| ApiError::validation("group does not exist"))?;
    }
    let (id, token, expires_at) = db::enrollment::create(
        &mut *tx,
        admin.user.id,
        req.name_hint.as_deref(),
        req.group_id,
        time::Duration::try_from(ttl).map_err(ApiError::internal)?,
    )
    .await?;
    audit::record(&mut *tx, Entry::user(admin.user.id, "enrollment_token.create").target("enrollment_token", id).ip(ctx.ip).request_id(ctx.request_id)
        .data(serde_json::json!({ "name_hint": req.name_hint, "group_id": req.group_id, "expires_at": expires_at }))).await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(EnrollmentTokenResponse {
            id,
            token,
            expires_at,
        }),
    ))
}

/// Enrol a host. Unauthenticated; gated by the one-time token.
#[utoipa::path(post, path = "/devices/enroll", tag = "devices", request_body = EnrollRequest,
    responses((status = 201, body = EnrollResponse), (status = 401, body = ApiErrorBody), (status = 409, body = ApiErrorBody)))]
pub async fn enroll(
    State(state): State<AppState>,
    ctx: ReqCtx,
    Json(req): Json<EnrollRequest>,
) -> ApiResult<(StatusCode, Json<EnrollResponse>)> {
    let rl = RateLimit::new(state.store.as_ref());
    let ip = ctx
        .ip
        .map(|i| i.to_string())
        .unwrap_or_else(|| "unknown".into());
    if !rl
        .allow("enroll_ip", &ip, 5, std::time::Duration::from_secs(60))
        .await
    {
        return Err(ApiError::rate_limited());
    }
    if req.agent_version.len() > 64 {
        return Err(ApiError::validation("agent_version too long"));
    }
    let mut tx = state.db.begin().await?;
    let Some(enrol) = db::enrollment::consume(&mut *tx, req.token.trim()).await? else {
        audit::security(
            &state.db,
            SecurityEvent::new(Severity::Warning, "enroll.bad_token").ip(ctx.ip),
        )
        .await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "enrollment_token_invalid",
            "enrolment token is invalid, used or expired",
        ));
    };
    let fingerprint = harbor_crypto::fingerprint(&req.keys);
    let name = enrol
        .name_hint
        .clone()
        .filter(|n| !n.trim().is_empty())
        .or_else(|| {
            req.hw_info
                .get("hostname")
                .and_then(|h| h.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| format!("device-{}", &fingerprint[..9]));
    let device = db::devices::create(
        &mut *tx,
        &name,
        enrol.group_id,
        &req.keys,
        &fingerprint,
        &req.hw_info,
        &req.agent_version,
        Some(enrol.created_by),
    )
    .await?;
    db::enrollment::link_device(&mut *tx, enrol.id, device.id).await?;
    audit::record(&mut *tx, Entry::device(device.id, "device.enroll").target("device", device.id).ip(ctx.ip).request_id(ctx.request_id)
        .data(serde_json::json!({ "name": device.name, "fingerprint": fingerprint, "enrollment_token": enrol.id, "token_created_by": enrol.created_by }))).await?;
    tx.commit().await?;
    tracing::info!(device = %device.id, %fingerprint, "device enrolled");
    Ok((
        StatusCode::CREATED,
        Json(EnrollResponse {
            device_id: device.id,
            fingerprint,
            control_keys: state.keys.control_keys(),
            policy: device.policy(),
            ws_url: state.config.device_ws_url(),
        }),
    ))
}

/// Devices visible to the caller: all for admins and auditors, granted ones for developers.
#[utoipa::path(get, path = "/devices", tag = "devices", params(ListDevicesQuery), security(("bearer" = [])), responses((status = 200, body = Vec<DeviceDto>)))]
pub async fn list(
    State(state): State<AppState>,
    user: AuthUser,
    Query(q): Query<ListDevicesQuery>,
) -> ApiResult<Json<Vec<DeviceDto>>> {
    let status = q.status.unwrap_or(DeviceStatus::Enrolled);
    if status == DeviceStatus::Revoked && user.role() == UserRole::Developer {
        return Err(ApiError::forbidden());
    }
    let rows = db::devices::list(&state.db, q.group_id, status).await?;
    let access = authz::access_map(&state.db, &user.user, &rows).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let a = access.get(&row.id).copied().unwrap_or(authz::Access::NONE);
        let visible = match user.role() {
            UserRole::Admin | UserRole::Auditor => true,
            UserRole::Developer => a.can_view(),
        };
        if !visible {
            continue;
        }
        let online = ws::device::is_online(&state, row.id).await;
        if q.online.is_some_and(|want| want != online) {
            continue;
        }
        out.push(row.into_dto(online, a.features, a.may_control));
    }
    Ok(Json(out))
}

/// One device.
#[utoipa::path(get, path = "/devices/{id}", tag = "devices", params(("id" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = DeviceDto), (status = 404, body = ApiErrorBody)))]
pub async fn get(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<DeviceDto>> {
    let row = db::devices::find(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("device"))?;
    let a = authz::access_for(&state.db, &user.user, &row).await?;
    if user.role() == UserRole::Developer && !a.can_view() {
        return Err(ApiError::not_found("device"));
    }
    let online = ws::device::is_online(&state, row.id).await;
    Ok(Json(row.into_dto(online, a.features, a.may_control)))
}

/// How long an unredeemed connect code stays valid.
const CONNECT_CODE_TTL: time::Duration = time::Duration::minutes(10);
/// How long the access a redeemed code grants lasts, from redemption.
const CONNECT_CODE_GRANT_TTL: time::Duration = time::Duration::hours(8);

/// Create a code that delegates the caller's own access to this device to whoever
/// redeems it: "give remote access to someone else" without them needing a grant,
/// a team membership, or even an account on this device yet. Delegates at most what
/// the caller already has -- a view-only caller can only hand out view-only codes.
#[utoipa::path(post, path = "/devices/{id}/connect-codes", tag = "devices", params(("id" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 201, body = ConnectCodeResponse), (status = 404, body = ApiErrorBody)))]
pub async fn create_connect_code(
    State(state): State<AppState>,
    user: AuthUser,
    ctx: ReqCtx,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<ConnectCodeResponse>)> {
    let row = db::devices::find(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("device"))?;
    let a = authz::access_for(&state.db, &user.user, &row).await?;
    if !a.can_view() {
        return Err(ApiError::not_found("device"));
    }
    let (code, expires_at) = db::connect_codes::create(
        &state.db,
        row.id,
        a.features,
        a.may_control,
        user.user.id,
        CONNECT_CODE_TTL,
    )
    .await?;
    audit::record(
        &state.db,
        Entry::user(user.user.id, "connect_code.created")
            .target("device", row.id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(ConnectCodeResponse { code, expires_at }),
    ))
}

/// Redeem a connect code: grants the redeeming account the code's access to its
/// device for a while, so an ordinary `POST /devices/{id}/sessions` works right away.
#[utoipa::path(post, path = "/connect-codes/redeem", tag = "devices", request_body = RedeemConnectCodeRequest, security(("bearer" = [])),
    responses((status = 200, body = RedeemConnectCodeResponse), (status = 404, body = ApiErrorBody)))]
pub async fn redeem_connect_code(
    State(state): State<AppState>,
    user: AuthUser,
    ctx: ReqCtx,
    Json(req): Json<RedeemConnectCodeRequest>,
) -> ApiResult<Json<RedeemConnectCodeResponse>> {
    let row = db::connect_codes::redeem(&state.db, &req.code, user.user.id)
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "connect_code_invalid",
                "this code is wrong, already used, or has expired",
            )
        })?;
    let device = db::devices::find(&state.db, row.device_id)
        .await?
        .ok_or_else(|| ApiError::not_found("device"))?;
    db::grants::create(
        &state.db,
        GrantSubject::User {
            user_id: user.user.id,
        },
        GrantObject::Device {
            device_id: row.device_id,
        },
        row.features(),
        row.may_control,
        Some(time::OffsetDateTime::now_utc() + CONNECT_CODE_GRANT_TTL),
        row.created_by,
        "redeemed connect code",
    )
    .await?;
    audit::record(
        &state.db,
        Entry::user(user.user.id, "connect_code.redeemed")
            .target("device", row.device_id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;
    Ok(Json(RedeemConnectCodeResponse {
        device_id: row.device_id,
        device_name: device.name,
    }))
}

/// How long a session request waits for the host to answer before giving up.
const SESSION_ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

/// Ask to connect to a device. Pushes a consent prompt to the host over its device
/// channel and waits for the answer: accepted gives back the device's current hub ID
/// and password (an existing viewer can connect with those exactly as if it had been
/// typed in by hand); declined, offline or no answer in time are all errors.
#[utoipa::path(post, path = "/devices/{id}/sessions", tag = "devices", params(("id" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = RequestSessionResponse), (status = 404, body = ApiErrorBody), (status = 409, body = ApiErrorBody)))]
pub async fn request_session(
    State(state): State<AppState>,
    user: AuthUser,
    ctx: ReqCtx,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<RequestSessionResponse>> {
    let row = db::devices::find(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("device"))?;
    let a = authz::access_for(&state.db, &user.user, &row).await?;
    if !a.can_view() {
        return Err(ApiError::not_found("device"));
    }
    if !ws::device::is_online(&state, row.id).await {
        return Err(ApiError::conflict(
            "device_offline",
            "the device is not connected right now",
        ));
    }

    let session_id = db::sessions::create(&state.db, row.id, user.user.id).await?;
    let rx = state.pending_sessions.wait_for(session_id);
    let pushed = state.devices.send(
        row.id,
        DeviceServerMessage::SessionRequest {
            session_id,
            requested_by: user.user.display_name.clone(),
        },
    );
    if !pushed {
        state.pending_sessions.cancel(session_id);
        db::sessions::mark_ended(&state.db, session_id, "offline").await?;
        return Err(ApiError::conflict(
            "device_offline",
            "the device is not connected right now",
        ));
    }
    audit::record(
        &state.db,
        Entry::user(user.user.id, "session.requested")
            .target("session", session_id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;

    let outcome = match tokio::time::timeout(SESSION_ANSWER_TIMEOUT, rx).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(_)) => {
            db::sessions::mark_ended(&state.db, session_id, "disconnected").await?;
            return Err(ApiError::conflict(
                "no_answer",
                "the connection to the device was lost before it answered",
            ));
        }
        Err(_) => {
            state.pending_sessions.cancel(session_id);
            db::sessions::mark_ended(&state.db, session_id, "timeout").await?;
            return Err(ApiError::conflict(
                "no_answer",
                "the device did not answer in time",
            ));
        }
    };

    if outcome.accept {
        db::sessions::mark_active(&state.db, session_id).await?;
    } else {
        db::sessions::mark_ended(&state.db, session_id, "declined").await?;
    }
    Ok(Json(RequestSessionResponse {
        accepted: outcome.accept,
        hub_id: outcome.hub_id,
        hub_password: outcome.hub_password,
    }))
}

/// Rename, regroup or set policy. Policy changes are pushed to a connected host immediately.
#[utoipa::path(patch, path = "/devices/{id}", tag = "devices", params(("id" = Uuid, Path)), request_body = UpdateDeviceRequest, security(("bearer" = [])),
    responses((status = 200, body = DeviceDto), (status = 404, body = ApiErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateDeviceRequest>,
) -> ApiResult<Json<DeviceDto>> {
    if let Some(n) = &req.name {
        if n.trim().is_empty() || n.len() > 128 {
            return Err(ApiError::validation("name must be 1-128 characters"));
        }
    }
    if let Some(p) = &req.policy {
        p.validate().map_err(ApiError::validation)?;
    }
    let mut tx = state.db.begin().await?;
    if let Some(g) = req.group_id {
        db::groups::find(&mut *tx, g)
            .await?
            .ok_or_else(|| ApiError::validation("group does not exist"))?;
    }
    let mut row = db::devices::update_meta(
        &mut *tx,
        id,
        req.name.as_deref(),
        req.group_id,
        req.clear_group,
    )
    .await?
    .ok_or_else(|| ApiError::not_found("device"))?;
    if let Some(p) = &req.policy {
        row = db::devices::update_policy(&mut *tx, id, p)
            .await?
            .ok_or_else(|| ApiError::not_found("device"))?;
    }
    audit::record(&mut *tx, Entry::user(admin.user.id, "device.update").target("device", id).ip(ctx.ip).request_id(ctx.request_id)
        .data(serde_json::json!({ "name": req.name, "group_id": req.group_id, "clear_group": req.clear_group, "policy": req.policy }))).await?;
    tx.commit().await?;
    if req.policy.is_some() {
        state.devices.send(
            id,
            DeviceServerMessage::PolicyUpdate {
                policy: row.policy(),
            },
        );
    }
    let online = ws::device::is_online(&state, row.id).await;
    let a = authz::access_for(&state.db, &admin.user, &row).await?;
    Ok(Json(row.into_dto(online, a.features, a.may_control)))
}

/// Revoke a device. A connected host is told to wipe its credentials and disconnect.
#[utoipa::path(delete, path = "/devices/{id}", tag = "devices", params(("id" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 204), (status = 404, body = ApiErrorBody)))]
pub async fn revoke(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    if !db::devices::revoke(&mut *tx, id, admin.user.id).await? {
        return Err(ApiError::not_found("device"));
    }
    audit::record(
        &mut *tx,
        Entry::user(admin.user.id, "device.revoke")
            .target("device", id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;
    tx.commit().await?;
    state.devices.send(
        id,
        DeviceServerMessage::Revoked {
            reason: "revoked by administrator".into(),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}
