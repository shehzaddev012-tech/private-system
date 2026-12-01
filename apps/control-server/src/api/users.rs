//! Account administration.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use harbor_proto::api::{
    ApiErrorBody, ClientDeviceDto, CreateUserRequest, InviteResponse, Page, PageQuery,
    UpdateUserRequest, UserDto, UserRole, UserStatus,
};
use uuid::Uuid;

use crate::{
    audit::{self, Entry},
    auth::{extract::ReqCtx, Admin},
    db::{self, Paging},
    error::{ApiError, ApiResult},
    state::AppState,
};

const INVITE_HOURS: i64 = 72;

fn validate_email(email: &str) -> ApiResult<()> {
    let e = email.trim();
    let ok = e.len() <= 254
        && e.contains('@')
        && !e.starts_with('@')
        && !e.ends_with('@')
        && !e.contains(char::is_whitespace);
    if ok {
        Ok(())
    } else {
        Err(ApiError::validation("invalid email address"))
    }
}

/// List accounts.
#[utoipa::path(get, path = "/users", tag = "users", params(PageQuery), security(("bearer" = [])), responses((status = 200, body = Page<UserDto>)))]
pub async fn list(
    State(state): State<AppState>,
    _admin: Admin,
    Query(q): Query<PageQuery>,
) -> ApiResult<Json<Page<UserDto>>> {
    let paging = Paging::from_query(&q).map_err(ApiError::validation)?;
    let rows = db::users::list(&state.db, paging).await?;
    let (items, next_cursor) = paging.finish(rows, |r| r.id);
    Ok(Json(Page {
        items: items.into_iter().map(|r| r.into_dto()).collect(),
        next_cursor,
    }))
}

/// Create an account and its one-time invite.
#[utoipa::path(post, path = "/users", tag = "users", request_body = CreateUserRequest, security(("bearer" = [])),
    responses((status = 201, body = InviteResponse), (status = 409, body = ApiErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Json(req): Json<CreateUserRequest>,
) -> ApiResult<(StatusCode, Json<InviteResponse>)> {
    validate_email(&req.email)?;
    if req.display_name.trim().is_empty() || req.display_name.len() > 128 {
        return Err(ApiError::validation(
            "display_name must be 1-128 characters",
        ));
    }
    let mut tx = state.db.begin().await?;
    let user = db::users::create(&mut *tx, &req.email, &req.display_name, req.role).await?;
    let (invite_token, invite_expires_at) = db::invites::create(
        &mut *tx,
        user.id,
        admin.user.id,
        time::Duration::hours(INVITE_HOURS),
    )
    .await?;
    audit::record(
        &mut *tx,
        Entry::user(admin.user.id, "user.create")
            .target("user", user.id)
            .ip(ctx.ip)
            .request_id(ctx.request_id)
            .data(serde_json::json!({ "email": user.email, "role": req.role })),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(InviteResponse {
            user: user.into_dto(),
            invite_token,
            invite_expires_at,
        }),
    ))
}

/// Fetch one account.
#[utoipa::path(get, path = "/users/{id}", tag = "users", params(("id" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = UserDto), (status = 404, body = ApiErrorBody)))]
pub async fn get(
    State(state): State<AppState>,
    _admin: Admin,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<UserDto>> {
    let user = db::users::find(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    Ok(Json(user.into_dto()))
}

/// Change display name, role or status. Disabling revokes every refresh token.
#[utoipa::path(patch, path = "/users/{id}", tag = "users", params(("id" = Uuid, Path)), request_body = UpdateUserRequest, security(("bearer" = [])),
    responses((status = 200, body = UserDto), (status = 404, body = ApiErrorBody), (status = 409, body = ApiErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateUserRequest>,
) -> ApiResult<Json<UserDto>> {
    if let Some(n) = &req.display_name {
        if n.trim().is_empty() || n.len() > 128 {
            return Err(ApiError::validation(
                "display_name must be 1-128 characters",
            ));
        }
    }
    if matches!(req.status, Some(UserStatus::PendingInvite)) {
        return Err(ApiError::validation(
            "status can only be set to active or disabled",
        ));
    }
    let mut tx = state.db.begin().await?;
    let current = db::users::find(&mut *tx, id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    let demoting_or_disabling_admin = current.role() == UserRole::Admin
        && (req.role.is_some_and(|r| r != UserRole::Admin)
            || req.status == Some(UserStatus::Disabled));
    if demoting_or_disabling_admin {
        if current.id == admin.user.id {
            return Err(ApiError::conflict(
                "self_demotion",
                "you cannot remove your own administrator access",
            ));
        }
        if db::users::count_active_admins(&mut *tx).await? <= 1 {
            return Err(ApiError::conflict(
                "last_admin",
                "there must remain at least one active administrator",
            ));
        }
    }
    db::users::update(&mut *tx, id, req.display_name.as_deref(), req.role).await?;
    if let Some(status) = req.status {
        if current.status() == UserStatus::PendingInvite && status == UserStatus::Active {
            return Err(ApiError::conflict(
                "pending_invite",
                "the user must accept their invite to become active",
            ));
        }
        db::users::set_status(&mut *tx, id, status, Some(admin.user.id)).await?;
        if status == UserStatus::Disabled {
            db::refresh_tokens::revoke_for_user(&mut *tx, id).await?;
            db::invites::void_for_user(&mut *tx, id).await?;
        }
    }
    let updated = db::users::find(&mut *tx, id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    audit::record(&mut *tx, Entry::user(admin.user.id, "user.update").target("user", id).ip(ctx.ip).request_id(ctx.request_id)
        .data(serde_json::json!({ "display_name": req.display_name, "role": req.role, "status": req.status }))).await?;
    tx.commit().await?;
    Ok(Json(updated.into_dto()))
}

/// Issue a fresh invite (voids earlier ones). Only for accounts that have not accepted yet.
#[utoipa::path(post, path = "/users/{id}/invite", tag = "users", params(("id" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 201, body = InviteResponse), (status = 409, body = ApiErrorBody)))]
pub async fn reissue_invite(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<InviteResponse>)> {
    let mut tx = state.db.begin().await?;
    let user = db::users::find(&mut *tx, id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    if user.status() != UserStatus::PendingInvite {
        return Err(ApiError::conflict(
            "not_pending",
            "this account has already been activated",
        ));
    }
    db::invites::void_for_user(&mut *tx, id).await?;
    let (invite_token, invite_expires_at) = db::invites::create(
        &mut *tx,
        id,
        admin.user.id,
        time::Duration::hours(INVITE_HOURS),
    )
    .await?;
    audit::record(
        &mut *tx,
        Entry::user(admin.user.id, "user.invite_reissue")
            .target("user", id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(InviteResponse {
            user: user.into_dto(),
            invite_token,
            invite_expires_at,
        }),
    ))
}

/// Clear a user's authenticator so they enrol a new one at next login. Break-glass for lost phones.
#[utoipa::path(post, path = "/users/{id}/reset-totp", tag = "users", params(("id" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 204), (status = 404, body = ApiErrorBody)))]
pub async fn reset_totp(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    db::users::find(&mut *tx, id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    db::users::clear_totp(&mut *tx, id).await?;
    db::refresh_tokens::revoke_for_user(&mut *tx, id).await?;
    audit::record(
        &mut *tx,
        Entry::user(admin.user.id, "user.totp_reset")
            .target("user", id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;
    audit::security(
        &mut *tx,
        audit::SecurityEvent::new(harbor_proto::api::Severity::Warning, "admin.totp_reset")
            .user(Some(id))
            .ip(ctx.ip)
            .data(serde_json::json!({ "by": admin.user.id })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A user's registered client machines.
#[utoipa::path(get, path = "/users/{id}/client-devices", tag = "users", params(("id" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 200, body = Vec<ClientDeviceDto>)))]
pub async fn list_client_devices(
    State(state): State<AppState>,
    _admin: Admin,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<ClientDeviceDto>>> {
    db::users::find(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    let rows = db::client_devices::list_for_user(&state.db, id).await?;
    Ok(Json(rows.into_iter().map(|r| r.into_dto()).collect()))
}

/// Revoke a client machine (lost laptop). Its tokens die immediately.
#[utoipa::path(delete, path = "/users/{id}/client-devices/{cid}", tag = "users", params(("id" = Uuid, Path), ("cid" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 204), (status = 404, body = ApiErrorBody)))]
pub async fn revoke_client_device(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Path((id, cid)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    let dev = db::client_devices::find(&mut *tx, cid)
        .await?
        .filter(|d| d.user_id == id)
        .ok_or_else(|| ApiError::not_found("client device"))?;
    db::client_devices::revoke(&mut *tx, dev.id, admin.user.id).await?;
    db::refresh_tokens::revoke_for_client_device(&mut *tx, dev.id).await?;
    audit::record(
        &mut *tx,
        Entry::user(admin.user.id, "client_device.revoke")
            .target("client_device", dev.id)
            .ip(ctx.ip)
            .request_id(ctx.request_id)
            .data(serde_json::json!({ "user_id": id })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
