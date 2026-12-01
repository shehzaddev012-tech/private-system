//! Login flow, token refresh, logout, invite acceptance and `/me`.
//!
//! Flow: `login` → (`totp/verify` | `totp/setup` + `totp/confirm`) → `complete`.
//! Intermediate state lives in the ephemeral store under a random login token.

use std::time::Duration;

use axum::{
    body::Bytes,
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode},
    Json,
};
use harbor_crypto::random;
use harbor_proto::api::{
    AcceptInviteRequest, AcceptInviteResponse, ApiErrorBody, LoginCompleteRequest, LoginRequest,
    LoginResponse, LoginStep, MeResponse, RefreshRequest, Severity, TokenResponse,
    TotpConfirmRequest, TotpSetupRequest, TotpSetupResponse, TotpVerifyRequest, UserRole,
    UserStatus,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    audit::{self, Entry, SecurityEvent},
    auth::{
        extract::{verify_client_signature, AuthUser, ReqCtx},
        password, tokens, totp,
    },
    db::{self, client_devices::RegisterError},
    error::{ApiError, ApiResult},
    state::AppState,
    store::RateLimit,
};

const LOGIN_FAILURES_BEFORE_LOCK: i32 = 10;
const LOCK_MINUTES: i64 = 15;
const MAX_CODE_ATTEMPTS: u64 = 5;
/// Code guesses allowed per account across all login tokens in one window.
const MAX_CODE_ATTEMPTS_PER_USER: u64 = 10;
const CODE_ATTEMPT_WINDOW: Duration = Duration::from_secs(15 * 60);

#[derive(Serialize, Deserialize)]
struct LoginState {
    user_id: Uuid,
    step: LoginStep,
    pending_totp: Option<Vec<u8>>,
}

fn key(token: &str) -> String {
    format!(
        "login:{}",
        data_encoding::HEXLOWER.encode(&random::sha256(token.as_bytes()))
    )
}

async fn load(state: &AppState, token: &str) -> ApiResult<LoginState> {
    let bytes = state.store.get(&key(token)).await.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "login_token_invalid",
            "login token is invalid or expired",
        )
    })?;
    serde_json::from_slice(&bytes).map_err(ApiError::internal)
}

async fn save(state: &AppState, token: &str, s: &LoginState) -> ApiResult<()> {
    let bytes = serde_json::to_vec(s).map_err(ApiError::internal)?;
    state
        .store
        .set(&key(token), bytes, state.config.login_token_ttl)
        .await;
    Ok(())
}

fn step_response(token: String, next: LoginStep, ttl: Duration) -> Json<LoginResponse> {
    Json(LoginResponse {
        login_token: token,
        next,
        expires_in: ttl.as_secs(),
    })
}

fn ip_key(ctx: &ReqCtx) -> String {
    ctx.ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn attempts_key(token: &str) -> String {
    format!("{}:attempts", key(token))
}

fn user_attempts_key(user_id: Uuid) -> String {
    format!("mfa_user_attempts:{user_id}")
}

/// Reserve one code guess *before* checking it. Counters are incremented atomically,
/// so parallel requests cannot exceed the limit for a login token or for an account.
async fn reserve_code_attempt(
    state: &AppState,
    token: &str,
    user_id: Uuid,
    ctx: &ReqCtx,
) -> ApiResult<()> {
    let for_token = state
        .store
        .incr(&attempts_key(token), state.config.login_token_ttl)
        .await;
    let for_user = state
        .store
        .incr(&user_attempts_key(user_id), CODE_ATTEMPT_WINDOW)
        .await;
    if for_token <= MAX_CODE_ATTEMPTS && for_user <= MAX_CODE_ATTEMPTS_PER_USER {
        return Ok(());
    }
    state.store.delete(&key(token)).await;
    let _ = audit::security(
        &state.db,
        SecurityEvent::new(Severity::Warning, "mfa.too_many_attempts")
            .user(Some(user_id))
            .ip(ctx.ip),
    )
    .await;
    Err(ApiError::rate_limited())
}

/// Record a wrong code and build the error for it.
async fn code_failure(state: &AppState, user_id: Uuid, kind: &str, ctx: &ReqCtx) -> ApiError {
    let _ = audit::security(
        &state.db,
        SecurityEvent::new(Severity::Warning, kind)
            .user(Some(user_id))
            .ip(ctx.ip),
    )
    .await;
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_code",
        "the code is not valid",
    )
}

/// Step 1: password.
///
/// Unknown account, wrong password, locked, disabled and not-yet-activated all produce
/// the same status and body, do the same work (one lookup, one Argon2 verification, one
/// update, one event insert), and no response leaves before `login_response_floor`.
#[utoipa::path(post, path = "/auth/login", tag = "auth", request_body = LoginRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ApiErrorBody), (status = 429, body = ApiErrorBody), (status = 503, body = ApiErrorBody)))]
pub async fn login(
    State(state): State<AppState>,
    ctx: ReqCtx,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let rl = RateLimit::new(state.store.as_ref());
    let email = req.email.trim().to_lowercase();
    if !rl
        .allow("login_ip", &ip_key(&ctx), 20, Duration::from_secs(60))
        .await
        || !rl
            .allow("login_email", &email, 10, Duration::from_secs(60))
            .await
    {
        let _ = audit::security(
            &state.db,
            SecurityEvent::new(Severity::Warning, "rate.limited")
                .ip(ctx.ip)
                .data(serde_json::json!({"scope": "login"})),
        )
        .await;
        return Err(ApiError::rate_limited());
    }

    // Run to completion even if the client hangs up, so that disconnecting early cannot
    // skip the failure bookkeeping.
    let floor = tokio::time::Instant::now() + state.config.login_response_floor;
    tokio::spawn(async move {
        let outcome = password_step(&state, &ctx, &email, req.password).await;
        tokio::time::sleep_until(floor).await;
        outcome
    })
    .await
    .map_err(ApiError::internal)?
}

async fn password_step(
    state: &AppState,
    ctx: &ReqCtx,
    email: &str,
    password: String,
) -> ApiResult<Json<LoginResponse>> {
    let account = db::users::find_for_login(&state.db, email).await?;
    let hash = account.as_ref().and_then(|a| a.password_hash.clone());
    let password_ok = state.passwords.verify(hash, password).await?;

    let locked = account
        .as_ref()
        .and_then(|a| a.locked_until)
        .is_some_and(|until| until > OffsetDateTime::now_utc());
    let active = account
        .as_ref()
        .is_some_and(|a| db::parse_enum::<UserStatus>(&a.status) == UserStatus::Active);

    let account = match account {
        Some(a) if password_ok && !locked && active => a,
        other => {
            let (kind, severity) = match &other {
                None => ("login.failed", Severity::Info),
                Some(_) if locked => ("login.locked", Severity::Warning),
                Some(_) if !password_ok => ("login.failed", Severity::Info),
                Some(_) => ("login.inactive_account", Severity::Warning),
            };
            let now_locked = db::users::record_failed_login(
                &state.db,
                other.as_ref().map_or(Uuid::nil(), |a| a.id),
                !password_ok,
                LOGIN_FAILURES_BEFORE_LOCK,
                LOCK_MINUTES,
            )
            .await?;
            let severity = if now_locked {
                Severity::Warning
            } else {
                severity
            };
            let _ = audit::security(
                &state.db,
                SecurityEvent::new(severity, kind)
                    .user(other.as_ref().map(|a| a.id))
                    .ip(ctx.ip)
                    .data(serde_json::json!({"locked": locked || now_locked})),
            )
            .await;
            return Err(ApiError::invalid_credentials());
        }
    };
    db::users::reset_failed_logins(&state.db, account.id).await?;

    let totp_required = db::parse_enum::<UserRole>(&account.role) == UserRole::Admin
        || state.config.require_totp_for_developers;
    let step = if account.totp_enabled_at.is_some() {
        LoginStep::Totp
    } else if totp_required {
        LoginStep::TotpSetup
    } else {
        LoginStep::Complete
    };
    let token = random::token(32);
    save(
        state,
        &token,
        &LoginState {
            user_id: account.id,
            step,
            pending_totp: None,
        },
    )
    .await?;
    Ok(step_response(token, step, state.config.login_token_ttl))
}

/// Step 2a: verify an enrolled authenticator code.
#[utoipa::path(post, path = "/auth/totp/verify", tag = "auth", request_body = TotpVerifyRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ApiErrorBody)))]
pub async fn totp_verify(
    State(state): State<AppState>,
    ctx: ReqCtx,
    Json(req): Json<TotpVerifyRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let mut s = load(&state, &req.login_token).await?;
    if s.step != LoginStep::Totp {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "wrong_step",
            "this login is not waiting for a code",
        ));
    }
    let creds = db::users::credentials(&state.db, s.user_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let Some(sealed) = creds.totp_secret_enc else {
        return Err(ApiError::unauthorized());
    };
    let secret = state
        .keys
        .open(s.user_id.as_bytes(), &sealed)
        .map_err(ApiError::internal)?;
    reserve_code_attempt(&state, &req.login_token, s.user_id, &ctx).await?;
    let now = OffsetDateTime::now_utc().unix_timestamp() as u64;
    let Some(step) = totp::verify(&secret, req.code.trim(), now) else {
        return Err(code_failure(&state, s.user_id, "mfa.failed", &ctx).await);
    };
    let replay = format!("totp:{}:{step}", s.user_id);
    if !state
        .store
        .set_nx(
            &replay,
            Vec::new(),
            Duration::from_secs(3 * totp::STEP_SECS),
        )
        .await
    {
        return Err(code_failure(&state, s.user_id, "mfa.replayed", &ctx).await);
    }
    state.store.delete(&user_attempts_key(s.user_id)).await;
    s.step = LoginStep::Complete;
    save(&state, &req.login_token, &s).await?;
    Ok(step_response(
        req.login_token,
        LoginStep::Complete,
        state.config.login_token_ttl,
    ))
}

/// Step 2b (first login): get a secret to enrol.
#[utoipa::path(post, path = "/auth/totp/setup", tag = "auth", request_body = TotpSetupRequest,
    responses((status = 200, body = TotpSetupResponse), (status = 401, body = ApiErrorBody)))]
pub async fn totp_setup(
    State(state): State<AppState>,
    Json(req): Json<TotpSetupRequest>,
) -> ApiResult<Json<TotpSetupResponse>> {
    let mut s = load(&state, &req.login_token).await?;
    if s.step != LoginStep::TotpSetup {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "wrong_step",
            "this login is not in authenticator setup",
        ));
    }
    let user = db::users::find(&state.db, s.user_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let secret = totp::generate_secret();
    let (secret_base32, otpauth_uri) = totp::enrolment(&secret, &user.email);
    s.pending_totp = Some(secret);
    save(&state, &req.login_token, &s).await?;
    Ok(Json(TotpSetupResponse {
        secret_base32,
        otpauth_uri,
    }))
}

/// Step 2b continued: prove the authenticator works, then enrolment is saved.
#[utoipa::path(post, path = "/auth/totp/confirm", tag = "auth", request_body = TotpConfirmRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ApiErrorBody)))]
pub async fn totp_confirm(
    State(state): State<AppState>,
    ctx: ReqCtx,
    Json(req): Json<TotpConfirmRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let mut s = load(&state, &req.login_token).await?;
    let Some(secret) = s
        .pending_totp
        .clone()
        .filter(|_| s.step == LoginStep::TotpSetup)
    else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "wrong_step",
            "call totp/setup first",
        ));
    };
    reserve_code_attempt(&state, &req.login_token, s.user_id, &ctx).await?;
    let now = OffsetDateTime::now_utc().unix_timestamp() as u64;
    if totp::verify(&secret, req.code.trim(), now).is_none() {
        return Err(code_failure(&state, s.user_id, "mfa.setup_failed", &ctx).await);
    }
    let sealed = state
        .keys
        .seal(s.user_id.as_bytes(), &secret)
        .map_err(ApiError::internal)?;
    let mut tx = state.db.begin().await?;
    db::users::set_totp(&mut *tx, s.user_id, &sealed).await?;
    audit::record(
        &mut *tx,
        Entry::user(s.user_id, "user.totp_enrolled")
            .target("user", s.user_id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;
    tx.commit().await?;
    state.store.delete(&user_attempts_key(s.user_id)).await;
    s.step = LoginStep::Complete;
    s.pending_totp = None;
    save(&state, &req.login_token, &s).await?;
    Ok(step_response(
        req.login_token,
        LoginStep::Complete,
        state.config.login_token_ttl,
    ))
}

/// Final step: bind this client machine and receive tokens.
#[utoipa::path(post, path = "/auth/complete", tag = "auth", request_body = LoginCompleteRequest,
    responses((status = 200, body = TokenResponse), (status = 401, body = ApiErrorBody)))]
pub async fn complete(
    State(state): State<AppState>,
    ctx: ReqCtx,
    headers: HeaderMap,
    Json(req): Json<LoginCompleteRequest>,
) -> ApiResult<Json<TokenResponse>> {
    let s = load(&state, &req.login_token).await?;
    if s.step != LoginStep::Complete {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "wrong_step",
            "authentication is not complete",
        ));
    }
    let reg = &req.client_device;
    if reg.name.trim().is_empty() || reg.name.len() > 128 {
        return Err(ApiError::validation(
            "client device name must be 1-128 characters",
        ));
    }
    let sig = data_encoding::BASE64URL_NOPAD
        .decode(reg.signature.as_bytes())
        .map_err(|_| ApiError::validation("client device signature must be base64url"))?;
    harbor_crypto::identity::verify(&reg.keys.signing, req.login_token.as_bytes(), &sig).map_err(
        |_| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "client_key_proof_failed",
                "client device did not prove possession of its key",
            )
        },
    )?;

    // Claim the login token: of several concurrent completions only one proceeds.
    if !state.store.delete(&key(&req.login_token)).await {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "login_token_invalid",
            "login token is invalid or expired",
        ));
    }
    let user = db::users::find(&state.db, s.user_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    if user.status() != UserStatus::Active {
        return Err(ApiError::unauthorized());
    }
    let mut tx = state.db.begin().await?;
    let device =
        match db::client_devices::register(&mut tx, user.id, &reg.name, &reg.keys, &reg.os_info)
            .await?
        {
            Ok(d) => d,
            Err(RegisterError::BelongsToOtherUser) => {
                let _ = audit::security(
                    &state.db,
                    SecurityEvent::new(Severity::Critical, "client_device.key_conflict")
                        .user(Some(user.id))
                        .ip(ctx.ip),
                )
                .await;
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "client_key_in_use",
                    "this client key is registered to another account",
                ));
            }
            Err(RegisterError::Revoked) => {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "client_device_revoked",
                    "this client device has been revoked",
                ));
            }
        };
    let ua = headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let (refresh, _) = db::refresh_tokens::issue(
        &mut *tx,
        user.id,
        device.id,
        None,
        time::Duration::try_from(state.config.refresh_token_ttl).map_err(ApiError::internal)?,
        ctx.ip,
        ua,
    )
    .await?;
    db::users::set_last_login(&mut *tx, user.id).await?;
    audit::record(
        &mut *tx,
        Entry::user(user.id, "login.success")
            .target("client_device", device.id)
            .ip(ctx.ip)
            .request_id(ctx.request_id)
            .data(serde_json::json!({ "client_device_name": device.name })),
    )
    .await?;
    tx.commit().await?;

    let (access, _) = tokens::issue(
        &state.keys,
        user.id,
        device.id,
        user.role(),
        state.config.access_token_ttl,
    )?;
    Ok(Json(TokenResponse {
        access_token: access,
        refresh_token: refresh,
        token_type: "Bearer".into(),
        access_expires_in: state.config.access_token_ttl.as_secs(),
        client_device_id: device.id,
        user: user.into_dto(),
    }))
}

/// Rotate the refresh token. Signed by the client device key; a reused token revokes its whole family.
#[utoipa::path(post, path = "/auth/refresh", tag = "auth", request_body = RefreshRequest,
    responses((status = 200, body = TokenResponse), (status = 401, body = ApiErrorBody)))]
pub async fn refresh(
    State(state): State<AppState>,
    ctx: ReqCtx,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<TokenResponse>> {
    let rl = RateLimit::new(state.store.as_ref());
    if !rl
        .allow("refresh_ip", &ip_key(&ctx), 60, Duration::from_secs(60))
        .await
    {
        return Err(ApiError::rate_limited());
    }
    let req: RefreshRequest =
        serde_json::from_slice(&body).map_err(|_| ApiError::validation("invalid JSON body"))?;
    let Some(row) = db::refresh_tokens::peek(&state.db, &req.refresh_token).await? else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "refresh_invalid",
            "refresh token is not valid",
        ));
    };
    if row.is_spent() {
        let mut tx = state.db.begin().await?;
        db::refresh_tokens::revoke_family(&mut *tx, row.family_id).await?;
        audit::security(&mut *tx, SecurityEvent::new(Severity::Critical, "refresh.reuse_detected").user(Some(row.user_id)).ip(ctx.ip)
            .data(serde_json::json!({ "client_device_id": row.client_device_id, "family_id": row.family_id }))).await?;
        tx.commit().await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "refresh_reused",
            "refresh token already used; all sessions for this device were revoked",
        ));
    }
    if row.is_expired() {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "refresh_invalid",
            "refresh token has expired",
        ));
    }
    let device = db::client_devices::find(&state.db, row.client_device_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    if device.status() != harbor_proto::api::ClientDeviceStatus::Active {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "client_device_revoked",
            "this client device has been revoked",
        ));
    }
    let user = db::users::find(&state.db, row.user_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    if user.status() != UserStatus::Active {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "account_disabled",
            "account is not active",
        ));
    }
    let path_and_query = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    verify_client_signature(
        &state,
        &method,
        path_and_query,
        &headers,
        &body,
        &device.keys().signing,
    )
    .await?;

    let mut tx = state.db.begin().await?;
    if !db::refresh_tokens::rotate(&mut *tx, row.id).await? {
        tx.rollback().await?;
        db::refresh_tokens::revoke_family(&state.db, row.family_id).await?;
        audit::security(
            &state.db,
            SecurityEvent::new(Severity::Critical, "refresh.reuse_detected")
                .user(Some(row.user_id))
                .ip(ctx.ip)
                .data(serde_json::json!({ "family_id": row.family_id, "concurrent": true })),
        )
        .await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "refresh_reused",
            "refresh token already used",
        ));
    }
    let ua = headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let (refresh, _) = db::refresh_tokens::issue(
        &mut *tx,
        user.id,
        device.id,
        Some(row.family_id),
        time::Duration::try_from(state.config.refresh_token_ttl).map_err(ApiError::internal)?,
        ctx.ip,
        ua,
    )
    .await?;
    db::client_devices::touch(&mut *tx, device.id).await?;
    audit::record(
        &mut *tx,
        Entry::user(user.id, "token.refresh")
            .target("client_device", device.id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;
    tx.commit().await?;

    let (access, _) = tokens::issue(
        &state.keys,
        user.id,
        device.id,
        user.role(),
        state.config.access_token_ttl,
    )?;
    Ok(Json(TokenResponse {
        access_token: access,
        refresh_token: refresh,
        token_type: "Bearer".into(),
        access_expires_in: state.config.access_token_ttl.as_secs(),
        client_device_id: device.id,
        user: user.into_dto(),
    }))
}

/// Revoke the presented refresh token's family.
#[utoipa::path(post, path = "/auth/logout", tag = "auth", request_body = RefreshRequest, security(("bearer" = [])),
    responses((status = 204), (status = 401, body = ApiErrorBody)))]
pub async fn logout(
    State(state): State<AppState>,
    ctx: ReqCtx,
    user: AuthUser,
    Json(req): Json<RefreshRequest>,
) -> ApiResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    if let Some(row) = db::refresh_tokens::peek(&mut *tx, &req.refresh_token).await? {
        if row.user_id == user.user.id {
            db::refresh_tokens::revoke_family(&mut *tx, row.family_id).await?;
        }
    }
    audit::record(
        &mut *tx,
        Entry::user(user.user.id, "logout")
            .target("client_device", user.client_device_id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn bad_invite(state: &AppState, ctx: &ReqCtx) -> ApiError {
    let _ = audit::security(
        &state.db,
        SecurityEvent::new(Severity::Warning, "invite.bad_token").ip(ctx.ip),
    )
    .await;
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invite_invalid",
        "invite token is invalid, used or expired",
    )
}

/// Accept an invite: set the first password.
#[utoipa::path(post, path = "/auth/accept-invite", tag = "auth", request_body = AcceptInviteRequest,
    responses((status = 200, body = AcceptInviteResponse), (status = 400, body = ApiErrorBody), (status = 401, body = ApiErrorBody)))]
pub async fn accept_invite(
    State(state): State<AppState>,
    ctx: ReqCtx,
    Json(req): Json<AcceptInviteRequest>,
) -> ApiResult<Json<AcceptInviteResponse>> {
    let rl = RateLimit::new(state.store.as_ref());
    if !rl
        .allow("invite_ip", &ip_key(&ctx), 10, Duration::from_secs(60))
        .await
    {
        return Err(ApiError::rate_limited());
    }
    let token = req.invite_token.trim();
    let Some(invite) = db::invites::peek(&state.db, token).await? else {
        return Err(bad_invite(&state, &ctx).await);
    };
    let user = db::users::find(&state.db, invite.user_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    if user.status() == UserStatus::Disabled {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "account_disabled",
            "account is not active",
        ));
    }
    password::validate_new(&req.password, &user.email).map_err(ApiError::validation)?;
    // Hash before opening the transaction so no database connection waits on Argon2.
    let hash = state.passwords.hash(req.password).await?;

    let mut tx = state.db.begin().await?;
    // The atomic consume decides which of several concurrent acceptances wins.
    if db::invites::consume(&mut *tx, token).await?.is_none() {
        return Err(bad_invite(&state, &ctx).await);
    }
    db::users::set_password(&mut *tx, user.id, &hash).await?;
    db::users::set_status(&mut *tx, user.id, UserStatus::Active, None).await?;
    db::invites::void_for_user(&mut *tx, user.id).await?;
    audit::record(
        &mut *tx,
        Entry::user(user.id, "user.invite_accepted")
            .target("user", user.id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(AcceptInviteResponse {
        user_id: user.id,
        email: user.email,
    }))
}

/// The caller.
#[utoipa::path(get, path = "/me", tag = "auth", security(("bearer" = [])), responses((status = 200, body = MeResponse)))]
pub async fn me(user: AuthUser) -> Json<MeResponse> {
    Json(MeResponse {
        client_device_id: user.client_device_id,
        user: user.user.into_dto(),
    })
}
