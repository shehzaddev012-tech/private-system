//! Request authentication: bearer access token plus, for state-changing
//! requests, an Ed25519 signature by the client device over the request.
//! Applied as middleware; handlers receive [`AuthUser`] from request extensions.

use std::{net::IpAddr, time::Duration};

use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, FromRequestParts, OriginalUri, Request, State},
    http::{header::AUTHORIZATION, request::Parts, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::Response,
};
use harbor_proto::{
    api::{
        client_signature_message, parse_client_signature, ClientDeviceStatus, UserRole, UserStatus,
        CLIENT_SIGNATURE_HEADER,
    },
    Key32,
};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    auth::tokens::{self, AccessClaims},
    db,
    error::ApiError,
    state::AppState,
};

/// Largest request body the signature middleware will buffer.
pub const MAX_SIGNED_BODY: usize = 1024 * 1024;

/// The authenticated caller.
#[derive(Clone, Debug)]
pub struct AuthUser {
    /// Account (reloaded on every request so status and role changes apply immediately).
    pub user: db::users::UserRow,
    /// Client device the token is bound to.
    pub client_device_id: Uuid,
    /// Token claims.
    pub claims: AccessClaims,
}

impl AuthUser {
    /// Role.
    pub fn role(&self) -> UserRole {
        self.user.role()
    }
    /// Whether the caller is an administrator.
    pub fn is_admin(&self) -> bool {
        self.role() == UserRole::Admin
    }
}

impl<S: Send + Sync> FromRequestParts<S> for AuthUser {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        parts
            .extensions
            .get::<AuthUser>()
            .cloned()
            .ok_or_else(ApiError::unauthorized)
    }
}

/// Requires the `admin` role.
pub struct Admin(pub AuthUser);

impl<S: Send + Sync> FromRequestParts<S> for Admin {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, s: &S) -> Result<Self, ApiError> {
        let u = AuthUser::from_request_parts(parts, s).await?;
        if u.is_admin() {
            Ok(Admin(u))
        } else {
            Err(ApiError::forbidden())
        }
    }
}

/// Requires `admin` or `auditor`.
pub struct AuditReader(pub AuthUser);

impl<S: Send + Sync> FromRequestParts<S> for AuditReader {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, s: &S) -> Result<Self, ApiError> {
        let u = AuthUser::from_request_parts(parts, s).await?;
        match u.role() {
            UserRole::Admin | UserRole::Auditor => Ok(AuditReader(u)),
            UserRole::Developer => Err(ApiError::forbidden()),
        }
    }
}

/// Source address and request id for audit rows.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReqCtx {
    /// Client IP (from the proxy header when trusted).
    pub ip: Option<IpAddr>,
    /// `x-request-id`.
    pub request_id: Option<Uuid>,
}

impl ReqCtx {
    /// Build from headers and the socket address.
    pub fn from_parts(trust_proxy: bool, headers: &HeaderMap, peer: Option<IpAddr>) -> Self {
        let mut ip = peer;
        if trust_proxy {
            if let Some(v) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
                if let Some(first) = v
                    .split(',')
                    .next()
                    .map(str::trim)
                    .and_then(|s| s.parse::<IpAddr>().ok())
                {
                    ip = Some(first);
                }
            }
        }
        let request_id = headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| Uuid::parse_str(s).ok());
        Self { ip, request_id }
    }
}

impl FromRequestParts<AppState> for ReqCtx {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0.ip());
        Ok(ReqCtx::from_parts(
            state.config.trust_proxy,
            &parts.headers,
            peer,
        ))
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
}

fn is_safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Verify the client-device signature header over this request.
pub async fn verify_client_signature(
    state: &AppState,
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    signing_key: &Key32,
) -> Result<(), ApiError> {
    let value = headers
        .get(CLIENT_SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "signature_required",
                "client device signature required",
            )
        })?;
    let (ts, sig) = parse_client_signature(value).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "signature_invalid",
            "malformed client signature header",
        )
    })?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let skew = state.config.max_clock_skew.as_secs() as i64;
    if (now - ts).abs() > skew {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "signature_stale",
            "client signature timestamp outside the allowed window",
        ));
    }
    let body_hash = data_encoding::HEXLOWER.encode(&harbor_crypto::random::sha256(body));
    let msg = client_signature_message(method.as_str(), path_and_query, ts, &body_hash);
    harbor_crypto::identity::verify(signing_key, &msg, &sig).map_err(|_| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "signature_invalid",
            "client signature did not verify",
        )
    })?;
    // Replay: the same signature may be presented once within the skew window.
    let replay_key = format!(
        "csig:{}",
        data_encoding::HEXLOWER.encode(&harbor_crypto::random::sha256(&sig))
    );
    if !state
        .store
        .set_nx(
            &replay_key,
            Vec::new(),
            Duration::from_secs((2 * skew) as u64),
        )
        .await
    {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "signature_replayed",
            "client signature already used",
        ));
    }
    Ok(())
}

/// Middleware: authenticate the bearer token, load the user and client device,
/// verify the request signature on non-safe methods, and attach [`AuthUser`].
pub async fn require_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let (mut parts, body) = req.into_parts();
    let token = bearer(&parts.headers).ok_or_else(ApiError::unauthorized)?;
    let claims = tokens::verify(&state.keys, token)?;

    let user = db::users::find(&state.db, claims.sub)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    if user.status() != UserStatus::Active {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "account_disabled",
            "account is not active",
        ));
    }
    let device = db::client_devices::find(&state.db, claims.cdv)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    if device.user_id != user.id || device.status() != ClientDeviceStatus::Active {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "client_device_revoked",
            "this client device has been revoked",
        ));
    }

    let body = if is_safe(&parts.method) {
        body
    } else {
        let bytes = to_bytes(body, MAX_SIGNED_BODY).await.map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "request body too large",
            )
        })?;
        // The router strips the `/v1` prefix from `parts.uri`; clients sign the path they sent.
        let path_and_query = parts
            .extensions
            .get::<OriginalUri>()
            .map(|o| &o.0)
            .unwrap_or(&parts.uri)
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        verify_client_signature(
            &state,
            &parts.method,
            path_and_query,
            &parts.headers,
            &bytes,
            &device.keys().signing,
        )
        .await?;
        Body::from(bytes)
    };

    parts.extensions.insert(AuthUser {
        user,
        client_device_id: device.id,
        claims,
    });
    Ok(next.run(Request::from_parts(parts, body)).await)
}
