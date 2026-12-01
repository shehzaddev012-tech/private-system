//! API error type. Every handler returns `Result<T, ApiError>`; the body is
//! always `{"error": {"code", "message"}}` and never leaks internals.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use harbor_proto::api::{ApiErrorBody, ApiErrorDetail};

/// An error with an HTTP status and a stable code.
#[derive(Debug)]
pub struct ApiError {
    /// HTTP status.
    pub status: StatusCode,
    /// Stable snake_case code.
    pub code: &'static str,
    /// Safe human-readable message.
    pub message: String,
}

impl ApiError {
    /// Build an error.
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
    /// 400.
    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "validation", message)
    }
    /// 401 with a generic message.
    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        )
    }
    /// 401 for bad credentials (never says which part was wrong).
    pub fn invalid_credentials() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "invalid credentials",
        )
    }
    /// 403.
    pub fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", "not allowed")
    }
    /// 404.
    pub fn not_found(what: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("{what} not found"),
        )
    }
    /// 409.
    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }
    /// 429.
    pub fn rate_limited() -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many requests; try again later",
        )
    }
    /// 503 when the server is temporarily at capacity.
    pub fn busy() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "server is busy; try again shortly",
        )
    }
    /// 500. The cause is logged, not returned.
    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "internal error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal error",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ApiErrorBody {
            error: ApiErrorDetail {
                code: self.code.to_owned(),
                message: self.message,
            },
        };
        (self.status, Json(body)).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &e {
            if db.is_unique_violation() {
                return ApiError::conflict(
                    "already_exists",
                    "a record with the same unique value already exists",
                );
            }
            if db.is_foreign_key_violation() {
                return ApiError::validation("referenced record does not exist");
            }
        }
        ApiError::internal(e)
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError::internal(e)
    }
}

impl From<harbor_crypto::Error> for ApiError {
    fn from(e: harbor_crypto::Error) -> Self {
        match e {
            harbor_crypto::Error::BadSignature | harbor_crypto::Error::UnknownKid(_) => {
                ApiError::unauthorized()
            }
            harbor_crypto::Error::MalformedKey(_) => ApiError::validation("malformed key material"),
            other => ApiError::internal(other),
        }
    }
}

impl From<crate::auth::password::PasswordError> for ApiError {
    fn from(e: crate::auth::password::PasswordError) -> Self {
        match e {
            crate::auth::password::PasswordError::Busy => ApiError::busy(),
            other => ApiError::internal(other),
        }
    }
}

/// Shorthand.
pub type ApiResult<T> = Result<T, ApiError>;
