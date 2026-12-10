//! HTTP API: router assembly, middleware and the OpenAPI document.

pub mod audit;
pub mod devices;
pub mod grants;
pub mod groups;
pub mod stats;
pub mod users;

use std::time::Duration;

use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware,
    routing::get,
    Json, Router,
};
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    set_header::SetResponseHeaderLayer,
    timeout::TimeoutLayer,
    trace::TraceLayer,
};
use utoipa::{
    openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme},
    Modify, OpenApi,
};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{auth, error::ApiError, state::AppState, ws};

/// Request body limit for normal JSON endpoints.
const BODY_LIMIT: usize = 64 * 1024;

#[derive(OpenApi)]
#[openapi(
    info(title = "Harbor control plane", version = "1", description = "Private remote desktop control plane API"),
    modifiers(&BearerAuth),
    tags((name = "auth"), (name = "users"), (name = "devices"), (name = "groups"), (name = "grants"), (name = "audit"), (name = "stats"))
)]
struct ApiDoc;

struct BearerAuth;

impl Modify for BearerAuth {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("harbor-access-token")
                    .build(),
            ),
        );
    }
}

/// Build the complete application router.
pub fn router(state: AppState) -> Router {
    let public = OpenApiRouter::new()
        .routes(routes!(auth::handlers::login))
        .routes(routes!(auth::handlers::totp_verify))
        .routes(routes!(auth::handlers::totp_setup))
        .routes(routes!(auth::handlers::totp_confirm))
        .routes(routes!(auth::handlers::complete))
        .routes(routes!(auth::handlers::refresh))
        .routes(routes!(auth::handlers::accept_invite))
        .routes(routes!(devices::enroll));

    let protected = OpenApiRouter::new()
        .routes(routes!(auth::handlers::me))
        .routes(routes!(auth::handlers::logout))
        .routes(routes!(users::list, users::create))
        .routes(routes!(users::get, users::update))
        .routes(routes!(users::reissue_invite))
        .routes(routes!(users::reset_totp))
        .routes(routes!(users::list_client_devices))
        .routes(routes!(users::revoke_client_device))
        .routes(routes!(devices::list))
        .routes(routes!(devices::create_enrollment_token))
        .routes(routes!(devices::get, devices::update, devices::revoke))
        .routes(routes!(devices::request_session))
        .routes(routes!(devices::create_connect_code))
        .routes(routes!(devices::redeem_connect_code))
        .routes(routes!(groups::list, groups::create))
        .routes(routes!(groups::update, groups::delete))
        .routes(routes!(grants::list, grants::create))
        .routes(routes!(grants::revoke))
        .routes(routes!(audit::list_audit))
        .routes(routes!(audit::list_security_events))
        .routes(routes!(stats::overview))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ));

    let (v1, openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(public)
        .merge(protected)
        .route("/ws/device", get(ws::device::device_ws))
        .split_for_parts();

    let v1 = v1.route(
        "/openapi.json",
        get(move || std::future::ready(Json(openapi.clone()))),
    );

    let mut cors = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderValue::from_static(harbor_proto::api::CLIENT_SIGNATURE_HEADER)
                .to_str()
                .map(|_| {
                    header::HeaderName::from_static(harbor_proto::api::CLIENT_SIGNATURE_HEADER)
                })
                .expect("valid header name"),
        ])
        .max_age(Duration::from_secs(600));
    if !state.config.cors_origins.is_empty() {
        let origins: Vec<HeaderValue> = state
            .config
            .cors_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        cors = cors.allow_origin(AllowOrigin::list(origins));
    }

    Router::new()
        .route("/healthz", get(healthz))
        .nest(harbor_proto::API_PREFIX, v1)
        .fallback(|| async { ApiError::not_found("route") })
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            Duration::from_secs(30),
        ))
        .layer(cors)
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(TraceLayer::new_for_http())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .with_state(state)
}

async fn healthz(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "db_unavailable",
                e.to_string(),
            )
        })?;
    Ok(Json(serde_json::json!({
        "status": "ok",
        "uptime_s": state.started_at.elapsed().as_secs(),
        "connected_devices": state.devices.connected().len(),
    })))
}
