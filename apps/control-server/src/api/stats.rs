//! Dashboard overview tiles.

use axum::{extract::State, Json};
use harbor_proto::api::{Severity, StatsOverview};

use crate::{auth::AuditReader, db, error::ApiResult, state::AppState, ws};

/// Counts for the dashboard overview.
#[utoipa::path(get, path = "/stats/overview", tag = "stats", security(("bearer" = [])), responses((status = 200, body = StatsOverview)))]
pub async fn overview(
    State(state): State<AppState>,
    _reader: AuditReader,
) -> ApiResult<Json<StatsOverview>> {
    let devices =
        db::devices::list(&state.db, None, harbor_proto::api::DeviceStatus::Enrolled).await?;
    let mut online = 0i64;
    for d in &devices {
        if ws::device::is_online(&state, d.id).await {
            online += 1;
        }
    }
    let since = time::OffsetDateTime::now_utc() - time::Duration::hours(24);
    Ok(Json(StatsOverview {
        devices_total: devices.len() as i64,
        devices_online: online,
        devices_offline: devices.len() as i64 - online,
        developers_total: db::stats::count_developers(&state.db).await?,
        users_active: db::stats::count_users_active(&state.db).await?,
        active_sessions: db::stats::count_active_sessions(&state.db).await?,
        security_warnings_24h: db::audit::count_security_since(&state.db, Severity::Warning, since)
            .await?,
        security_critical_24h: db::audit::count_security_since(
            &state.db,
            Severity::Critical,
            since,
        )
        .await?,
    }))
}
