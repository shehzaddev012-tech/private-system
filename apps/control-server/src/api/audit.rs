//! Audit log and security event explorers.

use axum::{
    extract::{Query, State},
    Json,
};
use harbor_proto::api::{
    AuditEntryDto, AuditQuery, Page, PageQuery, SecurityEventDto, SecurityEventQuery,
};

use crate::{
    auth::AuditReader,
    db::{self, Paging},
    error::{ApiError, ApiResult},
    state::AppState,
};

/// Audit log, newest first.
#[utoipa::path(get, path = "/audit", tag = "audit", params(AuditQuery, PageQuery), security(("bearer" = [])), responses((status = 200, body = Page<AuditEntryDto>)))]
pub async fn list_audit(
    State(state): State<AppState>,
    _reader: AuditReader,
    Query(q): Query<AuditQuery>,
    Query(p): Query<PageQuery>,
) -> ApiResult<Json<Page<AuditEntryDto>>> {
    let paging = Paging::from_query(&p).map_err(ApiError::validation)?;
    let rows = db::audit::list_audit(&state.db, &q, paging).await?;
    let (items, next_cursor) = paging.finish(rows, |r| r.id);
    Ok(Json(Page {
        items: items.into_iter().map(|r| r.into_dto()).collect(),
        next_cursor,
    }))
}

/// Security events, newest first.
#[utoipa::path(get, path = "/security-events", tag = "audit", params(SecurityEventQuery, PageQuery), security(("bearer" = [])), responses((status = 200, body = Page<SecurityEventDto>)))]
pub async fn list_security_events(
    State(state): State<AppState>,
    _reader: AuditReader,
    Query(q): Query<SecurityEventQuery>,
    Query(p): Query<PageQuery>,
) -> ApiResult<Json<Page<SecurityEventDto>>> {
    let paging = Paging::from_query(&p).map_err(ApiError::validation)?;
    let rows = db::audit::list_security(&state.db, &q, paging).await?;
    let (items, next_cursor) = paging.finish(rows, |r| r.id);
    Ok(Json(Page {
        items: items.into_iter().map(|r| r.into_dto()).collect(),
        next_cursor,
    }))
}
