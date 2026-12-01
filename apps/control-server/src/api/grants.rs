//! Access grants.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use harbor_proto::{
    api::{
        ApiErrorBody, CreateGrantRequest, GrantDto, GrantObject, GrantSubject, ListGrantsQuery,
        UserRole,
    },
    Features,
};
use uuid::Uuid;

use crate::{
    audit::{self, Entry},
    auth::{extract::ReqCtx, Admin, AuditReader},
    db,
    error::{ApiError, ApiResult},
    state::AppState,
};

/// Live grants, optionally filtered.
#[utoipa::path(get, path = "/grants", tag = "grants", params(ListGrantsQuery), security(("bearer" = [])), responses((status = 200, body = Vec<GrantDto>)))]
pub async fn list(
    State(state): State<AppState>,
    _reader: AuditReader,
    Query(q): Query<ListGrantsQuery>,
) -> ApiResult<Json<Vec<GrantDto>>> {
    let rows = db::grants::list(&state.db, q.user_id, q.device_id, q.group_id).await?;
    Ok(Json(rows.into_iter().map(|g| g.into_dto()).collect()))
}

/// Create a grant.
#[utoipa::path(post, path = "/grants", tag = "grants", request_body = CreateGrantRequest, security(("bearer" = [])),
    responses((status = 201, body = GrantDto), (status = 400, body = ApiErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Json(req): Json<CreateGrantRequest>,
) -> ApiResult<(StatusCode, Json<GrantDto>)> {
    if !req.features.contains(Features::VIEW) {
        return Err(ApiError::validation(
            "a grant must include the view feature",
        ));
    }
    if req
        .expires_at
        .is_some_and(|e| e <= time::OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("expires_at must be in the future"));
    }
    if req.note.len() > 1024 {
        return Err(ApiError::validation("note too long"));
    }
    let mut tx = state.db.begin().await?;
    match req.subject {
        GrantSubject::User { user_id } => {
            let u = db::users::find(&mut *tx, user_id)
                .await?
                .ok_or_else(|| ApiError::validation("user does not exist"))?;
            if u.role() == UserRole::Admin {
                return Err(ApiError::validation(
                    "administrators already have access to every device",
                ));
            }
        }
        GrantSubject::Role {
            role: UserRole::Admin,
        } => {
            return Err(ApiError::validation(
                "administrators already have access to every device",
            ))
        }
        GrantSubject::Role { .. } => {}
    }
    match req.object {
        GrantObject::Device { device_id } => {
            db::devices::find(&mut *tx, device_id)
                .await?
                .filter(|d| d.status() == harbor_proto::api::DeviceStatus::Enrolled)
                .ok_or_else(|| ApiError::validation("device does not exist or is revoked"))?;
        }
        GrantObject::Group { group_id } => {
            db::groups::find(&mut *tx, group_id)
                .await?
                .ok_or_else(|| ApiError::validation("group does not exist"))?;
        }
    }
    let g = db::grants::create(
        &mut *tx,
        req.subject,
        req.object,
        req.features,
        req.may_control,
        req.expires_at,
        admin.user.id,
        &req.note,
    )
    .await?;
    audit::record(&mut *tx, Entry::user(admin.user.id, "grant.create").target("grant", g.id).ip(ctx.ip).request_id(ctx.request_id)
        .data(serde_json::json!({ "subject": req.subject, "object": req.object, "features": req.features, "may_control": req.may_control, "expires_at": req.expires_at }))).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(g.into_dto())))
}

/// Revoke a grant. Takes effect on the next authorisation check (and, from Phase 2, ends affected sessions).
#[utoipa::path(delete, path = "/grants/{id}", tag = "grants", params(("id" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 204), (status = 404, body = ApiErrorBody)))]
pub async fn revoke(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    if !db::grants::revoke(&mut *tx, id, admin.user.id).await? {
        return Err(ApiError::not_found("grant"));
    }
    audit::record(
        &mut *tx,
        Entry::user(admin.user.id, "grant.revoke")
            .target("grant", id)
            .ip(ctx.ip)
            .request_id(ctx.request_id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
