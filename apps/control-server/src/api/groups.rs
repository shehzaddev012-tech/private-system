//! Device groups.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use harbor_proto::api::{ApiErrorBody, GroupDto, GroupRequest};
use uuid::Uuid;

use crate::{
    audit::{self, Entry},
    auth::{extract::ReqCtx, Admin, AuthUser},
    db,
    error::{ApiError, ApiResult},
    state::AppState,
};

fn validate(req: &GroupRequest) -> ApiResult<()> {
    if req.name.trim().is_empty() || req.name.len() > 64 {
        return Err(ApiError::validation("name must be 1-64 characters"));
    }
    if req.description.len() > 1024 {
        return Err(ApiError::validation("description too long"));
    }
    Ok(())
}

/// All groups.
#[utoipa::path(get, path = "/groups", tag = "groups", security(("bearer" = [])), responses((status = 200, body = Vec<GroupDto>)))]
pub async fn list(
    State(state): State<AppState>,
    _user: AuthUser,
) -> ApiResult<Json<Vec<GroupDto>>> {
    Ok(Json(
        db::groups::list(&state.db)
            .await?
            .into_iter()
            .map(|g| g.into_dto())
            .collect(),
    ))
}

/// Create a group.
#[utoipa::path(post, path = "/groups", tag = "groups", request_body = GroupRequest, security(("bearer" = [])),
    responses((status = 201, body = GroupDto), (status = 409, body = ApiErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Json(req): Json<GroupRequest>,
) -> ApiResult<(StatusCode, Json<GroupDto>)> {
    validate(&req)?;
    let mut tx = state.db.begin().await?;
    let g = db::groups::create(&mut *tx, &req.name, &req.description).await?;
    audit::record(
        &mut *tx,
        Entry::user(admin.user.id, "group.create")
            .target("group", g.id)
            .ip(ctx.ip)
            .request_id(ctx.request_id)
            .data(serde_json::json!({ "name": g.name })),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(g.into_dto())))
}

/// Rename or describe a group.
#[utoipa::path(patch, path = "/groups/{id}", tag = "groups", params(("id" = Uuid, Path)), request_body = GroupRequest, security(("bearer" = [])),
    responses((status = 200, body = GroupDto), (status = 404, body = ApiErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Path(id): Path<Uuid>,
    Json(req): Json<GroupRequest>,
) -> ApiResult<Json<GroupDto>> {
    validate(&req)?;
    let mut tx = state.db.begin().await?;
    let g = db::groups::update(&mut *tx, id, &req.name, &req.description)
        .await?
        .ok_or_else(|| ApiError::not_found("group"))?;
    audit::record(
        &mut *tx,
        Entry::user(admin.user.id, "group.update")
            .target("group", id)
            .ip(ctx.ip)
            .request_id(ctx.request_id)
            .data(serde_json::json!({ "name": g.name })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(g.into_dto()))
}

/// Delete a group. Devices are detached; grants on the group disappear.
#[utoipa::path(delete, path = "/groups/{id}", tag = "groups", params(("id" = Uuid, Path)), security(("bearer" = [])),
    responses((status = 204), (status = 404, body = ApiErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    Admin(admin): Admin,
    ctx: ReqCtx,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    let grants_removed = db::grants::list(&mut *tx, None, None, Some(id))
        .await?
        .len();
    if !db::groups::delete(&mut *tx, id).await? {
        return Err(ApiError::not_found("group"));
    }
    audit::record(
        &mut *tx,
        Entry::user(admin.user.id, "group.delete")
            .target("group", id)
            .ip(ctx.ip)
            .request_id(ctx.request_id)
            .data(serde_json::json!({ "grants_removed": grants_removed })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
