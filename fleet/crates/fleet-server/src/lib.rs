//! fleet-server — the control-plane apiserver.
//!
//! P0 is the generic REST surface over the [`Store`]: CRUD + watch (SSE) for every
//! kind, plus a discovery endpoint. Because it dispatches on the kind's *plural*
//! and stores the generic [`Object`] envelope, adding a kind (built-in or custom)
//! needs no new route. gRPC (agents), the scheduler, controllers, and Raft land in
//! later phases behind this same store seam.

pub mod events;
pub mod network;
pub mod scheduler;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, Sse};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use fleet_api::{registry, resolve, Object, Store, StoreError};
use serde::Deserialize;
use std::convert::Infallible;
use std::sync::Arc;
use tokio_stream::StreamExt;

#[derive(Clone)]
pub struct ApiState {
    pub store: Arc<dyn Store>,
}

/// Build the apiserver router over a store backend.
pub fn router(store: Arc<dyn Store>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/v1/kinds", get(list_kinds))
        .route("/api/v1/:plural", get(list_or_watch).post(create))
        .route(
            "/api/v1/:plural/:namespace/:name",
            get(get_one).put(update).delete(delete_one),
        )
        .with_state(ApiState { store })
}

/// Serve the apiserver on `addr` until the process exits.
pub async fn serve(addr: &str, store: Arc<dyn Store>) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "fleet apiserver listening");
    axum::serve(listener, router(store)).await?;
    Ok(())
}

// ---- discovery ----

async fn list_kinds() -> impl IntoResponse {
    Json(registry())
}

// ---- helpers ----

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(e: StoreError) -> ApiError {
    let code = match &e {
        StoreError::NotFound { .. } => StatusCode::NOT_FOUND,
        StoreError::AlreadyExists { .. } | StoreError::Conflict(_) => StatusCode::CONFLICT,
        StoreError::Invalid(_) => StatusCode::BAD_REQUEST,
    };
    (code, Json(serde_json::json!({ "error": e.to_string() })))
}

/// Resolve a URL plural to its canonical kind, or 404.
fn kind_of(plural: &str) -> Result<String, ApiError> {
    resolve(plural).map(|k| k.kind).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("unknown kind '{plural}'") })),
        )
    })
}

#[derive(Deserialize)]
struct ListQuery {
    namespace: Option<String>,
    #[serde(default)]
    watch: bool,
}

// ---- collection: GET (list or watch) / POST (create) ----

async fn list_or_watch(
    State(st): State<ApiState>,
    Path(plural): Path<String>,
    Query(q): Query<ListQuery>,
) -> Result<axum::response::Response, ApiError> {
    let kind = kind_of(&plural)?;
    if q.watch {
        let stream = st
            .store
            .watch(&kind)
            .map(|ev| Ok::<Event, Infallible>(Event::default().json_data(&ev).unwrap_or_default()));
        return Ok(Sse::new(stream).into_response());
    }
    let list = st
        .store
        .list(&kind, q.namespace.as_deref())
        .await
        .map_err(err)?;
    Ok(Json(list).into_response())
}

async fn create(
    State(st): State<ApiState>,
    Path(plural): Path<String>,
    Json(mut obj): Json<Object>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    // The URL is authoritative for the kind; clients can't mismatch it.
    obj.kind = kind;
    obj.api_version = "core/v1".into();
    if obj.metadata.name.is_empty() {
        return Err(err(StoreError::Invalid("metadata.name is required".into())));
    }
    let created = st.store.create(obj).await.map_err(err)?;
    Ok((StatusCode::CREATED, Json(created)))
}

// ---- item: GET / PUT / DELETE ----

async fn get_one(
    State(st): State<ApiState>,
    Path((plural, namespace, name)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    let obj = st.store.get(&kind, &namespace, &name).await.map_err(err)?;
    Ok(Json(obj))
}

async fn update(
    State(st): State<ApiState>,
    Path((plural, namespace, name)): Path<(String, String, String)>,
    Json(mut obj): Json<Object>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    obj.kind = kind;
    obj.api_version = "core/v1".into();
    obj.metadata.namespace = namespace;
    obj.metadata.name = name;
    let updated = st.store.update(obj).await.map_err(err)?;
    Ok(Json(updated))
}

async fn delete_one(
    State(st): State<ApiState>,
    Path((plural, namespace, name)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = kind_of(&plural)?;
    let removed = st
        .store
        .delete(&kind, &namespace, &name)
        .await
        .map_err(err)?;
    Ok(Json(removed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use fleet_api::MemoryStore;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn app() -> Router {
        router(Arc::new(MemoryStore::new()))
    }

    async fn json(resp: axum::response::Response) -> serde_json::Value {
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn http_crud_roundtrip() {
        let app = app();

        // POST /api/v1/apps (kind comes from the URL; body omits it)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/apps")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"metadata":{"name":"web"},"spec":{"image":"x:1","replicas":2}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let created = json(resp).await;
        assert_eq!(created["kind"], "App");
        assert!(created["metadata"]["uid"].is_string());

        // GET the item back
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/apps/default/web")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(json(resp).await["spec"]["image"], "x:1");

        // unknown kind -> 404
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/bogus")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn discovery_lists_builtin_kinds() {
        let resp = app()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/kinds")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let kinds = json(resp).await;
        let names: Vec<&str> = kinds
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kind"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"App") && names.contains(&"Node"));
    }
}
