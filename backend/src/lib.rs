pub mod analytics;
pub mod auth;
pub mod config;
pub mod error;
pub mod integrations;
pub mod management;
pub mod providers;
pub mod security;
pub mod timestamp;

use crate::{auth::Actor, error::ApiResult};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use tower_http::trace::TraceLayer;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub crypto: Arc<security::Crypto>,
    pub http: reqwest::Client,
    pub config: Arc<config::Config>,
}

pub async fn audit(state: &AppState, actor: &Actor, action: &str, entity: &str) -> ApiResult<()> {
    sqlx::query("INSERT INTO audit_logs(actor_id, action, entity) VALUES($1,$2,$3)")
        .bind(actor.id)
        .bind(action)
        .bind(entity)
        .execute(&state.db)
        .await?;
    Ok(())
}

pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .merge(analytics::router())
        .merge(management::router())
        .merge(integrations::router())
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ));
    Router::new()
        .route("/api/v1/health", get(health))
        .route(
            "/api/v1/version",
            get(|| async { Json(json!({"version":env!("CARGO_PKG_VERSION")})) }),
        )
        .merge(auth::router())
        .merge(protected)
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(json!({"error":"Endpoint not found"})),
            )
        })
        .layer(DefaultBodyLimit::max(128 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            guard_requests,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health(State(state): State<AppState>) -> Response {
    match sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
    {
        Ok(_) => Json(json!({"status":"ok","service":"hdns-api"})).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"unhealthy"})),
        )
            .into_response(),
    }
}

async fn guard_requests(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        let valid_header = request
            .headers()
            .get("x-hdns-request")
            .is_some_and(|value| value == "1");
        let valid_origin = request
            .headers()
            .get(header::ORIGIN)
            .is_none_or(|value| value.to_str().ok() == Some(state.config.public_origin.as_str()));
        if !valid_header || !valid_origin {
            return error::ApiError::forbidden().into_response();
        }
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}
