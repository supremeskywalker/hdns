use crate::{
    AppState,
    error::{ApiError, ApiResult},
    security::{random_token, token_hash},
};
use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::FromRow;
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, FromRow)]
pub struct Actor {
    pub id: Uuid,
    pub username: String,
}

impl<State: Send + Sync> axum::extract::FromRequestParts<State> for Actor {
    type Rejection = ApiError;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &State,
    ) -> ApiResult<Self> {
        parts
            .extensions
            .get::<Actor>()
            .cloned()
            .ok_or_else(ApiError::unauthorized)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordChange {
    current_password: String,
    new_password: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/setup", get(setup_status).post(setup))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/me", get(me))
        .route("/api/v1/auth/password", post(change_password))
}

async fn setup_status(State(state): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users)")
        .fetch_one(&state.db)
        .await?;
    Ok(Json(json!({"required":!exists})))
}

fn validate_credentials(input: &Credentials) -> ApiResult<()> {
    if !(3..=64).contains(&input.username.len())
        || !input
            .username
            .bytes()
            .all(|character| character.is_ascii_alphanumeric() || b"_- .".contains(&character))
        || input.username.trim() != input.username
    {
        return Err(ApiError::bad_request(
            "Username must be 3–64 ASCII letters, numbers, spaces, dots, underscores or hyphens",
        ));
    }
    validate_password(&input.password)
}

fn validate_password(password: &str) -> ApiResult<()> {
    if !(12..=256).contains(&password.len()) {
        return Err(ApiError::bad_request("Password must contain 12–256 bytes"));
    }
    Ok(())
}

fn auth_permit() -> ApiResult<OwnedSemaphorePermit> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE
        .get_or_init(|| Arc::new(Semaphore::new(4)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::rate_limited())
}

async fn password_hash(password: String) -> ApiResult<String> {
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .map(|hash| hash.to_string())
            .map_err(|_| ApiError::internal())
    })
    .await
    .map_err(|_| ApiError::internal())?
}

async fn verify_password(password: String, hash: String) -> ApiResult<bool> {
    tokio::task::spawn_blocking(move || {
        let parsed = PasswordHash::new(&hash).map_err(|_| ApiError::internal())?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    })
    .await
    .map_err(|_| ApiError::internal())?
}

async fn limit_attempt(
    state: &AppState,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> ApiResult<()> {
    let bucket = peer
        .map(|Extension(ConnectInfo(address))| address.ip().to_string())
        .unwrap_or_else(|| "local".into());
    let attempts: i32 = sqlx::query_scalar("INSERT INTO auth_attempts(bucket,attempts,window_start) VALUES($1,1,now()) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN auth_attempts.window_start < now()-interval '15 minutes' THEN 1 ELSE auth_attempts.attempts+1 END,window_start=CASE WHEN auth_attempts.window_start < now()-interval '15 minutes' THEN now() ELSE auth_attempts.window_start END RETURNING attempts").bind(token_hash(&bucket)).fetch_one(&state.db).await?;
    if attempts > 30 {
        return Err(ApiError::rate_limited());
    }
    Ok(())
}

async fn setup(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(input): Json<Credentials>,
) -> ApiResult<Response> {
    validate_credentials(&input)?;
    let _permit = auth_permit()?;
    limit_attempt(&state, peer).await?;
    let mut transaction = state.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(72104001)")
        .execute(&mut *transaction)
        .await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users)")
        .fetch_one(&mut *transaction)
        .await?;
    if exists {
        return Err(ApiError::conflict("Setup is already complete"));
    }
    let hash = password_hash(input.password).await?;
    let actor: Actor = sqlx::query_as(
        "INSERT INTO users(username,password_hash) VALUES($1,$2) RETURNING id,username",
    )
    .bind(input.username)
    .bind(hash)
    .fetch_one(&mut *transaction)
    .await?;
    let token = random_token();
    sqlx::query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '12 hours')").bind(token_hash(&token)).bind(actor.id).execute(&mut *transaction).await?;
    sqlx::query(
        "INSERT INTO audit_logs(actor_id,action,entity) VALUES($1,'setup.complete','application')",
    )
    .bind(actor.id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    session_response(&state, &token, actor)
}

async fn login(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(input): Json<Credentials>,
) -> ApiResult<Response> {
    if input.username.len() > 64 || input.password.len() > 256 {
        return Err(ApiError::unauthorized());
    }
    let _permit = auth_permit()?;
    limit_attempt(&state, peer).await?;
    let account: Option<(Uuid, String, String)> =
        sqlx::query_as("SELECT id,username,password_hash FROM users WHERE username=$1")
            .bind(&input.username)
            .fetch_optional(&state.db)
            .await?;
    let Some((id, username, hash)) = account else {
        let _ = password_hash(input.password).await?;
        return Err(ApiError::unauthorized());
    };
    if !verify_password(input.password, hash).await? {
        sqlx::query("INSERT INTO audit_logs(actor_id,action,entity) VALUES($1,'auth.login_failed','session')").bind(id).execute(&state.db).await?;
        return Err(ApiError::unauthorized());
    }
    let token = random_token();
    let mut transaction = state.db.begin().await?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '12 hours')").bind(token_hash(&token)).bind(id).execute(&mut *transaction).await?;
    sqlx::query("INSERT INTO audit_logs(actor_id,action,entity) VALUES($1,'auth.login','session')")
        .bind(id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    session_response(&state, &token, Actor { id, username })
}

fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|part| part.trim().strip_prefix("hdns_session="))
        .filter(|value| {
            value.len() == 64 && value.bytes().all(|character| character.is_ascii_hexdigit())
        })
}

async fn actor_from_headers(state: &AppState, headers: &HeaderMap) -> ApiResult<Actor> {
    let token = cookie(headers).ok_or_else(ApiError::unauthorized)?;
    sqlx::query_as("SELECT users.id,users.username FROM sessions JOIN users ON users.id=sessions.user_id WHERE token_hash=$1 AND expires_at>now()")
        .bind(token_hash(token)).fetch_optional(&state.db).await?.ok_or_else(ApiError::unauthorized)
}

pub async fn require_auth(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let actor = actor_from_headers(&state, request.headers()).await?;
    request.extensions_mut().insert(actor);
    Ok(next.run(request).await)
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Actor>> {
    Ok(Json(actor_from_headers(&state, &headers).await?))
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(token) = cookie(&headers) {
        if let Ok(actor) = actor_from_headers(&state, &headers).await {
            crate::audit(&state, &actor, "auth.logout", "session").await?;
        }
        sqlx::query("DELETE FROM sessions WHERE token_hash=$1")
            .bind(token_hash(token))
            .execute(&state.db)
            .await?;
    }
    let mut response = Json(json!({"ok":true})).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("hdns_session=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0"),
    );
    Ok(response)
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(input): Json<PasswordChange>,
) -> ApiResult<Response> {
    let actor = actor_from_headers(&state, &headers).await?;
    validate_password(&input.new_password)?;
    if input.current_password.len() > 256 {
        return Err(ApiError::unauthorized());
    }
    let _permit = auth_permit()?;
    limit_attempt(&state, peer).await?;
    let existing: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id=$1")
        .bind(actor.id)
        .fetch_one(&state.db)
        .await?;
    if !verify_password(input.current_password, existing).await? {
        return Err(ApiError::unauthorized());
    }
    let hash = password_hash(input.new_password).await?;
    let token = random_token();
    let mut transaction = state.db.begin().await?;
    sqlx::query("UPDATE users SET password_hash=$1 WHERE id=$2")
        .bind(hash)
        .bind(actor.id)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(actor.id)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '12 hours')").bind(token_hash(&token)).bind(actor.id).execute(&mut *transaction).await?;
    sqlx::query(
        "INSERT INTO audit_logs(actor_id,action,entity) VALUES($1,'auth.password_changed','user')",
    )
    .bind(actor.id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    session_response(&state, &token, actor)
}

fn session_response(state: &AppState, token: &str, actor: Actor) -> ApiResult<Response> {
    let secure = if state.config.secure_cookies {
        "; Secure"
    } else {
        ""
    };
    let value = format!(
        "hdns_session={token}; Path=/api; HttpOnly; SameSite=Strict; Max-Age=43200{secure}"
    );
    let mut response = Json(actor).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&value).map_err(|_| ApiError::internal())?,
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_strong_password_and_username() {
        assert!(
            validate_credentials(&Credentials {
                username: "admin".into(),
                password: "long-password-123".into()
            })
            .is_ok()
        );
        assert!(
            validate_credentials(&Credentials {
                username: "admin".into(),
                password: "short".into()
            })
            .is_err()
        );
        assert!(
            validate_credentials(&Credentials {
                username: " admin".into(),
                password: "long-password-123".into()
            })
            .is_err()
        );
    }
    #[test]
    fn session_cookie_parser_is_bounded() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_static("hdns_session=bad"));
        assert!(cookie(&headers).is_none());
        let token = random_token();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("other=1; hdns_session={token}; theme=dark")).unwrap(),
        );
        assert_eq!(cookie(&headers), Some(token.as_str()));
    }
}
