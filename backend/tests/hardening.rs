use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode, header},
};
use hdns::{
    AppState,
    config::Config,
    security::{Crypto, token_hash},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::{Barrier, Mutex};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "http://localhost:8080";
const PASSWORD: &str = "hardening-test-password";
const MISSING_ID: &str = "00000000-0000-4000-8000-000000000001";
static AUTH_LOCK: Mutex<()> = Mutex::const_new(());

struct TestApp {
    router: Router,
    key_path: PathBuf,
}

impl TestApp {
    fn new(pool: PgPool) -> Self {
        Self::with_config(pool, ORIGIN, false)
    }

    fn with_config(pool: PgPool, public_origin: &str, secure_cookies: bool) -> Self {
        let key_path = std::env::temp_dir().join(format!("hdns-hardening-{}.key", Uuid::new_v4()));
        let state = AppState {
            db: pool,
            crypto: Arc::new(Crypto::load_or_create(&key_path).unwrap()),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            config: Arc::new(Config {
                host: IpAddr::from([127, 0, 0, 1]),
                port: 8080,
                database_url: String::new(),
                encryption_key_file: key_path.clone(),
                public_origin: public_origin.into(),
                secure_cookies,
            }),
        };
        Self {
            router: hdns::router(state),
            key_path,
        }
    }
}

impl Drop for TestApp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.key_path);
    }
}

#[derive(Debug)]
struct ApiResponse {
    status: StatusCode,
    body: Value,
    cookie: Option<String>,
    set_cookie: Option<String>,
}

fn request(method: Method, path: &str, body: Option<Value>, cookie: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-hdns-request", "1")
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    builder
        .body(Body::from(
            body.map(|value| value.to_string()).unwrap_or_default(),
        ))
        .unwrap()
}

async fn call(app: &Router, request: Request<Body>) -> ApiResponse {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .map(|value| value.to_str().unwrap().to_owned());
    let cookie = set_cookie
        .as_ref()
        .map(|value| value.split(';').next().unwrap().to_owned());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    ApiResponse {
        status,
        body,
        cookie,
        set_cookie,
    }
}

async fn api(
    app: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
    cookie: Option<&str>,
) -> ApiResponse {
    call(app, request(method, path, body, cookie)).await
}

async fn setup(app: &Router, username: &str) -> ApiResponse {
    api(
        app,
        Method::POST,
        "/api/v1/setup",
        Some(json!({"username": username, "password": PASSWORD})),
        None,
    )
    .await
}

async fn admin(app: &Router) -> String {
    let response = setup(app, "administrator").await;
    assert_eq!(response.status, StatusCode::OK, "{response:?}");
    response
        .cookie
        .expect("successful setup must issue a session cookie")
}

#[sqlx::test(migrations = "./migrations")]
async fn simultaneous_first_admin_setup_has_exactly_one_winner(pool: PgPool) {
    let _auth_guard = AUTH_LOCK.lock().await;
    let app = TestApp::new(pool.clone());
    let barrier = Arc::new(Barrier::new(3));
    let mut tasks = Vec::new();
    for username in ["first-administrator", "second-administrator"] {
        let router = app.router.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            setup(&router, username).await
        }));
    }
    barrier.wait().await;
    let mut responses = Vec::new();
    for task in tasks {
        responses.push(task.await.unwrap());
    }
    assert_eq!(
        responses
            .iter()
            .filter(|response| response.status == StatusCode::OK)
            .count(),
        1,
        "{responses:?}"
    );
    assert_eq!(
        responses
            .iter()
            .filter(|response| response.status == StatusCode::CONFLICT)
            .count(),
        1,
        "{responses:?}"
    );
    let winner = responses
        .iter()
        .find(|response| response.status == StatusCode::OK)
        .unwrap();
    let loser = responses
        .iter()
        .find(|response| response.status == StatusCode::CONFLICT)
        .unwrap();
    assert!(
        loser.cookie.is_none(),
        "losing setup issued a session: {loser:?}"
    );
    let usernames: Vec<String> = sqlx::query_scalar("SELECT username FROM users")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(usernames.len(), 1);
    assert_eq!(winner.body["username"], usernames[0]);
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);
    let setup_audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs JOIN users ON users.id = audit_logs.actor_id WHERE action = 'setup.complete'")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(setup_audits, 1);
    let authenticated = api(
        &app.router,
        Method::GET,
        "/api/v1/auth/me",
        None,
        winner.cookie.as_deref(),
    )
    .await;
    assert_eq!(authenticated.status, StatusCode::OK, "{authenticated:?}");
    assert_eq!(authenticated.body["username"], usernames[0]);
}

#[sqlx::test(migrations = "./migrations")]
async fn protected_routes_reject_absent_malformed_and_unknown_sessions(pool: PgPool) {
    let _auth_guard = AUTH_LOCK.lock().await;
    let app = TestApp::new(pool.clone());
    let _cookie = admin(&app.router).await;
    let device_path = format!("/api/v1/devices/{MISSING_ID}");
    let policy_path = format!("/api/v1/policies/{MISSING_ID}");
    let rule_path = format!("/api/v1/filtering/{MISSING_ID}");
    let integration_path = format!("/api/v1/integrations/{MISSING_ID}");
    let integration_test = format!("{integration_path}/test");
    let integration_sync = format!("{integration_path}/sync");
    let integration_apply = format!("{integration_path}/apply");
    let routes = vec![
        (Method::GET, "/api/v1/dashboard", None),
        (Method::GET, "/api/v1/analytics", None),
        (Method::GET, "/api/v1/queries", None),
        (Method::GET, "/api/v1/queries/1", None),
        (Method::GET, "/api/v1/devices", None),
        (Method::GET, "/api/v1/policies", None),
        (Method::GET, "/api/v1/filtering", None),
        (Method::GET, "/api/v1/settings", None),
        (Method::GET, "/api/v1/audit", None),
        (Method::GET, "/api/v1/integrations", None),
        (Method::GET, "/api/v1/auth/me", None),
        (
            Method::POST,
            "/api/v1/devices",
            Some(json!({"name":"Unauthorized", "ip":"192.0.2.10"})),
        ),
        (
            Method::PUT,
            device_path.as_str(),
            Some(json!({"name":"Unauthorized", "ip":"192.0.2.10"})),
        ),
        (Method::DELETE, device_path.as_str(), None),
        (
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name":"Unauthorized", "categories":[], "rules":[]})),
        ),
        (
            Method::PUT,
            policy_path.as_str(),
            Some(json!({"name":"Unauthorized", "categories":[], "rules":[]})),
        ),
        (Method::DELETE, policy_path.as_str(), None),
        (
            Method::POST,
            "/api/v1/filtering",
            Some(json!({"domain":"unauthorized.example", "kind":"block"})),
        ),
        (
            Method::PUT,
            rule_path.as_str(),
            Some(json!({"domain":"unauthorized-update.example", "kind":"allow"})),
        ),
        (Method::DELETE, rule_path.as_str(), None),
        (
            Method::PUT,
            "/api/v1/settings",
            Some(json!({"retention_days":14, "sync_interval_seconds":120})),
        ),
        (
            Method::POST,
            "/api/v1/integrations",
            Some(
                json!({"name":"Unauthorized", "url":"http://127.0.0.1:1", "username":"admin", "password":"password"}),
            ),
        ),
        (
            Method::PUT,
            integration_path.as_str(),
            Some(json!({"enabled":false})),
        ),
        (Method::DELETE, integration_path.as_str(), None),
        (Method::POST, integration_test.as_str(), None),
        (Method::POST, integration_sync.as_str(), None),
        (
            Method::POST,
            integration_apply.as_str(),
            Some(json!({"confirm":true})),
        ),
        (
            Method::POST,
            "/api/v1/auth/password",
            Some(json!({"current_password":PASSWORD, "new_password":"another-hardening-password"})),
        ),
    ];
    let unknown_cookie = format!("hdns_session={}", "0".repeat(64));
    for cookie in [
        None,
        Some("hdns_session=malformed"),
        Some(unknown_cookie.as_str()),
    ] {
        for (method, path, body) in &routes {
            let response = api(&app.router, method.clone(), path, body.clone(), cookie).await;
            assert_eq!(
                response.status,
                StatusCode::UNAUTHORIZED,
                "{method} {path}: {response:?}"
            );
            assert!(response.cookie.is_none());
        }
    }
    let mutations: i64 = sqlx::query_scalar("SELECT (SELECT COUNT(*) FROM devices) + (SELECT COUNT(*) FROM policies) + (SELECT COUNT(*) FROM filtering_rules) + (SELECT COUNT(*) FROM integrations)")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(mutations, 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn write_guards_reject_missing_csrf_and_untrusted_origins_without_mutation(pool: PgPool) {
    let _auth_guard = AUTH_LOCK.lock().await;
    let app = TestApp::new(pool.clone());
    let cookie = admin(&app.router).await;
    let seeded = api(
        &app.router,
        Method::POST,
        "/api/v1/devices",
        Some(json!({"name":"Existing", "ip":"192.0.2.100"})),
        Some(&cookie),
    )
    .await;
    assert_eq!(seeded.status, StatusCode::CREATED, "{seeded:?}");
    let delete_path = format!("/api/v1/devices/{}", seeded.body["id"].as_str().unwrap());
    let audit_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&pool)
        .await
        .unwrap();
    let routes = vec![
        (
            Method::POST,
            "/api/v1/devices",
            Some(json!({"name":"Guarded", "ip":"192.0.2.101"})),
        ),
        (
            Method::PUT,
            "/api/v1/settings",
            Some(json!({"retention_days":14, "sync_interval_seconds":120})),
        ),
        (Method::DELETE, delete_path.as_str(), None),
        (Method::POST, "/api/v1/auth/logout", Some(json!({}))),
    ];
    for (method, path, body) in &routes {
        for (csrf, origin) in [
            (None, ORIGIN),
            (Some(""), ORIGIN),
            (Some("0"), ORIGIN),
            (Some("true"), ORIGIN),
            (Some("1"), "https://untrusted.invalid"),
            (Some("1"), "null"),
            (Some("1"), "http://localhost:8080.untrusted.invalid"),
        ] {
            let mut guarded = request(method.clone(), path, body.clone(), Some(&cookie));
            guarded.headers_mut().remove("x-hdns-request");
            if let Some(csrf) = csrf {
                guarded
                    .headers_mut()
                    .insert("x-hdns-request", csrf.parse().unwrap());
            }
            guarded
                .headers_mut()
                .insert(header::ORIGIN, origin.parse().unwrap());
            let response = call(&app.router, guarded).await;
            assert_eq!(
                response.status,
                StatusCode::FORBIDDEN,
                "{method} {path}, csrf={csrf:?}, origin={origin}: {response:?}"
            );
            assert!(response.cookie.is_none());
        }
    }
    let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(devices, 1);
    let settings: (i32, i32) = sqlx::query_as(
        "SELECT retention_days, sync_interval_seconds FROM app_settings WHERE id = true",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(settings, (30, 60));
    let audit_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(audit_after, audit_before);
    let authenticated = api(
        &app.router,
        Method::GET,
        "/api/v1/auth/me",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(authenticated.status, StatusCode::OK, "{authenticated:?}");
    for (method, path, body) in routes {
        let mut allowed = request(method.clone(), path, body, Some(&cookie));
        if method == Method::POST && path == "/api/v1/devices" {
            allowed.headers_mut().remove(header::ORIGIN);
        }
        let response = call(&app.router, allowed).await;
        let expected = match method {
            Method::DELETE => StatusCode::NO_CONTENT,
            Method::POST if path == "/api/v1/devices" => StatusCode::CREATED,
            _ => StatusCode::OK,
        };
        assert_eq!(response.status, expected, "{method} {path}: {response:?}");
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn login_rate_limit_rejects_the_thirty_first_attempt_for_one_peer(pool: PgPool) {
    let _auth_guard = AUTH_LOCK.lock().await;
    let app = TestApp::new(pool.clone());
    let _cookie = admin(&app.router).await;
    let peer_ip = IpAddr::from([192, 0, 2, 200]);
    for attempt in 1..=31u16 {
        let mut login = request(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({"username":"nonexistent-administrator", "password":"wrong"})),
            None,
        );
        login
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer_ip, 10_000 + attempt)));
        let response = call(&app.router, login).await;
        let expected = if attempt <= 30 {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(
            response.status, expected,
            "login attempt {attempt}: {response:?}"
        );
        assert!(response.cookie.is_none());
    }
    let mut correct_credentials = request(
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username":"administrator", "password":PASSWORD})),
        None,
    );
    correct_credentials
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(peer_ip, 20_000)));
    let response = call(&app.router, correct_credentials).await;
    assert_eq!(
        response.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{response:?}"
    );
    assert!(response.cookie.is_none());
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM auth_attempts WHERE bucket = $1")
        .bind(token_hash(&peer_ip.to_string()))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attempts, 32);
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);

    let mut other_peer = request(
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username":"administrator", "password":PASSWORD})),
        None,
    );
    other_peer
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(
            IpAddr::from([192, 0, 2, 201]),
            20_001,
        )));
    let response = call(&app.router, other_peer).await;
    assert_eq!(response.status, StatusCode::OK, "{response:?}");
    assert!(response.cookie.is_some());
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM auth_attempts WHERE bucket = $1")
        .bind(token_hash(&peer_ip.to_string()))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        attempts, 32,
        "another peer must not reset the blocked bucket"
    );

    sqlx::query(
        "UPDATE auth_attempts SET window_start = now() - interval '16 minutes' WHERE bucket = $1",
    )
    .bind(token_hash(&peer_ip.to_string()))
    .execute(&pool)
    .await
    .unwrap();
    let mut after_window = request(
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username":"administrator", "password":PASSWORD})),
        None,
    );
    after_window
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(peer_ip, 20_002)));
    let response = call(&app.router, after_window).await;
    assert_eq!(response.status, StatusCode::OK, "{response:?}");
    assert!(response.cookie.is_some());
    let window: (i32, bool) = sqlx::query_as("SELECT attempts, window_start > now() - interval '1 minute' FROM auth_attempts WHERE bucket = $1")
        .bind(token_hash(&peer_ip.to_string()))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(window, (1, true));
}

#[sqlx::test(migrations = "./migrations")]
async fn audit_insert_failure_rolls_back_device_and_filtering_mutations(pool: PgPool) {
    let _auth_guard = AUTH_LOCK.lock().await;
    let app = TestApp::new(pool.clone());
    let cookie = admin(&app.router).await;
    let device = api(
        &app.router,
        Method::POST,
        "/api/v1/devices",
        Some(json!({"name":"Original device", "ip":"192.0.2.10"})),
        Some(&cookie),
    )
    .await;
    assert_eq!(device.status, StatusCode::CREATED, "{device:?}");
    let rule = api(
        &app.router,
        Method::POST,
        "/api/v1/filtering",
        Some(json!({"domain":"original.example", "kind":"block"})),
        Some(&cookie),
    )
    .await;
    assert_eq!(rule.status, StatusCode::CREATED, "{rule:?}");
    let device_id = Uuid::parse_str(device.body["id"].as_str().unwrap()).unwrap();
    let rule_id = Uuid::parse_str(rule.body["id"].as_str().unwrap()).unwrap();
    let device_path = format!("/api/v1/devices/{device_id}");
    let rule_path = format!("/api/v1/filtering/{rule_id}");
    let audit_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE FUNCTION hardening_reject_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'hardening forced audit failure'; END; $$")
        .execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER hardening_reject_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION hardening_reject_audit()")
        .execute(&pool).await.unwrap();
    let mutations = vec![
        (
            Method::POST,
            "/api/v1/devices",
            Some(json!({"name":"Must roll back", "ip":"192.0.2.11"})),
        ),
        (
            Method::PUT,
            device_path.as_str(),
            Some(json!({"name":"Must roll back", "ip":"192.0.2.12"})),
        ),
        (Method::DELETE, device_path.as_str(), None),
        (
            Method::POST,
            "/api/v1/filtering",
            Some(json!({"domain":"must-rollback.example", "kind":"allow"})),
        ),
        (
            Method::PUT,
            rule_path.as_str(),
            Some(json!({"domain":"must-rollback-update.example", "kind":"allow"})),
        ),
        (Method::DELETE, rule_path.as_str(), None),
    ];
    for (method, path, body) in mutations {
        let response = api(&app.router, method.clone(), path, body, Some(&cookie)).await;
        assert_eq!(
            response.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{method} {path}: {response:?}"
        );
        assert!(
            !response
                .body
                .to_string()
                .contains("hardening forced audit failure")
        );
        let persisted: (String, String) =
            sqlx::query_as("SELECT name, ip FROM devices WHERE id = $1")
                .bind(device_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(persisted, ("Original device".into(), "192.0.2.10".into()));
        let device_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(device_count, 1);
        let persisted: (String, String) =
            sqlx::query_as("SELECT domain, kind FROM filtering_rules WHERE id = $1")
                .bind(rule_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(persisted, ("original.example".into(), "block".into()));
        let rule_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM filtering_rules")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rule_count, 1);
        let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(audit_count, audit_before);
    }
    sqlx::query("DROP TRIGGER hardening_reject_audit ON audit_logs")
        .execute(&pool)
        .await
        .unwrap();
    let device = api(
        &app.router,
        Method::POST,
        "/api/v1/devices",
        Some(json!({"name":"Can commit", "ip":"192.0.2.11"})),
        Some(&cookie),
    )
    .await;
    assert_eq!(device.status, StatusCode::CREATED, "{device:?}");
    let rule = api(
        &app.router,
        Method::POST,
        "/api/v1/filtering",
        Some(json!({"domain":"must-rollback.example", "kind":"allow"})),
        Some(&cookie),
    )
    .await;
    assert_eq!(rule.status, StatusCode::CREATED, "{rule:?}");
    let audit_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(audit_after, audit_before + 2);
}

#[sqlx::test(migrations = "./migrations")]
async fn setup_guards_and_audit_failure_leave_bootstrap_retryable(pool: PgPool) {
    let _auth_guard = AUTH_LOCK.lock().await;
    let app = TestApp::new(pool.clone());
    for invalid_origin in [None, Some("https://untrusted.invalid")] {
        let mut guarded = request(
            Method::POST,
            "/api/v1/setup",
            Some(json!({"username":"administrator", "password":PASSWORD})),
            None,
        );
        if let Some(origin) = invalid_origin {
            guarded
                .headers_mut()
                .insert(header::ORIGIN, origin.parse().unwrap());
        } else {
            guarded.headers_mut().remove("x-hdns-request");
        }
        let response = call(&app.router, guarded).await;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{response:?}");
        assert!(response.cookie.is_none());
    }
    let attempts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_attempts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        attempts, 0,
        "request guards must run before authentication attempts"
    );
    sqlx::query("CREATE FUNCTION hardening_reject_setup_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'hardening setup audit failure'; END; $$")
        .execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER hardening_reject_setup_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION hardening_reject_setup_audit()")
        .execute(&pool).await.unwrap();
    let response = setup(&app.router, "administrator").await;
    assert_eq!(
        response.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{response:?}"
    );
    assert!(response.cookie.is_none());
    assert!(
        !response
            .body
            .to_string()
            .contains("hardening setup audit failure")
    );
    let persisted: (i64, i64, i64) = sqlx::query_as("SELECT (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM sessions), (SELECT COUNT(*) FROM audit_logs)")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(persisted, (0, 0, 0));
    let status = api(&app.router, Method::GET, "/api/v1/setup", None, None).await;
    assert_eq!(status.status, StatusCode::OK, "{status:?}");
    assert_eq!(status.body["required"], true);
    sqlx::query("DROP TRIGGER hardening_reject_setup_audit ON audit_logs")
        .execute(&pool)
        .await
        .unwrap();
    let cookie = admin(&app.router).await;
    let authenticated = api(
        &app.router,
        Method::GET,
        "/api/v1/auth/me",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(authenticated.status, StatusCode::OK, "{authenticated:?}");
    let persisted: (i64, i64, i64) = sqlx::query_as("SELECT (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM sessions), (SELECT COUNT(*) FROM audit_logs WHERE action = 'setup.complete')")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(persisted, (1, 1, 1));
}

#[sqlx::test(migrations = "./migrations")]
async fn https_configuration_issues_secure_httponly_strict_session_cookies(pool: PgPool) {
    let _auth_guard = AUTH_LOCK.lock().await;
    let origin = "https://hdns.example";
    let app = TestApp::with_config(pool, origin, true);
    let mut previous_cookie = None;
    for path in ["/api/v1/setup", "/api/v1/auth/login"] {
        let mut outgoing = request(
            Method::POST,
            path,
            Some(json!({"username":"administrator", "password":PASSWORD})),
            previous_cookie.as_deref(),
        );
        outgoing
            .headers_mut()
            .insert(header::ORIGIN, origin.parse().unwrap());
        let response = call(&app.router, outgoing).await;
        assert_eq!(response.status, StatusCode::OK, "{path}: {response:?}");
        let attributes: Vec<&str> = response
            .set_cookie
            .as_ref()
            .unwrap()
            .split(';')
            .map(str::trim)
            .collect();
        for attribute in [
            "Secure",
            "HttpOnly",
            "SameSite=Strict",
            "Path=/api",
            "Max-Age=43200",
        ] {
            assert!(
                attributes.contains(&attribute),
                "missing {attribute}: {response:?}"
            );
        }
        let cookie = response.cookie.unwrap();
        assert_ne!(Some(&cookie), previous_cookie.as_ref());
        let authenticated = api(
            &app.router,
            Method::GET,
            "/api/v1/auth/me",
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(authenticated.status, StatusCode::OK, "{authenticated:?}");
        previous_cookie = Some(cookie);
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn login_rotates_supplied_tokens_and_logout_revokes_only_the_server_session(pool: PgPool) {
    let _auth_guard = AUTH_LOCK.lock().await;
    let app = TestApp::new(pool.clone());
    let original_cookie = admin(&app.router).await;
    let injected_token = "f".repeat(64);
    let injected_cookie = format!("hdns_session={injected_token}");
    let failed = api(
        &app.router,
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username":"administrator", "password":"wrong-password"})),
        Some(&original_cookie),
    )
    .await;
    assert_eq!(failed.status, StatusCode::UNAUTHORIZED, "{failed:?}");
    assert!(failed.cookie.is_none());
    let failed_audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs JOIN users ON users.id = audit_logs.actor_id WHERE action = 'auth.login_failed' AND username = 'administrator'",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(failed_audits, 1);
    let mut issued_cookies = Vec::new();
    for supplied_cookie in [&injected_cookie, &original_cookie] {
        let response = api(
            &app.router,
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({"username":"administrator", "password":PASSWORD})),
            Some(supplied_cookie),
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "{response:?}");
        let cookie = response.cookie.unwrap();
        assert_ne!(&cookie, supplied_cookie);
        assert_ne!(cookie, injected_cookie);
        assert_ne!(cookie, original_cookie);
        let token = cookie.strip_prefix("hdns_session=").unwrap();
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let persisted: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessions JOIN users ON users.id = sessions.user_id WHERE token_hash = $1 AND username = 'administrator' AND expires_at > now()",
        ).bind(token_hash(token)).fetch_one(&pool).await.unwrap();
        assert_eq!(persisted, 1);
        issued_cookies.push(cookie);
    }
    assert_ne!(issued_cookies[0], issued_cookies[1]);
    let injected_sessions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
            .bind(token_hash(&injected_token))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(injected_sessions, 0);
    let revoked_cookie = &issued_cookies[1];
    let logout = api(
        &app.router,
        Method::POST,
        "/api/v1/auth/logout",
        None,
        Some(revoked_cookie),
    )
    .await;
    assert_eq!(logout.status, StatusCode::OK, "{logout:?}");
    let clearing_cookie = logout.set_cookie.as_ref().unwrap();
    assert!(clearing_cookie.starts_with("hdns_session=;"), "{logout:?}");
    assert!(
        clearing_cookie
            .split(';')
            .any(|attribute| attribute.trim() == "Max-Age=0")
    );
    let revoked_token = revoked_cookie.strip_prefix("hdns_session=").unwrap();
    let revoked_sessions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
            .bind(token_hash(revoked_token))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(revoked_sessions, 0);
    for path in ["/api/v1/auth/me", "/api/v1/dashboard", "/api/v1/audit"] {
        let replayed = api(&app.router, Method::GET, path, None, Some(revoked_cookie)).await;
        assert_eq!(
            replayed.status,
            StatusCode::UNAUTHORIZED,
            "{path}: {replayed:?}"
        );
    }
    for active_cookie in [&original_cookie, &issued_cookies[0]] {
        let authenticated = api(
            &app.router,
            Method::GET,
            "/api/v1/auth/me",
            None,
            Some(active_cookie),
        )
        .await;
        assert_eq!(authenticated.status, StatusCode::OK, "{authenticated:?}");
    }
    let auth_audits: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE action = 'auth.login'), COUNT(*) FILTER (WHERE action = 'auth.logout') FROM audit_logs JOIN users ON users.id = audit_logs.actor_id WHERE username = 'administrator'",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(auth_audits, (2, 1));
}

#[sqlx::test(migrations = "./migrations")]
async fn auth_audit_failure_preserves_password_and_sessions_until_retry(pool: PgPool) {
    let _auth_guard = AUTH_LOCK.lock().await;
    let app = TestApp::new(pool.clone());
    let original_cookie = admin(&app.router).await;
    let login = api(
        &app.router,
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username":"administrator", "password":PASSWORD})),
        None,
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{login:?}");
    let second_cookie = login.cookie.unwrap();
    let original_hash: String = sqlx::query_scalar("SELECT password_hash FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    let original_sessions: Vec<String> =
        sqlx::query_scalar("SELECT token_hash FROM sessions ORDER BY token_hash")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(original_sessions.len(), 2);
    let original_audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE FUNCTION hardening_reject_auth_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'hardening auth audit failure'; END; $$")
        .execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER hardening_reject_auth_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION hardening_reject_auth_audit()")
        .execute(&pool).await.unwrap();
    let changed_password = "hardening-updated-password";
    for (path, body) in [
        (
            "/api/v1/auth/login",
            Some(json!({"username":"administrator", "password":PASSWORD})),
        ),
        (
            "/api/v1/auth/password",
            Some(json!({"current_password":PASSWORD, "new_password":changed_password})),
        ),
        ("/api/v1/auth/logout", None),
    ] {
        let response = api(
            &app.router,
            Method::POST,
            path,
            body,
            Some(&original_cookie),
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{path}: {response:?}"
        );
        assert!(response.cookie.is_none());
        let persisted_hash: String = sqlx::query_scalar("SELECT password_hash FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(persisted_hash, original_hash, "{path}");
        let persisted_sessions: Vec<String> =
            sqlx::query_scalar("SELECT token_hash FROM sessions ORDER BY token_hash")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(persisted_sessions, original_sessions, "{path}");
        let persisted_audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(persisted_audits, original_audits, "{path}");
    }
    sqlx::query("DROP TRIGGER hardening_reject_auth_audit ON audit_logs")
        .execute(&pool)
        .await
        .unwrap();
    let changed = api(
        &app.router,
        Method::POST,
        "/api/v1/auth/password",
        Some(json!({"current_password":PASSWORD, "new_password":changed_password})),
        Some(&original_cookie),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{changed:?}");
    let renewed_cookie = changed.cookie.unwrap();
    assert_ne!(renewed_cookie, original_cookie);
    assert_ne!(renewed_cookie, second_cookie);
    for revoked_cookie in [&original_cookie, &second_cookie] {
        let response = api(
            &app.router,
            Method::GET,
            "/api/v1/auth/me",
            None,
            Some(revoked_cookie),
        )
        .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{response:?}");
    }
    let active = api(
        &app.router,
        Method::GET,
        "/api/v1/auth/me",
        None,
        Some(&renewed_cookie),
    )
    .await;
    assert_eq!(active.status, StatusCode::OK, "{active:?}");
    let remaining_sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(remaining_sessions, 1);
    let password_audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs JOIN users ON users.id = audit_logs.actor_id WHERE action = 'auth.password_changed' AND username = 'administrator'")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(password_audits, 1);
    let persisted_hash: String = sqlx::query_scalar("SELECT password_hash FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_ne!(persisted_hash, original_hash);
    let old_password = api(
        &app.router,
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username":"administrator", "password":PASSWORD})),
        None,
    )
    .await;
    assert_eq!(
        old_password.status,
        StatusCode::UNAUTHORIZED,
        "{old_password:?}"
    );
    let new_password = api(
        &app.router,
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username":"administrator", "password":changed_password})),
        None,
    )
    .await;
    assert_eq!(new_password.status, StatusCode::OK, "{new_password:?}");
}

#[sqlx::test(migrations = "./migrations")]
async fn expired_session_is_rejected_and_login_issues_an_independent_session(pool: PgPool) {
    let _auth_guard = AUTH_LOCK.lock().await;
    let app = TestApp::new(pool.clone());
    let expired_cookie = admin(&app.router).await;
    let expired_token = expired_cookie.strip_prefix("hdns_session=").unwrap();
    let expired = sqlx::query(
        "UPDATE sessions SET expires_at = now() - interval '1 minute' WHERE token_hash = $1",
    )
    .bind(token_hash(expired_token))
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(expired.rows_affected(), 1);
    for path in [
        "/api/v1/auth/me",
        "/api/v1/dashboard",
        "/api/v1/devices",
        "/api/v1/audit",
    ] {
        let response = api(&app.router, Method::GET, path, None, Some(&expired_cookie)).await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "{path}: {response:?}"
        );
        assert!(response.cookie.is_none());
    }
    let response = api(
        &app.router,
        Method::POST,
        "/api/v1/devices",
        Some(json!({"name":"Expired session", "ip":"192.0.2.44"})),
        Some(&expired_cookie),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{response:?}");
    let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(devices, 0);
    let response = api(
        &app.router,
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username":"administrator", "password":PASSWORD})),
        None,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{response:?}");
    let renewed_cookie = response.cookie.unwrap();
    assert_ne!(renewed_cookie, expired_cookie);
    let authenticated = api(
        &app.router,
        Method::GET,
        "/api/v1/auth/me",
        None,
        Some(&renewed_cookie),
    )
    .await;
    assert_eq!(authenticated.status, StatusCode::OK, "{authenticated:?}");
    let rejected = api(
        &app.router,
        Method::GET,
        "/api/v1/auth/me",
        None,
        Some(&expired_cookie),
    )
    .await;
    assert_eq!(rejected.status, StatusCode::UNAUTHORIZED, "{rejected:?}");
    let old_sessions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
            .bind(token_hash(expired_token))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        old_sessions, 0,
        "successful login must remove expired sessions"
    );
}
