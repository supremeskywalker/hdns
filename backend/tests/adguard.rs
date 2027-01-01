use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Query, State},
    http::{Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hdns::{AppState, config::Config, security::Crypto};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::{net::TcpListener, task::JoinHandle};
use tower::ServiceExt;
use uuid::Uuid;

const ENGINE_USERNAME: &str = "mock-adguard-username";
const ENGINE_PASSWORD: &str = "mock-adguard-password-not-for-real-infrastructure";
const REMOTE_ERROR_MARKER: &str = "private-upstream-response-must-not-escape";
const MANAGED_BEGIN: &str = "! BEGIN HDNS MANAGED RULES";
const MANAGED_END: &str = "! END HDNS MANAGED RULES";

#[derive(Clone, Copy, PartialEq)]
enum QueryFault {
    None,
    MalformedRecord,
    PartialFirstPage,
    PartialLaterPage,
}

struct MockData {
    querylog: Vec<Value>,
    query_requests: Vec<HashMap<String, String>>,
    user_rules: Vec<String>,
    writes: Vec<Vec<String>>,
    requests: Vec<(Method, String)>,
    authentication_failures: usize,
    unavailable: bool,
    status_delay: Duration,
    query_fault: QueryFault,
}

struct MockAdGuard {
    url: String,
    data: Arc<Mutex<MockData>>,
    task: JoinHandle<()>,
}

impl MockAdGuard {
    async fn start(now: OffsetDateTime) -> Self {
        let querylog = vec![
            json!({
                "question": {"name": "Ads.Example.test.", "type": "A", "class": "IN"},
                "time": hdns::timestamp::cursor(now - time::Duration::seconds(5)),
                "elapsedMs": "1.25",
                "client": "192.0.2.10",
                "reason": "FilteredBlackList",
                "status": "NOERROR",
                "answer": [],
            }),
            json!({
                "question": {"name": "safe.example.test", "type": "AAAA", "class": "IN"},
                "time": hdns::timestamp::cursor(now - time::Duration::seconds(10)),
                "elapsedMs": "2.75",
                "client": "192.0.2.10",
                "reason": "NotFilteredNotFound",
                "status": "NOERROR",
                "answer": [{"type": "AAAA", "value": "2001:db8::1", "ttl": 60}],
            }),
        ];
        let data = Arc::new(Mutex::new(MockData {
            querylog,
            query_requests: Vec::new(),
            user_rules: vec![
                "! foreign user rules".into(),
                "||foreign.example^".into(),
                "@@||foreign-allowed.example^".into(),
                MANAGED_BEGIN.into(),
                "||stale-hdns.example^".into(),
                MANAGED_END.into(),
                "! preserve trailing comment".into(),
            ],
            writes: Vec::new(),
            requests: Vec::new(),
            authentication_failures: 0,
            unavailable: false,
            status_delay: Duration::ZERO,
            query_fault: QueryFault::None,
        }));
        let app = Router::new()
            .route("/control/status", get(mock_status))
            .route("/control/querylog", get(mock_querylog))
            .route("/control/filtering/status", get(mock_filtering_status))
            .route("/control/filtering/set_rules", post(mock_set_rules))
            .layer(middleware::from_fn_with_state(data.clone(), mock_auth))
            .with_state(data.clone());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        assert_eq!(address.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            url: format!("http://{address}"),
            data,
            task,
        }
    }
}

impl Drop for MockAdGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn mock_auth(
    State(data): State<Arc<Mutex<MockData>>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let expected = format!(
        "Basic {}",
        STANDARD.encode(format!("{ENGINE_USERNAME}:{ENGINE_PASSWORD}"))
    );
    let authenticated = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(expected.as_str());
    let unavailable = {
        let mut data = data.lock().unwrap();
        data.requests
            .push((request.method().clone(), request.uri().path().to_owned()));
        if !authenticated {
            data.authentication_failures += 1;
        }
        data.unavailable
    };
    if !authenticated {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if unavailable {
        return (
            StatusCode::BAD_GATEWAY,
            format!("{REMOTE_ERROR_MARKER}: {ENGINE_USERNAME}:{ENGINE_PASSWORD}"),
        )
            .into_response();
    }
    next.run(request).await
}

async fn mock_status(State(data): State<Arc<Mutex<MockData>>>) -> Json<Value> {
    let delay = data.lock().unwrap().status_delay;
    tokio::time::sleep(delay).await;
    Json(json!({"running": true, "protection_enabled": true, "version": "v0.107.0-mock"}))
}

async fn mock_querylog(
    State(data): State<Arc<Mutex<MockData>>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut data = data.lock().unwrap();
    let older_page = query.contains_key("older_than");
    data.query_requests.push(query);
    if data.query_fault == QueryFault::PartialFirstPage
        || (older_page && data.query_fault == QueryFault::PartialLaterPage)
    {
        return (
            [(header::CONTENT_TYPE, "application/json")],
            format!("{{\"data\":[{{\"private\":\"{REMOTE_ERROR_MARKER}:{ENGINE_PASSWORD}"),
        )
            .into_response();
    }
    if older_page {
        Json(json!({"data": [], "oldest": null})).into_response()
    } else {
        let mut records = data.querylog.clone();
        if data.query_fault == QueryFault::MalformedRecord {
            records[1].as_object_mut().unwrap().remove("elapsedMs");
            records[1]["private"] = json!(format!("{REMOTE_ERROR_MARKER}:{ENGINE_PASSWORD}"));
        }
        Json(json!({
            "data": records,
            "oldest": data.querylog.last().unwrap()["time"],
        }))
        .into_response()
    }
}

async fn mock_filtering_status(State(data): State<Arc<Mutex<MockData>>>) -> Json<Value> {
    Json(json!({"user_rules": data.lock().unwrap().user_rules}))
}

#[derive(Deserialize)]
struct RulesRequest {
    rules: Vec<String>,
}

async fn mock_set_rules(
    State(data): State<Arc<Mutex<MockData>>>,
    Json(request): Json<RulesRequest>,
) -> Json<Value> {
    let mut data = data.lock().unwrap();
    data.user_rules = request.rules.clone();
    data.writes.push(request.rules);
    Json(json!({"status": "OK"}))
}

struct TestKey(PathBuf);

impl Drop for TestKey {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn app_state(pool: PgPool) -> (AppState, TestKey) {
    let key = TestKey(std::env::temp_dir().join(format!("hdns-adguard-{}.key", Uuid::new_v4())));
    let state = AppState {
        db: pool,
        crypto: Arc::new(Crypto::load_or_create(&key.0).unwrap()),
        http: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap(),
        config: Arc::new(Config {
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 8080,
            database_url: String::new(),
            encryption_key_file: key.0.clone(),
            public_origin: "http://localhost:8080".into(),
            secure_cookies: false,
        }),
    };
    (state, key)
}

struct ApiResponse {
    status: StatusCode,
    body: Value,
    cookie: Option<String>,
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
    cookie: Option<&str>,
) -> ApiResponse {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("x-hdns-request", "1")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(Body::from(
                    body.map(|value| value.to_string()).unwrap_or_default(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let cookie = response.headers().get(header::SET_COOKIE).map(|value| {
        value
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    });
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    ApiResponse {
        status,
        body: serde_json::from_slice(&bytes).unwrap(),
        cookie,
    }
}

async fn successful(
    app: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
    cookie: &str,
    expected: StatusCode,
) -> Value {
    let response = call(app, method, path, body, Some(cookie)).await;
    assert_eq!(response.status, expected, "{}", response.body);
    response.body
}

fn assert_redacted(value: &Value) {
    let serialized = value.to_string();
    for secret in [ENGINE_USERNAME, ENGINE_PASSWORD, REMOTE_ERROR_MARKER] {
        assert!(
            !serialized.contains(secret),
            "Provider details leaked in API response"
        );
    }
    for field in ["credentials", "username", "password"] {
        assert!(!serialized.contains(&format!("\"{field}\":")));
    }
}

struct TestContext {
    app: Router,
    cookie: String,
    path: String,
    integration_id: Uuid,
    mock: MockAdGuard,
    _key: TestKey,
}

async fn test_context(pool: PgPool) -> TestContext {
    let now = sqlx::query_scalar::<_, OffsetDateTime>("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mock = MockAdGuard::start(now).await;
    let (state, key) = app_state(pool);
    let app = hdns::router(state);
    let setup = call(
        &app,
        Method::POST,
        "/api/v1/setup",
        Some(json!({"username": "administrator", "password": "adguard-test-admin-password"})),
        None,
    )
    .await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.body);
    let cookie = setup.cookie.unwrap();
    let integration = successful(
        &app,
        Method::POST,
        "/api/v1/integrations",
        Some(json!({
            "name": "Loopback failure mock", "url": mock.url,
            "username": ENGINE_USERNAME, "password": ENGINE_PASSWORD,
        })),
        &cookie,
        StatusCode::CREATED,
    )
    .await;
    let integration_id = Uuid::parse_str(integration["id"].as_str().unwrap()).unwrap();
    TestContext {
        app,
        cookie,
        path: format!("/api/v1/integrations/{integration_id}"),
        integration_id,
        mock,
        _key: key,
    }
}

async fn assert_failed_sync_is_atomic(pool: &PgPool, integration_id: Uuid) {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM dns_queries WHERE integration_id=$1")
        .bind(integration_id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    let status: (String, Option<OffsetDateTime>, Option<String>, String) = sqlx::query_as(
        "SELECT status,last_sync,sync_cursor,last_error FROM integrations WHERE id=$1",
    )
    .bind(integration_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(status.0, "error");
    assert!(status.1.is_none());
    assert!(status.2.is_none());
    assert_eq!(
        status.3,
        "Query log sync failed; check engine availability and credentials"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn adguard_partial_and_malformed_querylogs_rollback_then_retry_cleanly(pool: PgPool) {
    let context = test_context(pool.clone()).await;
    successful(
        &context.app,
        Method::POST,
        "/api/v1/devices",
        Some(json!({"name": "Rollback client", "ip": "192.0.2.10"})),
        &context.cookie,
        StatusCode::CREATED,
    )
    .await;
    for (fault, expected_error, expected_requests) in [
        (
            QueryFault::MalformedRecord,
            "DNS engine returned a malformed query log record",
            1,
        ),
        (
            QueryFault::PartialFirstPage,
            "DNS engine returned an invalid response",
            1,
        ),
        (
            QueryFault::PartialLaterPage,
            "DNS engine returned an invalid response",
            2,
        ),
    ] {
        {
            let mut data = context.mock.data.lock().unwrap();
            data.query_fault = fault;
            data.query_requests.clear();
        }
        let response = call(
            &context.app,
            Method::POST,
            &format!("{}/sync", context.path),
            None,
            Some(&context.cookie),
        )
        .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response.body["error"], expected_error);
        assert_redacted(&response.body);
        assert_failed_sync_is_atomic(&pool, context.integration_id).await;
        let last_seen: Option<OffsetDateTime> =
            sqlx::query_scalar("SELECT last_seen FROM devices WHERE ip='192.0.2.10'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(last_seen.is_none());
        let analytics = successful(
            &context.app,
            Method::GET,
            "/api/v1/analytics",
            None,
            &context.cookie,
            StatusCode::OK,
        )
        .await;
        assert_eq!(analytics["total_queries"], 0);
        let data = context.mock.data.lock().unwrap();
        assert_eq!(data.query_requests.len(), expected_requests);
        assert!(data.writes.is_empty());
        assert!(
            data.requests
                .iter()
                .all(|(method, _)| *method == Method::GET)
        );
    }
    context.mock.data.lock().unwrap().query_fault = QueryFault::None;
    for expected_inserted in [2, 0] {
        let response = successful(
            &context.app,
            Method::POST,
            &format!("{}/sync", context.path),
            None,
            &context.cookie,
            StatusCode::OK,
        )
        .await;
        assert_eq!(response["inserted"], expected_inserted);
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM dns_queries")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 2);
    let last_seen: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT last_seen FROM devices WHERE ip='192.0.2.10'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(last_seen.is_some());
    let listed = successful(
        &context.app,
        Method::GET,
        "/api/v1/integrations",
        None,
        &context.cookie,
        StatusCode::OK,
    )
    .await;
    assert_eq!(listed[0]["status"], "connected");
    assert!(listed[0]["last_error"].is_null());
    assert_redacted(&listed);
}

#[sqlx::test(migrations = "./migrations")]
async fn adguard_upstream_errors_do_not_commit_queries_or_write_remote_rules(pool: PgPool) {
    let context = test_context(pool.clone()).await;
    let original_rules = context.mock.data.lock().unwrap().user_rules.clone();
    context.mock.data.lock().unwrap().unavailable = true;
    let sync = call(
        &context.app,
        Method::POST,
        &format!("{}/sync", context.path),
        None,
        Some(&context.cookie),
    )
    .await;
    assert_eq!(sync.status, StatusCode::BAD_REQUEST);
    assert_eq!(sync.body["error"], "DNS engine returned HTTP 502");
    assert_redacted(&sync.body);
    assert_failed_sync_is_atomic(&pool, context.integration_id).await;
    let apply = call(
        &context.app,
        Method::POST,
        &format!("{}/apply", context.path),
        Some(json!({"confirm": true})),
        Some(&context.cookie),
    )
    .await;
    assert_eq!(apply.status, StatusCode::BAD_REQUEST);
    assert_eq!(apply.body["error"], "DNS engine returned HTTP 502");
    assert_redacted(&apply.body);
    let listed = successful(
        &context.app,
        Method::GET,
        "/api/v1/integrations",
        None,
        &context.cookie,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        listed[0]["last_error"],
        "Filtering apply failed; verify engine state before retrying"
    );
    assert_redacted(&listed);
    let data = context.mock.data.lock().unwrap();
    assert_eq!(data.authentication_failures, 0);
    assert_eq!(data.user_rules, original_rules);
    assert!(data.writes.is_empty());
    assert!(
        data.requests
            .iter()
            .all(|(method, _)| *method == Method::GET)
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn adguard_timeout_is_bounded_sanitized_and_does_not_write_rules(pool: PgPool) {
    let context = test_context(pool.clone()).await;
    context.mock.data.lock().unwrap().status_delay = Duration::from_secs(30);
    let started = tokio::time::Instant::now();
    let response = tokio::time::timeout(
        Duration::from_secs(25),
        call(
            &context.app,
            Method::POST,
            &format!("{}/test", context.path),
            None,
            Some(&context.cookie),
        ),
    )
    .await
    .expect("DNS engine timeout must complete before the outer safety deadline");
    assert!(started.elapsed() >= Duration::from_secs(14));
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        response.body["error"],
        "DNS engine request failed; check connectivity and credentials"
    );
    assert_redacted(&response.body);
    assert!(!response.body.to_string().contains(&context.mock.url));
    let listed = successful(
        &context.app,
        Method::GET,
        "/api/v1/integrations",
        None,
        &context.cookie,
        StatusCode::OK,
    )
    .await;
    assert_eq!(listed[0]["status"], "error");
    assert_eq!(
        listed[0]["last_error"],
        "Connection test failed; check engine availability and credentials"
    );
    assert_redacted(&listed);
    let data = context.mock.data.lock().unwrap();
    assert_eq!(data.requests, vec![(Method::GET, "/control/status".into())]);
    assert_eq!(data.authentication_failures, 0);
    assert!(data.writes.is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn adguard_sync_deduplicates_and_only_confirmed_apply_changes_mock_rules(pool: PgPool) {
    let now = sqlx::query_scalar::<_, OffsetDateTime>("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mock = MockAdGuard::start(now).await;
    let (state, _key) = app_state(pool.clone());
    let crypto = state.crypto.clone();
    let app = hdns::router(state);
    let setup = call(
        &app,
        Method::POST,
        "/api/v1/setup",
        Some(json!({"username": "administrator", "password": "adguard-test-admin-password"})),
        None,
    )
    .await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.body);
    let cookie = setup.cookie.unwrap();
    let integration = successful(
        &app,
        Method::POST,
        "/api/v1/integrations",
        Some(json!({
            "name": "Local Axum mock only", "engine": "adguard_home", "url": mock.url,
            "username": ENGINE_USERNAME, "password": ENGINE_PASSWORD,
        })),
        &cookie,
        StatusCode::CREATED,
    )
    .await;
    assert_redacted(&integration);
    assert_eq!(integration["url"], format!("{}/", mock.url));
    let integration_id = Uuid::parse_str(integration["id"].as_str().unwrap()).unwrap();
    let path = format!("/api/v1/integrations/{integration_id}");
    let encrypted: String = sqlx::query_scalar("SELECT credentials FROM integrations WHERE id=$1")
        .bind(integration_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(encrypted.starts_with("v1:"));
    assert!(!encrypted.contains(ENGINE_PASSWORD));
    assert!(!encrypted.contains(ENGINE_USERNAME));
    let decrypted: Value = serde_json::from_str(&crypto.decrypt(&encrypted).unwrap()).unwrap();
    assert_eq!(
        decrypted,
        json!({"username": ENGINE_USERNAME, "password": ENGINE_PASSWORD})
    );
    let listed = successful(
        &app,
        Method::GET,
        "/api/v1/integrations",
        None,
        &cookie,
        StatusCode::OK,
    )
    .await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_redacted(&listed);
    assert!(!listed.to_string().contains(&encrypted));
    assert!(mock.data.lock().unwrap().requests.is_empty());

    let status = successful(
        &app,
        Method::POST,
        &format!("{path}/test"),
        None,
        &cookie,
        StatusCode::OK,
    )
    .await;
    assert_eq!(status["running"], true);
    assert_eq!(status["protection_enabled"], true);
    for expected_inserted in [2, 0] {
        let sync = successful(
            &app,
            Method::POST,
            &format!("{path}/sync"),
            None,
            &cookie,
            StatusCode::OK,
        )
        .await;
        assert_eq!(sync["integration_id"], integration_id.to_string());
        assert_eq!(sync["inserted"], expected_inserted);
        assert_eq!(sync["backfill_pending"], false);
        assert!(sync["next_cursor"].is_null());
    }
    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*),count(DISTINCT source_id),count(*) FILTER (WHERE blocked) FROM dns_queries WHERE integration_id=$1"
    ).bind(integration_id).fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (2, 2, 1));
    let records: Vec<(String, String, bool, f64, Value)> = sqlx::query_as(
        "SELECT domain,record_type,blocked,elapsed_ms,response FROM dns_queries ORDER BY occurred_at DESC"
    ).fetch_all(&pool).await.unwrap();
    assert_eq!(
        (&records[0].0, &records[0].1, records[0].2),
        (&"ads.example.test".to_owned(), &"A".to_owned(), true)
    );
    assert_eq!(records[0].3, 1.25);
    assert_eq!(records[0].4["reason"], "FilteredBlackList");
    assert_eq!(
        (&records[1].0, &records[1].1, records[1].2),
        (&"safe.example.test".to_owned(), &"AAAA".to_owned(), false)
    );
    assert_eq!(records[1].4["reason"], "NotFilteredNotFound");
    let analytics = successful(
        &app,
        Method::GET,
        "/api/v1/analytics?period=24h",
        None,
        &cookie,
        StatusCode::OK,
    )
    .await;
    assert_eq!(analytics["total_queries"], 2);
    assert_eq!(analytics["blocked_queries"], 1);
    assert_eq!(analytics["allowed_queries"], 1);
    assert_eq!(analytics["block_percentage"], 50.0);
    assert_eq!(analytics["integration_count"], 1);
    assert!(!analytics["last_sync"].is_null());
    assert_eq!(analytics["top_clients"][0]["queries"], 2);
    assert_eq!(
        analytics["top_blocked_domains"][0]["domain"],
        "ads.example.test"
    );
    {
        let data = mock.data.lock().unwrap();
        assert_eq!(data.query_requests.len(), 3);
        assert!(
            data.query_requests
                .iter()
                .all(|query| query.get("limit").map(String::as_str) == Some("500"))
        );
        assert!(!data.query_requests[0].contains_key("older_than"));
        assert_eq!(
            data.query_requests[1]["older_than"],
            data.querylog[1]["time"].as_str().unwrap()
        );
        assert!(!data.query_requests[2].contains_key("older_than"));
        assert!(data.writes.is_empty());
    }

    for (domain, kind) in [
        ("ads.example.test", "block"),
        ("safe.example.test", "allow"),
    ] {
        successful(
            &app,
            Method::POST,
            "/api/v1/filtering",
            Some(json!({"domain": domain, "kind": kind})),
            &cookie,
            StatusCode::CREATED,
        )
        .await;
    }
    let policy = successful(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({
            "name": "Mock device draft", "categories": [],
            "rules": ["||games.example.test^", "@@||school.example.test^"],
        })),
        &cookie,
        StatusCode::CREATED,
    )
    .await;
    successful(
        &app,
        Method::POST,
        "/api/v1/devices",
        Some(json!({
            "name": "Documentation-only client", "ip": "192.0.2.10", "policy_id": policy["id"],
        })),
        &cookie,
        StatusCode::CREATED,
    )
    .await;
    let requests_before = mock.data.lock().unwrap().requests.len();
    let denied = call(
        &app,
        Method::POST,
        &format!("{path}/apply"),
        Some(json!({"confirm": false})),
        Some(&cookie),
    )
    .await;
    assert_eq!(denied.status, StatusCode::BAD_REQUEST);
    assert_eq!(mock.data.lock().unwrap().requests.len(), requests_before);
    let applied = successful(
        &app,
        Method::POST,
        &format!("{path}/apply"),
        Some(json!({"confirm": true})),
        &cookie,
        StatusCode::OK,
    )
    .await;
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["changed"], true);
    assert_eq!(applied["managed_rules"], 4);
    let expected_rules: Vec<String> = [
        "! foreign user rules",
        "||foreign.example^",
        "@@||foreign-allowed.example^",
        MANAGED_BEGIN,
        "@@||safe.example.test^",
        "@@||school.example.test^$client=192.0.2.10",
        "||ads.example.test^",
        "||games.example.test^$client=192.0.2.10",
        MANAGED_END,
        "! preserve trailing comment",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    {
        let data = mock.data.lock().unwrap();
        assert_eq!(data.writes, vec![expected_rules.clone()]);
        assert_eq!(data.user_rules, expected_rules);
        assert_eq!(
            data.requests
                .iter()
                .filter(|(_, path)| path == "/control/filtering/status")
                .count(),
            2
        );
    }
    let reapplied = successful(
        &app,
        Method::POST,
        &format!("{path}/apply"),
        Some(json!({"confirm": true})),
        &cookie,
        StatusCode::OK,
    )
    .await;
    assert_eq!(reapplied["changed"], false);
    assert_eq!(mock.data.lock().unwrap().writes.len(), 1);

    mock.data.lock().unwrap().unavailable = true;
    let failure = call(
        &app,
        Method::POST,
        &format!("{path}/test"),
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(failure.status, StatusCode::BAD_REQUEST);
    assert_eq!(failure.body["error"], "DNS engine returned HTTP 502");
    assert_redacted(&failure.body);
    let listed = successful(
        &app,
        Method::GET,
        "/api/v1/integrations",
        None,
        &cookie,
        StatusCode::OK,
    )
    .await;
    assert_eq!(listed[0]["status"], "error");
    assert_eq!(
        listed[0]["last_error"],
        "Connection test failed; check engine availability and credentials"
    );
    assert_redacted(&listed);
    let stored_error: String =
        sqlx::query_scalar("SELECT last_error FROM integrations WHERE id=$1")
            .bind(integration_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!stored_error.contains(REMOTE_ERROR_MARKER));
    assert!(!stored_error.contains(ENGINE_PASSWORD));
    let data = mock.data.lock().unwrap();
    assert_eq!(data.authentication_failures, 0);
    assert_eq!(data.writes.len(), 1);
    assert!(
        data.requests
            .iter()
            .filter(|(method, _)| *method == Method::POST)
            .all(|(_, path)| path == "/control/filtering/set_rules")
    );
}
