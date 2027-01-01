use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use hdns::{AppState, config::Config, security::Crypto};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::{net::IpAddr, path::PathBuf, sync::Arc};
use tower::ServiceExt;
use uuid::Uuid;

fn state(pool: PgPool) -> AppState {
    let path: PathBuf = std::env::temp_dir().join(format!("hdns-test-{}.key", Uuid::new_v4()));
    AppState {
        db: pool,
        crypto: Arc::new(Crypto::load_or_create(&path).unwrap()),
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap(),
        config: Arc::new(Config {
            host: IpAddr::from([127, 0, 0, 1]),
            port: 8080,
            database_url: String::new(),
            encryption_key_file: path,
            public_origin: "http://localhost:8080".into(),
            secure_cookies: false,
        }),
    }
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
    cookie: Option<&str>,
) -> (StatusCode, Value, Option<String>) {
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
            .to_string()
    });
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let result = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"body":String::from_utf8_lossy(&bytes)}));
    (status, result, cookie)
}

async fn admin(app: &Router) -> String {
    static SETUP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _setup = SETUP_LOCK.lock().await;
    let (status, body, cookie) = call(
        app,
        Method::POST,
        "/api/v1/setup",
        Some(json!({"username":"administrator","password":"integration-test-password"})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    cookie.unwrap()
}

#[sqlx::test(migrations = "./migrations")]
async fn setup_authentication_and_csrf_are_enforced(pool: PgPool) {
    let app = hdns::router(state(pool.clone()));
    assert_eq!(
        call(&app, Method::GET, "/api/v1/health", None, None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, Method::GET, "/api/v1/dashboard", None, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"username":"admin","password":"long-enough-password"}"#,
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let cookie = admin(&app).await;
    assert_eq!(
        call(&app, Method::GET, "/api/v1/setup", None, None).await.1["required"],
        false
    );
    assert_eq!(
        call(
            &app,
            Method::POST,
            "/api/v1/setup",
            Some(json!({"username":"other","password":"long-enough-password"})),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&app, Method::GET, "/api/v1/auth/me", None, Some(&cookie))
            .await
            .1["username"],
        "administrator"
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/devices")
        .header("x-hdns-request", "1")
        .header(header::ORIGIN, "https://untrusted.invalid")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({"username":"administrator","password":"wrong-password"})),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (status,_,new_cookie) = call(&app,Method::POST,"/api/v1/auth/password",Some(json!({"current_password":"integration-test-password","new_password":"updated-secure-password"})),Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        call(&app, Method::GET, "/api/v1/auth/me", None, Some(&cookie))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let new_cookie = new_cookie.unwrap();
    call(
        &app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(json!({})),
        Some(&new_cookie),
    )
    .await;
    assert_eq!(
        call(
            &app,
            Method::GET,
            "/api/v1/auth/me",
            None,
            Some(&new_cookie)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(hash.starts_with("$argon2id$"));
}

#[sqlx::test(migrations = "./migrations")]
async fn migrations_and_key_reload_preserve_existing_installation(pool: PgPool) {
    let original = state(pool.clone());
    let key_path = original.config.encryption_key_file.clone();
    let encrypted = original.crypto.encrypt("isolated-test-secret").unwrap();
    let app = hdns::router(original);
    let cookie = admin(&app).await;
    let (status, device, _) = call(
        &app,
        Method::POST,
        "/api/v1/devices",
        Some(json!({"name":"Persistent device","ip":"192.0.2.99","policy_id":null})),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{device}");
    for _ in 0..2 {
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    }
    let reloaded = Crypto::load_or_create(&key_path).unwrap();
    assert_eq!(
        reloaded.decrypt(&encrypted).unwrap(),
        "isolated-test-secret"
    );
    let app = hdns::router(state(pool.clone()));
    let (status, devices, _) =
        call(&app, Method::GET, "/api/v1/devices", None, Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(devices[0]["id"], device["id"]);
    assert_eq!(
        call(&app, Method::GET, "/api/v1/setup", None, None).await.1["required"],
        false
    );
    let applied: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE success")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(applied, 3);
}

#[sqlx::test(migrations = "./migrations")]
async fn filtering_lifecycle_preserves_contract_and_persists_changes(pool: PgPool) {
    let app = hdns::router(state(pool.clone()));
    let cookie = admin(&app).await;
    let mut rule_ids = Vec::new();
    for (domain, kind) in [("ADS.Example.", "block"), ("trusted.example", "allow")] {
        let (status, rule, _) = call(
            &app,
            Method::POST,
            "/api/v1/filtering",
            Some(json!({"domain":domain,"kind":kind})),
            Some(&cookie),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{rule}");
        rule_ids.push(rule["id"].as_str().unwrap().to_owned());
    }
    for (suffix, expected) in [
        ("", 2),
        ("?kind=all", 2),
        ("?kind=allow", 1),
        ("?kind=block", 1),
        ("?kind=all&search=ads", 1),
    ] {
        let (status, rules, _) = call(
            &app,
            Method::GET,
            &format!("/api/v1/filtering{suffix}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rules}");
        assert_eq!(rules.as_array().unwrap().len(), expected);
    }
    for invalid in ["", "invalid", "ALL", "allow%27%20OR%201%3D1--"] {
        assert_eq!(
            call(
                &app,
                Method::GET,
                &format!("/api/v1/filtering?kind={invalid}"),
                None,
                Some(&cookie)
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    let path = format!("/api/v1/filtering/{}", rule_ids[0]);
    for method in [Method::POST, Method::PUT] {
        let target = if method == Method::POST {
            "/api/v1/filtering"
        } else {
            &path
        };
        assert_eq!(
            call(
                &app,
                method,
                target,
                Some(json!({"domain":"ads.example","kind":"all"})),
                Some(&cookie)
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        call(
            &app,
            Method::PUT,
            &path,
            Some(json!({"domain":"trusted.example","kind":"allow"})),
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, updated, _) = call(
        &app,
        Method::PUT,
        &path,
        Some(json!({"domain":"New.Example.","kind":"allow"})),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["domain"], "new.example");
    assert_eq!(updated["kind"], "allow");
    let persisted: (String, String) =
        sqlx::query_as("SELECT domain, kind FROM filtering_rules WHERE id = $1")
            .bind(Uuid::parse_str(&rule_ids[0]).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(persisted, ("new.example".into(), "allow".into()));
    assert_eq!(
        call(&app, Method::DELETE, &path, None, Some(&cookie))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, Method::DELETE, &path, None, Some(&cookie))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &app,
            Method::PUT,
            &path,
            Some(json!({"domain":"new.example","kind":"block"})),
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM filtering_rules")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(remaining, 1);
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE action LIKE 'filtering.%' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        actions,
        [
            "filtering.create",
            "filtering.create",
            "filtering.update",
            "filtering.delete"
        ]
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn configuration_crud_validates_and_audits(pool: PgPool) {
    let app = hdns::router(state(pool));
    let cookie = admin(&app).await;
    let (status,policy,_) = call(&app,Method::POST,"/api/v1/policies",Some(json!({"name":"Workstations","description":"Test policy","categories":[],"rules":["||tracker.example^"]})),Some(&cookie)).await;
    assert_eq!(status, StatusCode::CREATED, "{policy}");
    let policy_id = policy["id"].as_str().unwrap();
    let (status, device, _) = call(
        &app,
        Method::POST,
        "/api/v1/devices",
        Some(json!({"name":"Laptop","ip":"192.0.2.10","policy_id":policy_id})),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{device}");
    assert_eq!(
        call(
            &app,
            Method::POST,
            "/api/v1/devices",
            Some(json!({"name":"Bad","ip":"not-an-ip"})),
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &app,
            Method::DELETE,
            &format!("/api/v1/policies/{policy_id}"),
            None,
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, rule, _) = call(
        &app,
        Method::POST,
        "/api/v1/filtering",
        Some(json!({"domain":"ADS.Example.","kind":"block"})),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rule}");
    assert_eq!(rule["domain"], "ads.example");
    assert_eq!(
        call(
            &app,
            Method::POST,
            "/api/v1/filtering",
            Some(json!({"domain":"https://example.com","kind":"block"})),
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &app,
            Method::POST,
            "/api/v1/filtering",
            Some(json!({"domain":"ads.example","kind":"allow"})),
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(
            &app,
            Method::GET,
            "/api/v1/filtering?search=ADS",
            None,
            Some(&cookie)
        )
        .await
        .1
        .as_array()
        .unwrap()
        .len(),
        1
    );
    let (status, settings, _) = call(
        &app,
        Method::PUT,
        "/api/v1/settings",
        Some(json!({"retention_days":14,"sync_interval_seconds":120})),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{settings}");
    assert_eq!(settings["retention_days"], 14);
    assert_eq!(
        call(
            &app,
            Method::PUT,
            "/api/v1/settings",
            Some(json!({"retention_days":0,"sync_interval_seconds":1})),
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let device_id = device["id"].as_str().unwrap();
    assert!(
        call(
            &app,
            Method::DELETE,
            &format!("/api/v1/devices/{device_id}"),
            None,
            Some(&cookie)
        )
        .await
        .0
        .is_success()
    );
    assert!(
        call(
            &app,
            Method::DELETE,
            &format!("/api/v1/policies/{policy_id}"),
            None,
            Some(&cookie)
        )
        .await
        .0
        .is_success()
    );
    assert!(
        call(
            &app,
            Method::GET,
            "/api/v1/audit?limit=100",
            None,
            Some(&cookie)
        )
        .await
        .1
        .as_array()
        .unwrap()
        .len()
            >= 6
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn real_query_storage_drives_analytics_and_pagination(pool: PgPool) {
    let app_state = state(pool.clone());
    let encrypted = app_state
        .crypto
        .encrypt(r#"{"username":"test","password":"test"}"#)
        .unwrap();
    let app = hdns::router(app_state);
    let cookie = admin(&app).await;
    let integration: Uuid = sqlx::query_scalar("INSERT INTO integrations(name,url,credentials) VALUES('Test','http://127.0.0.1:1',$1) RETURNING id").bind(encrypted).fetch_one(&pool).await.unwrap();
    for index in 0..3 {
        sqlx::query("INSERT INTO dns_queries(integration_id,source_id,occurred_at,domain,client,record_type,blocked,elapsed_ms,response) VALUES($1,$2,now()-interval '1 minute',$3,'192.0.2.10','A',$4,1.5,'{\"answer\":[]}'::jsonb)")
            .bind(integration).bind(index.to_string()).bind(if index==0 {"ads.example"} else {"docs.example"}).bind(index==0).execute(&pool).await.unwrap();
    }
    let (status, data, _) = call(
        &app,
        Method::GET,
        "/api/v1/dashboard?period=24h",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{data}");
    assert_eq!(data["total_queries"], 3);
    assert_eq!(data["blocked_queries"], 1);
    assert_eq!(data["allowed_queries"], 2);
    assert_eq!(data["top_domains"][0]["domain"], "docs.example");
    let (status, queries, _) = call(
        &app,
        Method::GET,
        "/api/v1/queries?page=1&page_size=1&status=blocked",
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{queries}");
    assert_eq!(queries["total"], 1);
    assert_eq!(queries["items"][0]["domain"], "ads.example");
    let id = queries["items"][0]["id"].as_i64().unwrap();
    assert_eq!(
        call(
            &app,
            Method::GET,
            &format!("/api/v1/queries/{id}"),
            None,
            Some(&cookie)
        )
        .await
        .1["response"]["answer"],
        json!([])
    );
    assert_eq!(
        call(
            &app,
            Method::GET,
            "/api/v1/queries?page_size=999999",
            None,
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &app,
            Method::GET,
            "/api/v1/analytics?period=7d&interval=week",
            None,
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            Method::GET,
            "/api/v1/analytics?interval=invalid",
            None,
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
}
