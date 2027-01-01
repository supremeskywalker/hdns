use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use hdns::{AppState, config::Config, security::Crypto};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::UdpSocket;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Deserialize)]
struct IsolatedCredentials {
    username: String,
    password: String,
    url: String,
    dns_address: SocketAddr,
}

struct TestKey(PathBuf);

impl Drop for TestKey {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
    cookie: Option<&str>,
    expected: StatusCode,
) -> (Value, Option<String>) {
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
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, expected, "{body}");
    (body, cookie)
}

async fn local_dns_query(address: SocketAddr, domain: &str, blocked: bool) {
    assert_eq!(address.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(address.port() > 1024);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    socket.connect(address).await.unwrap();
    let identifier = 0x4844_u16;
    let mut packet = vec![0x48, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in domain.split('.') {
        assert!(label.len() <= 63);
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    socket.send(&packet).await.unwrap();
    let mut buffer = [0_u8; 4096];
    let length = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buffer))
        .await
        .expect("isolated DNS response timed out")
        .unwrap();
    assert!(length >= 12);
    assert_eq!(u16::from_be_bytes([buffer[0], buffer[1]]), identifier);
    assert_ne!(buffer[2] & 0x80, 0);
    assert_eq!(buffer[3] & 0x0f, if blocked { 3 } else { 0 });
    if !blocked {
        assert!(u16::from_be_bytes([buffer[6], buffer[7]]) > 0);
    }
}

async fn remote_json(
    client: &reqwest::Client,
    credentials: &IsolatedCredentials,
    endpoint: &str,
) -> Value {
    client
        .get(format!(
            "{}/{endpoint}",
            credentials.url.trim_end_matches('/')
        ))
        .basic_auth(&credentials.username, Some(&credentials.password))
        .send()
        .await
        .expect("isolated AdGuard HTTP request failed")
        .error_for_status()
        .expect("isolated AdGuard returned an HTTP error")
        .json()
        .await
        .expect("isolated AdGuard response was not JSON")
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "Requires HDNS_LIVE_ADGUARD=1 and isolated loopback AdGuard credentials"]
async fn isolated_real_adguard_status_and_querylog_sync_are_read_only(pool: PgPool) {
    assert_eq!(std::env::var("HDNS_LIVE_ADGUARD").as_deref(), Ok("1"));
    let credentials_path = std::env::var_os("HDNS_LIVE_ADGUARD_CREDENTIALS")
        .expect("set HDNS_LIVE_ADGUARD_CREDENTIALS to an external isolated credentials file");
    let credentials: IsolatedCredentials = serde_json::from_slice(
        &std::fs::read(credentials_path).expect("cannot read isolated credentials file"),
    )
    .expect("invalid isolated credentials file");
    let endpoint = url::Url::parse(&credentials.url).unwrap();
    assert_eq!(endpoint.scheme(), "http");
    assert_eq!(endpoint.host_str(), Some("127.0.0.1"));
    assert!(endpoint.port().is_some_and(|port| port > 1024));
    assert!(endpoint.username().is_empty());
    assert!(endpoint.password().is_none());
    assert!(endpoint.query().is_none());
    assert!(endpoint.fragment().is_none());
    assert_eq!(endpoint.path(), "/");
    assert_eq!(
        credentials.dns_address.ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert!(credentials.dns_address.port() > 1024);

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let status = remote_json(&client, &credentials, "control/status").await;
    assert_eq!(status["running"], true);
    assert_eq!(status["protection_enabled"], true);
    assert_eq!(status["dns_port"], credentials.dns_address.port());
    for address in status["dns_addresses"].as_array().unwrap() {
        let address = address.as_str().unwrap();
        assert!(address == "127.0.0.1" || address == credentials.dns_address.to_string());
    }
    let rules_before = remote_json(&client, &credentials, "control/filtering/status").await;
    assert!(
        rules_before["user_rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule == "||blocked.hdns-live.test^")
    );

    let key =
        TestKey(std::env::temp_dir().join(format!("hdns-adguard-live-{}.key", Uuid::new_v4())));
    let crypto = Arc::new(Crypto::load_or_create(&key.0).unwrap());
    let app = hdns::router(AppState {
        db: pool.clone(),
        crypto: crypto.clone(),
        http: client.clone(),
        config: Arc::new(Config {
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 8080,
            database_url: String::new(),
            encryption_key_file: key.0.clone(),
            public_origin: "http://localhost:8080".into(),
            secure_cookies: false,
        }),
    });
    let (_, cookie) = call(
        &app,
        Method::POST,
        "/api/v1/setup",
        Some(json!({"username": "administrator", "password": "isolated-live-test-admin-password"})),
        None,
        StatusCode::OK,
    )
    .await;
    let cookie = cookie.unwrap();
    let (integration, _) = call(
        &app,
        Method::POST,
        "/api/v1/integrations",
        Some(json!({
            "name": "Explicit opt-in isolated real AdGuard", "url": credentials.url,
            "username": credentials.username, "password": credentials.password,
        })),
        Some(&cookie),
        StatusCode::CREATED,
    )
    .await;
    let integration_id = Uuid::parse_str(integration["id"].as_str().unwrap()).unwrap();
    let path = format!("/api/v1/integrations/{integration_id}");
    let (adapter_status, _) = call(
        &app,
        Method::POST,
        &format!("{path}/test"),
        None,
        Some(&cookie),
        StatusCode::OK,
    )
    .await;
    assert_eq!(adapter_status["running"], true);
    assert_eq!(adapter_status["version"], status["version"]);

    let marker = Uuid::new_v4().simple().to_string();
    let blocked_domain = format!("{marker}.blocked.hdns-live.test");
    let allowed_domain = format!("{marker}.allowed.hdns-live.test");
    local_dns_query(credentials.dns_address, &blocked_domain, true).await;
    local_dns_query(credentials.dns_address, &allowed_domain, false).await;
    let mut observed = false;
    for _attempt in 0..30 {
        let log = remote_json(&client, &credentials, "control/querylog?limit=500").await;
        let entries = log["data"].as_array().unwrap();
        let blocked = entries
            .iter()
            .find(|entry| entry["question"]["name"] == blocked_domain);
        let allowed = entries
            .iter()
            .find(|entry| entry["question"]["name"] == allowed_domain);
        if let (Some(blocked), Some(allowed)) = (blocked, allowed) {
            assert_eq!(blocked["reason"], "FilteredBlackList");
            assert_eq!(allowed["reason"], "NotFilteredNotFound");
            assert_eq!(blocked["question"]["type"], "A");
            assert!(blocked["elapsedMs"].is_string());
            observed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        observed,
        "real query log did not contain both locally generated DNS queries"
    );
    let (sync, _) = call(
        &app,
        Method::POST,
        &format!("{path}/sync"),
        None,
        Some(&cookie),
        StatusCode::OK,
    )
    .await;
    assert!(sync["inserted"].as_u64().unwrap() >= 2);
    let records: Vec<(String, bool)> = sqlx::query_as(
        "SELECT domain,blocked FROM dns_queries WHERE domain=$1 OR domain=$2 ORDER BY blocked DESC",
    )
    .bind(&blocked_domain)
    .bind(&allowed_domain)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        records,
        vec![(blocked_domain, true), (allowed_domain, false)]
    );
    let before_count: i64 = sqlx::query_scalar("SELECT count(*) FROM dns_queries")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (resync, _) = call(
        &app,
        Method::POST,
        &format!("{path}/sync"),
        None,
        Some(&cookie),
        StatusCode::OK,
    )
    .await;
    assert_eq!(resync["inserted"], 0);
    let after_count: i64 = sqlx::query_scalar("SELECT count(*) FROM dns_queries")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before_count, after_count);
    let (analytics, _) = call(
        &app,
        Method::GET,
        "/api/v1/analytics",
        None,
        Some(&cookie),
        StatusCode::OK,
    )
    .await;
    assert_eq!(analytics["total_queries"], after_count);
    assert!(analytics["blocked_queries"].as_i64().unwrap() >= 1);
    let (listed, _) = call(
        &app,
        Method::GET,
        "/api/v1/integrations",
        None,
        Some(&cookie),
        StatusCode::OK,
    )
    .await;
    assert!(!listed.to_string().contains(&credentials.password));
    assert!(!listed.to_string().contains(&credentials.username));
    let encrypted: String = sqlx::query_scalar("SELECT credentials FROM integrations WHERE id=$1")
        .bind(integration_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(encrypted.starts_with("v1:"));
    assert!(!encrypted.contains(&credentials.password));
    let decrypted: Value = serde_json::from_str(&crypto.decrypt(&encrypted).unwrap()).unwrap();
    assert_eq!(decrypted["password"], credentials.password);
    let rules_after = remote_json(&client, &credentials, "control/filtering/status").await;
    assert_eq!(rules_before["user_rules"], rules_after["user_rules"]);
    println!(
        "Real AdGuard {}: loopback DNS, adapter status, query log sync, dedup and analytics passed; remote rules unchanged",
        status["version"].as_str().unwrap()
    );
}
