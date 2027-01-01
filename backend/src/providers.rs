use std::{collections::BTreeSet, net::IpAddr};

use async_trait::async_trait;
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::error::{ApiError, ApiResult};
use crate::timestamp;

pub const MANAGED_BEGIN: &str = "! BEGIN HDNS MANAGED RULES";
pub const MANAGED_END: &str = "! END HDNS MANAGED RULES";
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

pub struct SafeDnsResolver;

impl reqwest::dns::Resolve for SafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let invalid = || {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "DNS target is not permitted",
                )
            };
            validate_host(name.as_str()).map_err(|_| invalid())?;
            let addresses = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::net::lookup_host((name.as_str(), 0)),
            )
            .await
            .map_err(|_| invalid())??
            .collect::<Vec<_>>();
            if addresses.is_empty() {
                return Err(invalid().into());
            }
            for address in &addresses {
                validate_address(address.ip()).map_err(|_| invalid())?;
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[derive(Deserialize, Serialize)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize, Serialize)]
pub struct ProviderStatus {
    pub running: bool,
    pub protection_enabled: bool,
    pub version: String,
}

pub struct QueryRecord {
    pub source_id: String,
    pub occurred_at: OffsetDateTime,
    pub domain: String,
    pub client: String,
    pub record_type: String,
    pub blocked: bool,
    pub elapsed_ms: f64,
    pub response: Value,
}

pub struct QueryPage {
    pub records: Vec<QueryRecord>,
    pub next_cursor: Option<String>,
}

#[async_trait]
pub trait DnsProvider: Send + Sync {
    async fn status(&self) -> ApiResult<ProviderStatus>;
    async fn querylog(&self, older_than: Option<&str>, limit: usize) -> ApiResult<QueryPage>;
    async fn filtering_rules(&self) -> ApiResult<Vec<String>>;
    async fn set_filtering_rules(&self, rules: &[String]) -> ApiResult<()>;
}

pub fn provider(
    engine: &str,
    url: &str,
    credentials: Credentials,
    _http: Client,
) -> ApiResult<Box<dyn DnsProvider>> {
    if engine != "adguard_home" {
        return Err(ApiError::bad_request("Unsupported DNS engine"));
    }
    Ok(Box::new(AdGuardHome {
        base: Url::parse(&validate_integration_url(url)?)
            .map_err(|_| ApiError::bad_request("Invalid integration URL"))?,
        credentials,
    }))
}

pub fn validate_integration_url(input: &str) -> ApiResult<String> {
    let input = input.trim();
    let mut url =
        Url::parse(input).map_err(|_| ApiError::bad_request("Invalid integration URL"))?;
    let authority = input
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default())
        .unwrap_or_default();
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || authority.contains('@')
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ApiError::bad_request(
            "Integration URL must use HTTP(S), without credentials, query, or fragment",
        ));
    }
    validate_host(url.host_str().unwrap_or_default())?;
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url.to_string())
}

fn validate_host(host: &str) -> ApiResult<()> {
    let host = host.trim_matches(['[', ']']).trim_end_matches('.');
    let normalized = host.to_ascii_lowercase();
    if matches!(
        normalized.as_str(),
        "metadata.google.internal"
            | "metadata.google"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
    ) || normalized.ends_with(".metadata.google.internal")
        || normalized.ends_with(".metadata.goog")
    {
        return Err(ApiError::bad_request(
            "Cloud metadata hosts are not allowed",
        ));
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        validate_address(address)?;
    }
    Ok(())
}

fn validate_address(address: IpAddr) -> ApiResult<()> {
    let forbidden = match address {
        IpAddr::V4(address) => {
            let octets = address.octets();
            octets[0] == 0
                || octets[0] >= 224
                || address.is_link_local()
                || octets == [100, 100, 100, 200]
                || octets == [168, 63, 129, 16]
        }
        IpAddr::V6(address) => {
            if let Some(ipv4) = address.to_ipv4_mapped() {
                return validate_address(IpAddr::V4(ipv4));
            }
            address.is_unspecified()
                || address.is_multicast()
                || (address.segments()[0] & 0xffc0) == 0xfe80
                || address.segments() == [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254]
                || (address.segments()[..6].iter().all(|segment| *segment == 0)
                    && !address.is_loopback())
        }
    };
    if forbidden {
        return Err(ApiError::bad_request(
            "Metadata, link-local, unspecified, and multicast targets are not allowed",
        ));
    }
    Ok(())
}

struct AdGuardHome {
    base: Url,
    credentials: Credentials,
}

impl AdGuardHome {
    async fn request(
        &self,
        method: Method,
        endpoint: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> ApiResult<Vec<u8>> {
        let host = self
            .base
            .host_str()
            .unwrap_or_default()
            .trim_matches(['[', ']']);
        validate_host(host)?;
        let addresses = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::lookup_host((host, self.base.port_or_known_default().unwrap_or(80))),
        )
        .await
        .map_err(|_| ApiError::bad_request("DNS engine hostname resolution timed out"))?
        .map_err(|_| ApiError::bad_request("DNS engine hostname resolution failed"))?
        .collect::<Vec<_>>();
        if addresses.is_empty() {
            return Err(ApiError::bad_request(
                "DNS engine hostname has no addresses",
            ));
        }
        for address in &addresses {
            validate_address(address.ip())?;
        }
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .resolve_to_addrs(host, &addresses)
            .build()
            .map_err(|_| ApiError::internal())?;
        let url = self.base.join(endpoint).map_err(|_| ApiError::internal())?;
        let mut request = http
            .request(method, url)
            .basic_auth(&self.credentials.username, Some(&self.credentials.password))
            .query(query);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request.send().await.map_err(|_| {
            ApiError::bad_request("DNS engine request failed; check connectivity and credentials")
        })?;
        if !response.status().is_success() {
            return Err(ApiError::bad_request(format!(
                "DNS engine returned HTTP {}",
                response.status().as_u16()
            )));
        }
        if response
            .content_length()
            .is_some_and(|size| size > MAX_RESPONSE_BYTES as u64)
        {
            return Err(ApiError::bad_request("DNS engine response is too large"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| ApiError::bad_request("Could not read DNS engine response"))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(ApiError::bad_request("DNS engine response is too large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        endpoint: &str,
        query: &[(&str, String)],
    ) -> ApiResult<T> {
        let bytes = self.request(Method::GET, endpoint, query, None).await?;
        serde_json::from_slice(&bytes)
            .map_err(|_| ApiError::bad_request("DNS engine returned an invalid response"))
    }
}

#[async_trait]
impl DnsProvider for AdGuardHome {
    async fn status(&self) -> ApiResult<ProviderStatus> {
        self.get("control/status", &[]).await
    }

    async fn querylog(&self, older_than: Option<&str>, limit: usize) -> ApiResult<QueryPage> {
        let mut query = vec![("limit", limit.clamp(1, 500).to_string())];
        if let Some(cursor) = older_than {
            timestamp::parse(cursor)
                .map_err(|_| ApiError::bad_request("Invalid query log cursor"))?;
            query.push(("older_than", cursor.to_owned()));
        }
        let response: QueryLogResponse = self.get("control/querylog", &query).await?;
        if response.data.len() > limit.clamp(1, 500) {
            return Err(ApiError::bad_request(
                "DNS engine exceeded the requested query log page size",
            ));
        }
        parse_querylog(response)
    }

    async fn filtering_rules(&self) -> ApiResult<Vec<String>> {
        #[derive(Deserialize)]
        struct FilteringStatus {
            user_rules: Vec<String>,
        }
        let response: FilteringStatus = self.get("control/filtering/status", &[]).await?;
        Ok(response.user_rules)
    }

    async fn set_filtering_rules(&self, rules: &[String]) -> ApiResult<()> {
        self.request(
            Method::POST,
            "control/filtering/set_rules",
            &[],
            Some(json!({ "rules": rules })),
        )
        .await?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct QueryLogResponse {
    data: Vec<Value>,
    oldest: Option<String>,
}

fn parse_querylog(response: QueryLogResponse) -> ApiResult<QueryPage> {
    let records = response
        .data
        .into_iter()
        .map(parse_query)
        .collect::<ApiResult<Vec<_>>>()?;
    let next_cursor = match response.oldest.filter(|cursor| !cursor.is_empty()) {
        Some(cursor) => {
            timestamp::parse(&cursor).map_err(|_| {
                ApiError::bad_request("DNS engine returned an invalid query log cursor")
            })?;
            Some(cursor)
        }
        None => records
            .last()
            .map(|record| timestamp::cursor(record.occurred_at)),
    };
    Ok(QueryPage {
        records,
        next_cursor,
    })
}

fn parse_query(value: Value) -> ApiResult<QueryRecord> {
    let invalid = || ApiError::bad_request("DNS engine returned a malformed query log record");
    let occurred_at = timestamp::parse(
        value
            .get("time")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?,
    )
    .map_err(|_| invalid())?;
    let question = value.get("question").ok_or_else(invalid)?;
    let name = question
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let domain = if name == "." {
        ".".to_owned()
    } else {
        name.trim_end_matches('.').to_ascii_lowercase()
    };
    let record_type = question
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?
        .to_ascii_uppercase();
    let client = value
        .get("client")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let client = client
        .parse::<IpAddr>()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| client.to_owned());
    let elapsed_value = value.get("elapsedMs").ok_or_else(invalid)?;
    let elapsed_ms = match elapsed_value {
        Value::String(elapsed) => elapsed.parse::<f64>().map_err(|_| invalid())?,
        Value::Number(elapsed) => elapsed.as_f64().ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    if !elapsed_ms.is_finite() || elapsed_ms < 0.0 || domain.is_empty() || record_type.is_empty() {
        return Err(invalid());
    }
    let reason = value
        .get("reason")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let blocked = matches!(
        reason,
        "FilteredBlackList"
            | "FilteredSafeBrowsing"
            | "FilteredParental"
            | "FilteredInvalid"
            | "FilteredBlockedService"
    );
    let identity = json!([
        timestamp::identity(occurred_at),
        domain,
        client,
        record_type,
        question
            .get("class")
            .and_then(Value::as_str)
            .unwrap_or("IN")
            .to_ascii_uppercase(),
        value
            .get("client_id")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        value
            .get("client_proto")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        if elapsed_ms == 0.0 { 0.0 } else { elapsed_ms }
    ]);
    let source_id = hex::encode(Sha256::digest(
        serde_json::to_vec(&identity).map_err(|_| ApiError::internal())?,
    ));
    let response = json!({
        "answer": value.get("answer").cloned().unwrap_or_else(|| json!([])),
        "original_answer": value.get("original_answer").cloned().unwrap_or_else(|| json!([])),
        "status": value.get("status").and_then(Value::as_str), "reason": reason,
        "cached": value.get("cached").and_then(Value::as_bool).unwrap_or(false)
    });
    Ok(QueryRecord {
        source_id,
        occurred_at,
        domain,
        client,
        record_type,
        blocked,
        elapsed_ms,
        response,
    })
}

pub fn map_rule(domain: &str, kind: &str, client: Option<&str>) -> ApiResult<String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || domain.len() > 253
        || !domain.is_ascii()
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(ApiError::bad_request(
            "Rules must use plain DNS domains (IDNs must use punycode)",
        ));
    }
    let prefix = match kind {
        "allow" => "@@",
        "block" => "",
        _ => return Err(ApiError::bad_request("Rule kind must be allow or block")),
    };
    let suffix = match client {
        Some(client) => {
            let address = client.parse::<IpAddr>().map_err(|_| {
                ApiError::bad_request("Device policy requires a valid device IP address")
            })?;
            format!("$client={address}")
        }
        None => String::new(),
    };
    Ok(format!("{prefix}||{domain}^{suffix}"))
}

pub fn map_policy_rule(rule: &str, client: &str) -> ApiResult<String> {
    let rule = rule.trim();
    let (domain, kind) = if let Some(domain) = rule
        .strip_prefix("@@||")
        .and_then(|value| value.strip_suffix('^'))
    {
        (domain, "allow")
    } else if let Some(domain) = rule
        .strip_prefix("||")
        .and_then(|value| value.strip_suffix('^'))
    {
        (domain, "block")
    } else if let Some(domain) = rule.strip_prefix("allow:") {
        (domain, "allow")
    } else if let Some(domain) = rule.strip_prefix("block:") {
        (domain, "block")
    } else {
        (rule, "block")
    };
    map_rule(domain, kind, Some(client))
}

pub fn merge_managed_rules(existing: &[String], managed: &[String]) -> ApiResult<Vec<String>> {
    let mut result = Vec::new();
    let mut inside = false;
    let mut seen = false;
    let mut position = None;
    for rule in existing {
        if rule.trim() == MANAGED_BEGIN {
            if inside || seen {
                return Err(ApiError::conflict(
                    "Remote HDNS rule markers are ambiguous; repair them before applying",
                ));
            }
            inside = true;
            seen = true;
            position = Some(result.len());
        } else if rule.trim() == MANAGED_END {
            if !inside {
                return Err(ApiError::conflict(
                    "Remote HDNS rule markers are unbalanced",
                ));
            }
            inside = false;
        } else if !inside {
            result.push(rule.clone());
        }
    }
    if inside {
        return Err(ApiError::conflict(
            "Remote HDNS rule markers are unbalanced",
        ));
    }
    let mut block = vec![MANAGED_BEGIN.to_owned()];
    block.extend(managed.iter().cloned().collect::<BTreeSet<_>>());
    block.push(MANAGED_END.to_owned());
    let position = position.unwrap_or(result.len());
    result.splice(position..position, block);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> Value {
        json!({"time":"2026-12-31T12:00:00.123456789Z", "client":"192.168.1.2",
            "elapsedMs":"1.25", "question":{"name":"Example.COM.","type":"A","class":"IN"},
            "reason":"FilteredBlackList","status":"NOERROR","answer":[]})
    }

    #[test]
    fn querylog_parses_actual_fields_and_deduplicates_normalized_records() {
        let first = parse_query(query()).unwrap();
        let mut duplicate = query();
        duplicate["question"]["name"] = json!("example.com");
        duplicate["elapsedMs"] = json!(1.25);
        duplicate["time"] = json!("2026-12-31T13:00:00.123456789+01:00");
        duplicate["client_info"] = json!({"name":"a later display name"});
        let second = parse_query(duplicate).unwrap();
        assert_eq!(first.source_id, second.source_id);
        assert_eq!(
            first.source_id,
            "d6690d8da4e610d267f6b032da72dfb1b24662f49bfa30e4bcc65c7a7463cab8"
        );
        assert_eq!(first.source_id.len(), 64);
        assert_eq!(first.domain, "example.com");
        assert_eq!(first.elapsed_ms, 1.25);
        assert!(first.blocked);
        let mut distinct = query();
        distinct["time"] = json!("2026-12-31T12:00:00.123456790Z");
        assert_ne!(first.source_id, parse_query(distinct).unwrap().source_id);
    }

    #[test]
    fn safe_search_and_rewrites_are_not_reported_as_blocked() {
        for reason in [
            "FilteredSafeSearch",
            "Rewrite",
            "RewriteEtcHosts",
            "RewriteRule",
            "NotFilteredWhiteList",
        ] {
            let mut value = query();
            value["reason"] = json!(reason);
            assert!(!parse_query(value).unwrap().blocked);
        }
    }

    #[test]
    fn malformed_records_and_cursors_fail_instead_of_fabricating_data() {
        let mut value = query();
        value["elapsedMs"] = json!("NaN");
        assert!(parse_query(value).is_err());
        assert!(parse_query(json!({})).is_err());
        assert!(
            parse_querylog(QueryLogResponse {
                data: vec![query()],
                oldest: Some("invalid".into())
            })
            .is_err()
        );
        let page = parse_querylog(QueryLogResponse {
            data: vec![query()],
            oldest: None,
        })
        .unwrap();
        assert_eq!(
            page.next_cursor.unwrap(),
            "2026-12-31T12:00:00.123456789+00:00"
        );
        let mut root = query();
        root["question"]["name"] = json!(".");
        assert_eq!(parse_query(root).unwrap().domain, ".");
    }

    #[test]
    fn urls_allow_local_engines_and_reject_unsafe_targets() {
        for url in [
            "http://localhost:3000",
            "http://127.0.0.1",
            "http://[::1]",
            "https://192.168.1.4/agh",
            "http://10.1.2.3",
            "http://[fd00::1]",
        ] {
            assert!(validate_integration_url(url).is_ok(), "{url}");
        }
        for url in [
            "ftp://example.com",
            "http://user:secret@example.com",
            "http://@example.com",
            "http://example.com?a=1",
            "http://example.com#x",
            "http://169.254.169.254",
            "http://0.0.0.0",
            "http://0.1.2.3",
            "http://224.0.0.1",
            "http://255.255.255.255",
            "http://[::]",
            "http://[fe80::1]",
            "http://[ff02::1]",
            "http://[::ffff:169.254.169.254]",
            "http://[::169.254.169.254]",
            "http://[fd00:ec2::254]",
            "http://metadata.google.internal",
            "http://METADATA.GOOGLE.INTERNAL.",
            "http://100.100.100.200",
            "http://168.63.129.16",
            "http://2852039166",
        ] {
            assert!(validate_integration_url(url).is_err(), "{url}");
        }
        assert_eq!(
            validate_integration_url("https://agh.example/base").unwrap(),
            "https://agh.example/base/"
        );
    }

    #[test]
    fn maps_global_and_device_scoped_allow_and_block_rules() {
        assert_eq!(
            map_rule("Example.com.", "block", None).unwrap(),
            "||example.com^"
        );
        assert_eq!(
            map_rule("example.com", "allow", None).unwrap(),
            "@@||example.com^"
        );
        assert_eq!(
            map_policy_rule("allow:example.com", "192.168.1.2").unwrap(),
            "@@||example.com^$client=192.168.1.2"
        );
        assert_eq!(
            map_policy_rule("||example.com^", "2001:db8::2").unwrap(),
            "||example.com^$client=2001:db8::2"
        );
        assert_eq!(
            map_policy_rule("@@||example.com^", "192.168.1.2").unwrap(),
            "@@||example.com^$client=192.168.1.2"
        );
        assert_eq!(
            map_policy_rule("example.com", "192.168.1.2").unwrap(),
            "||example.com^$client=192.168.1.2"
        );
        for domain in [
            "example.com\n||other.com^",
            "example.com$important",
            "*.example.com",
            "-bad.example",
            "a..b",
        ] {
            assert!(map_rule(domain, "block", None).is_err());
        }
        assert!(map_policy_rule("example.com", "192.168.1.1|192.168.1.2").is_err());
        assert!(map_rule("example.com", "rewrite", None).is_err());
    }

    #[test]
    fn preserves_unmanaged_remote_rules_and_replaces_only_own_block() {
        let existing = vec![
            "! user comment",
            "@@||user.example^",
            MANAGED_BEGIN,
            "||old.example^",
            MANAGED_END,
            "",
            "||after.example^",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        let managed = vec!["||new.example^".into(), "||new.example^".into()];
        let merged = merge_managed_rules(&existing, &managed).unwrap();
        assert_eq!(
            merged,
            vec![
                "! user comment",
                "@@||user.example^",
                MANAGED_BEGIN,
                "||new.example^",
                MANAGED_END,
                "",
                "||after.example^"
            ]
        );
        assert_eq!(merge_managed_rules(&merged, &managed).unwrap(), merged);
        assert!(merge_managed_rules(&[MANAGED_BEGIN.into()], &[]).is_err());
        assert!(merge_managed_rules(&[MANAGED_END.into()], &[]).is_err());
        assert!(
            merge_managed_rules(
                &[
                    MANAGED_BEGIN.into(),
                    MANAGED_END.into(),
                    MANAGED_BEGIN.into(),
                    MANAGED_END.into()
                ],
                &[]
            )
            .is_err()
        );
    }

    #[test]
    fn credentials_roundtrip_without_a_debug_implementation() {
        let original = Credentials {
            username: "admin".into(),
            password: "secret".into(),
        };
        let encoded = serde_json::to_string(&original).unwrap();
        let decoded: Credentials = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.username, original.username);
        assert_eq!(decoded.password, original.password);
    }

    #[tokio::test]
    async fn mock_adapter_uses_documented_endpoints_auth_and_cursor() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for body in [
                json!({"running":true,"protection_enabled":true,"version":"mock"}).to_string(),
                json!({"data":[query()],"oldest":"2026-12-31T12:00:00.123456789Z"}).to_string(),
                json!({"user_rules":["! user rule"]}).to_string(),
                String::new(),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut buffer = [0_u8; 4096];
                loop {
                    let count = socket.read(&mut buffer).await.unwrap();
                    if count == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&buffer[..count]);
                    if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..end]);
                        let content_length = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|value| value.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if bytes.len() >= end + 4 + content_length {
                            break;
                        }
                    }
                }
                requests.push(String::from_utf8(bytes).unwrap());
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).as_bytes()).await.unwrap();
            }
            requests
        });
        let adapter = provider(
            "adguard_home",
            &format!("http://{address}/base/"),
            Credentials {
                username: "admin".into(),
                password: "secret".into(),
            },
            Client::new(),
        )
        .unwrap();
        assert!(adapter.status().await.unwrap().running);
        let page = adapter
            .querylog(Some("2027-01-01T00:00:00Z"), 500)
            .await
            .unwrap();
        assert_eq!(page.records.len(), 1);
        assert_eq!(
            adapter.filtering_rules().await.unwrap(),
            vec!["! user rule"]
        );
        adapter
            .set_filtering_rules(&["||mock.example^".into()])
            .await
            .unwrap();
        let requests = server.await.unwrap();
        assert!(requests[0].starts_with("GET /base/control/status"));
        assert!(requests.iter().all(|request| {
            request
                .to_ascii_lowercase()
                .contains("authorization: basic ")
        }));
        assert!(requests[1].starts_with("GET /base/control/querylog?limit=500&older_than="));
        assert!(requests[2].starts_with("GET /base/control/filtering/status"));
        assert!(requests[3].starts_with("POST /base/control/filtering/set_rules"));
        assert!(requests[3].ends_with("{\"rules\":[\"||mock.example^\"]}"));
    }

    #[tokio::test]
    async fn mock_redirects_and_remote_errors_are_not_followed_or_exposed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for status in ["302 Found", "401 Unauthorized"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buffer = [0_u8; 4096];
                let bytes_read = socket.read(&mut buffer).await.unwrap();
                assert!(bytes_read > 0);
                socket.write_all(format!("HTTP/1.1 {status}\r\nLocation: http://169.254.169.254/\r\nContent-Length: 12\r\nConnection: close\r\n\r\nsecret-token").as_bytes()).await.unwrap();
            });
            let adapter = provider(
                "adguard_home",
                &format!("http://{address}"),
                Credentials {
                    username: "admin".into(),
                    password: "secret-token".into(),
                },
                Client::new(),
            )
            .unwrap();
            let error = match adapter.status().await {
                Ok(_) => panic!("remote error must fail"),
                Err(error) => error,
            };
            let message = format!("{error:?}");
            assert!(message.contains("DNS engine returned HTTP"));
            assert!(!message.contains("secret-token"));
            assert!(!message.contains("169.254"));
            server.await.unwrap();
        }
    }
}
