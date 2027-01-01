use std::{collections::BTreeMap, net::IpAddr};

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Postgres, Row, Transaction, postgres::PgRow};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    AppState,
    auth::Actor,
    error::{ApiError, ApiResult},
};

const LIST_LIMIT: i64 = 5_000;
const MAX_POLICY_RULES: usize = 5_000;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/devices", get(list_devices).post(create_device))
        .route(
            "/api/v1/devices/{id}",
            axum::routing::put(update_device).delete(delete_device),
        )
        .route("/api/v1/policies", get(list_policies).post(create_policy))
        .route(
            "/api/v1/policies/{id}",
            axum::routing::put(update_policy).delete(delete_policy),
        )
        .route(
            "/api/v1/filtering",
            get(list_filtering).post(create_filtering),
        )
        .route(
            "/api/v1/filtering/{id}",
            axum::routing::put(update_filtering).delete(delete_filtering),
        )
        .route("/api/v1/settings", get(get_settings).put(update_settings))
        .route("/api/v1/audit", get(list_audit))
}

fn bounded_text(value: &str, field: &str, maximum: usize, required: bool) -> ApiResult<String> {
    if (required && value.trim().is_empty())
        || value.len() > maximum
        || value.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request(format!(
            "{field} must be {}at most {maximum} bytes and contain no control characters",
            if required { "nonempty, " } else { "" }
        )));
    }
    Ok(value.trim().to_owned())
}

pub(crate) fn normalize_domain(value: &str) -> ApiResult<String> {
    if value.len() > 254 || !value.is_ascii() {
        return Err(ApiError::bad_request(
            "Domain must be an ASCII hostname of at most 253 characters",
        ));
    }
    let domain = value
        .strip_suffix('.')
        .unwrap_or(value)
        .to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 || domain.parse::<IpAddr>().is_ok() {
        return Err(ApiError::bad_request(
            "Expected a hostname, not an IP address, URL, or wildcard",
        ));
    }
    if domain.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|character| character.is_ascii_alphanumeric() || character == b'-')
    }) {
        return Err(ApiError::bad_request(
            "Invalid hostname: use ASCII letters, digits, and interior hyphens in labels of 1..63 characters",
        ));
    }
    Ok(domain)
}

fn normalize_kind(value: &str) -> ApiResult<&str> {
    match value {
        "allow" | "block" => Ok(value),
        _ => Err(ApiError::bad_request("kind must be allow or block")),
    }
}

fn write_error(error: sqlx::Error, message: &str) -> ApiError {
    if let sqlx::Error::Database(database) = &error {
        match database.code().as_deref() {
            Some("23505") => return ApiError::conflict(message),
            Some("23503" | "23001") => {
                return ApiError::conflict(
                    "Referenced resource does not exist or resource is still in use",
                );
            }
            Some("23514") => {
                return ApiError::bad_request("A database validation constraint was not satisfied");
            }
            _ => {}
        }
    }
    error.into()
}

async fn audit_and_commit(
    mut transaction: Transaction<'_, Postgres>,
    actor: &Actor,
    action: &str,
    entity: &str,
) -> ApiResult<()> {
    sqlx::query("INSERT INTO audit_logs (actor_id, action, entity) VALUES ($1, $2, $3)")
        .bind(actor.id)
        .bind(action)
        .bind(entity)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(())
}

fn search_pattern(value: Option<&str>) -> ApiResult<Option<String>> {
    value
        .map(|value| bounded_text(value, "search", 253, false))
        .transpose()
        .map(|value| {
            value.filter(|value| !value.is_empty()).map(|value| {
                format!(
                    "%{}%",
                    value
                        .replace('\\', "\\\\")
                        .replace('%', "\\%")
                        .replace('_', "\\_")
                )
            })
        })
}

fn device_json(row: &PgRow) -> ApiResult<Value> {
    Ok(json!({
        "id": row.try_get::<Uuid, _>("id")?,
        "name": row.try_get::<String, _>("name")?,
        "ip": row.try_get::<String, _>("ip")?,
        "policy_id": row.try_get::<Option<Uuid>, _>("policy_id")?,
        "last_seen": row.try_get::<Option<OffsetDateTime>, _>("last_seen")?.map(crate::timestamp::rfc3339),
        "created_at": crate::timestamp::rfc3339(row.try_get::<OffsetDateTime, _>("created_at")?),
        "queries": row.try_get::<i64, _>("queries")?,
        "blocked": row.try_get::<i64, _>("blocked")?,
    }))
}

const DEVICE_COLUMNS: &str = "devices.id, devices.name, devices.ip, devices.policy_id, devices.last_seen, devices.created_at,
    (SELECT COUNT(*) FROM dns_queries WHERE client = devices.ip) AS queries,
    (SELECT COUNT(*) FROM dns_queries WHERE client = devices.ip AND blocked) AS blocked";

async fn list_devices(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let rows = sqlx::query(
        "WITH selected AS (
            SELECT id, name, ip, policy_id, last_seen, created_at FROM devices ORDER BY created_at DESC, id DESC LIMIT $1
        ), counts AS (
            SELECT client, COUNT(*) AS queries, COUNT(*) FILTER (WHERE blocked) AS blocked
            FROM dns_queries WHERE client IN (SELECT ip FROM selected) GROUP BY client
        )
        SELECT selected.*, COALESCE(counts.queries, 0)::bigint AS queries, COALESCE(counts.blocked, 0)::bigint AS blocked
        FROM selected LEFT JOIN counts ON counts.client = selected.ip ORDER BY selected.created_at DESC, selected.id DESC"
    )
    .bind(LIST_LIMIT)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(Value::Array(
        rows.iter().map(device_json).collect::<ApiResult<_>>()?,
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceInput {
    name: String,
    ip: String,
    policy_id: Option<Uuid>,
}

impl DeviceInput {
    fn validate(self) -> ApiResult<Self> {
        let name = bounded_text(&self.name, "name", 100, true)?;
        let ip = bounded_text(&self.ip, "ip", 45, true)?
            .parse::<IpAddr>()
            .map_err(|_| ApiError::bad_request("ip must be a valid IPv4 or IPv6 address"))?
            .to_string();
        Ok(Self {
            name,
            ip,
            policy_id: self.policy_id,
        })
    }
}

async fn create_device(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Json(input): Json<DeviceInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let input = input.validate()?;
    let mut transaction = state.db.begin().await?;
    let statement = format!(
        "INSERT INTO devices (name, ip, policy_id) VALUES ($1, $2, $3) RETURNING {DEVICE_COLUMNS}"
    );
    let row = sqlx::query(AssertSqlSafe(statement))
        .bind(input.name)
        .bind(input.ip)
        .bind(input.policy_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| write_error(error, "A device with this IP address already exists"))?;
    let result = device_json(&row)?;
    let id: Uuid = row.try_get("id")?;
    audit_and_commit(
        transaction,
        &actor,
        "device.create",
        &format!("device:{id}"),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(result)))
}

async fn update_device(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<Uuid>,
    Json(input): Json<DeviceInput>,
) -> ApiResult<Json<Value>> {
    let input = input.validate()?;
    let mut transaction = state.db.begin().await?;
    let statement = format!(
        "UPDATE devices SET name = $2, ip = $3, policy_id = $4 WHERE id = $1 RETURNING {DEVICE_COLUMNS}"
    );
    let row = sqlx::query(AssertSqlSafe(statement))
        .bind(id)
        .bind(input.name)
        .bind(input.ip)
        .bind(input.policy_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|error| write_error(error, "A device with this IP address already exists"))?
        .ok_or_else(|| ApiError::not_found("Device not found"))?;
    let result = device_json(&row)?;
    audit_and_commit(
        transaction,
        &actor,
        "device.update",
        &format!("device:{id}"),
    )
    .await?;
    Ok(Json(result))
}

async fn delete_device(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut transaction = state.db.begin().await?;
    let deleted = sqlx::query("DELETE FROM devices WHERE id = $1")
        .bind(id)
        .execute(&mut *transaction)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::not_found("Device not found"));
    }
    audit_and_commit(
        transaction,
        &actor,
        "device.delete",
        &format!("device:{id}"),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn policy_json(row: &PgRow) -> ApiResult<Value> {
    Ok(json!({
        "id": row.try_get::<Uuid, _>("id")?,
        "name": row.try_get::<String, _>("name")?,
        "description": row.try_get::<String, _>("description")?,
        "categories": row.try_get::<Vec<String>, _>("categories")?,
        "rules": row.try_get::<Vec<String>, _>("rules")?,
        "created_at": crate::timestamp::rfc3339(row.try_get::<OffsetDateTime, _>("created_at")?),
        "device_count": row.try_get::<i64, _>("device_count")?,
        "activation": "draft",
        "activation_note": "Draft configuration and device assignments only; no automatic or per-device enforcement. Explicit integration apply is required for supported hostname rules. Category filtering is not supported.",
    }))
}

const POLICY_COLUMNS: &str = "policies.id, policies.name, policies.description, policies.categories, policies.rules, policies.created_at,
    (SELECT COUNT(*) FROM devices WHERE policy_id = policies.id) AS device_count";

async fn list_policies(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let statement =
        format!("SELECT {POLICY_COLUMNS} FROM policies ORDER BY created_at DESC, id DESC LIMIT $1");
    let rows = sqlx::query(AssertSqlSafe(statement))
        .bind(LIST_LIMIT)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(Value::Array(
        rows.iter().map(policy_json).collect::<ApiResult<_>>()?,
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    rules: Vec<String>,
}

impl PolicyInput {
    fn validate(self) -> ApiResult<Self> {
        let name = bounded_text(&self.name, "name", 100, true)?;
        let description = bounded_text(&self.description, "description", 2_000, false)?;
        if !self.categories.is_empty() {
            return Err(ApiError::bad_request(
                "Category filtering is not supported: no deterministic category lists are configured. Submit categories: [] and explicit hostname rules instead. Policies remain drafts until explicitly applied to an integration.",
            ));
        }
        if self.rules.len() > MAX_POLICY_RULES {
            return Err(ApiError::bad_request(
                "A policy supports at most 5000 explicit hostname rules",
            ));
        }
        let mut domains = BTreeMap::new();
        for rule in self.rules {
            let (hostname, allowed) = if let Some(hostname) = rule
                .strip_prefix("@@||")
                .and_then(|value| value.strip_suffix('^'))
            {
                (hostname, true)
            } else if let Some(hostname) = rule
                .strip_prefix("||")
                .and_then(|value| value.strip_suffix('^'))
            {
                (hostname, false)
            } else {
                (rule.as_str(), false)
            };
            let domain = normalize_domain(hostname)?;
            if domains
                .insert(domain, allowed)
                .is_some_and(|previous| previous != allowed)
            {
                return Err(ApiError::bad_request(
                    "A policy cannot both allow and block the same hostname",
                ));
            }
        }
        let rules = domains
            .into_iter()
            .map(|(domain, allowed)| format!("{}||{domain}^", if allowed { "@@" } else { "" }))
            .collect();
        Ok(Self {
            name,
            description,
            categories: Vec::new(),
            rules,
        })
    }
}

async fn create_policy(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Json(input): Json<PolicyInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let input = input.validate()?;
    let mut transaction = state.db.begin().await?;
    let statement = format!(
        "INSERT INTO policies (name, description, categories, rules) VALUES ($1, $2, $3, $4) RETURNING {POLICY_COLUMNS}"
    );
    let row = sqlx::query(AssertSqlSafe(statement))
        .bind(input.name)
        .bind(input.description)
        .bind(input.categories)
        .bind(input.rules)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| write_error(error, "A policy with this name already exists"))?;
    let result = policy_json(&row)?;
    let id: Uuid = row.try_get("id")?;
    audit_and_commit(
        transaction,
        &actor,
        "policy.create",
        &format!("policy:{id}"),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(result)))
}

async fn update_policy(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<Uuid>,
    Json(input): Json<PolicyInput>,
) -> ApiResult<Json<Value>> {
    let input = input.validate()?;
    let mut transaction = state.db.begin().await?;
    let statement = format!(
        "UPDATE policies SET name = $2, description = $3, categories = $4, rules = $5 WHERE id = $1 RETURNING {POLICY_COLUMNS}"
    );
    let row = sqlx::query(AssertSqlSafe(statement))
        .bind(id)
        .bind(input.name)
        .bind(input.description)
        .bind(input.categories)
        .bind(input.rules)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|error| write_error(error, "A policy with this name already exists"))?
        .ok_or_else(|| ApiError::not_found("Policy not found"))?;
    let result = policy_json(&row)?;
    audit_and_commit(
        transaction,
        &actor,
        "policy.update",
        &format!("policy:{id}"),
    )
    .await?;
    Ok(Json(result))
}

async fn delete_policy(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut transaction = state.db.begin().await?;
    let deleted = sqlx::query("DELETE FROM policies WHERE id = $1")
        .bind(id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| write_error(error, "Policy is still in use"))?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::not_found("Policy not found"));
    }
    audit_and_commit(
        transaction,
        &actor,
        "policy.delete",
        &format!("policy:{id}"),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilteringQuery {
    search: Option<String>,
    kind: Option<String>,
}

fn filtering_json(row: &PgRow) -> ApiResult<Value> {
    Ok(json!({
        "id": row.try_get::<Uuid, _>("id")?,
        "domain": row.try_get::<String, _>("domain")?,
        "kind": row.try_get::<String, _>("kind")?,
        "created_at": crate::timestamp::rfc3339(row.try_get::<OffsetDateTime, _>("created_at")?),
    }))
}

async fn list_filtering(
    State(state): State<AppState>,
    Query(query): Query<FilteringQuery>,
) -> ApiResult<Json<Value>> {
    let search = search_pattern(query.search.as_deref())?;
    let kind = match query.kind.as_deref() {
        None | Some("all") => None,
        Some(value) => Some(normalize_kind(value)?),
    };
    let rows = sqlx::query(
        "SELECT id, domain, kind, created_at FROM filtering_rules
        WHERE ($1::text IS NULL OR domain ILIKE $1 ESCAPE '\\') AND ($2::text IS NULL OR kind = $2)
        ORDER BY created_at DESC, id DESC LIMIT $3",
    )
    .bind(search)
    .bind(kind)
    .bind(LIST_LIMIT)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(Value::Array(
        rows.iter().map(filtering_json).collect::<ApiResult<_>>()?,
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilteringInput {
    domain: String,
    kind: String,
}

async fn create_filtering(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Json(input): Json<FilteringInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let domain = normalize_domain(&input.domain)?;
    let kind = normalize_kind(&input.kind)?;
    let mut transaction = state.db.begin().await?;
    let row = sqlx::query("INSERT INTO filtering_rules (domain, kind, created_at) VALUES ($1, $2, now()) RETURNING id, domain, kind, created_at")
        .bind(&domain).bind(kind).fetch_one(&mut *transaction).await
        .map_err(|error| write_error(error, "This hostname already has an allow or block rule; delete it before adding a replacement"))?;
    let result = filtering_json(&row)?;
    let id: Uuid = row.try_get("id")?;
    audit_and_commit(
        transaction,
        &actor,
        "filtering.create",
        &format!("filtering:{id}:{kind}:{domain}"),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(result)))
}

async fn update_filtering(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<Uuid>,
    Json(input): Json<FilteringInput>,
) -> ApiResult<Json<Value>> {
    let domain = normalize_domain(&input.domain)?;
    let kind = normalize_kind(&input.kind)?;
    let mut transaction = state.db.begin().await?;
    let row = sqlx::query(
        "UPDATE filtering_rules SET domain = $2, kind = $3 WHERE id = $1 RETURNING id, domain, kind, created_at",
    )
    .bind(id)
    .bind(&domain)
    .bind(kind)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| write_error(error, "This hostname already has an allow or block rule"))?
    .ok_or_else(|| ApiError::not_found("Filtering rule not found"))?;
    let result = filtering_json(&row)?;
    audit_and_commit(
        transaction,
        &actor,
        "filtering.update",
        &format!("filtering:{id}:{kind}:{domain}"),
    )
    .await?;
    Ok(Json(result))
}

async fn delete_filtering(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut transaction = state.db.begin().await?;
    let deleted = sqlx::query("DELETE FROM filtering_rules WHERE id = $1")
        .bind(id)
        .execute(&mut *transaction)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::not_found("Filtering rule not found"));
    }
    audit_and_commit(
        transaction,
        &actor,
        "filtering.delete",
        &format!("filtering:{id}"),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn settings_json(retention_days: i32, sync_interval_seconds: i32) -> Value {
    json!({
        "retention_days": retention_days,
        "sync_interval_seconds": sync_interval_seconds,
        "version": env!("CARGO_PKG_VERSION"),
    })
}

async fn get_settings(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let row = sqlx::query(
        "SELECT retention_days, sync_interval_seconds FROM app_settings WHERE id = true",
    )
    .fetch_optional(&state.db)
    .await?;
    let settings = match row {
        Some(row) => settings_json(
            row.try_get("retention_days")?,
            row.try_get("sync_interval_seconds")?,
        ),
        None => settings_json(30, 60),
    };
    Ok(Json(settings))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    retention_days: i32,
    sync_interval_seconds: i32,
}

impl SettingsInput {
    fn validate(&self) -> ApiResult<()> {
        if !(1..=3_650).contains(&self.retention_days) {
            return Err(ApiError::bad_request(
                "retention_days must be between 1 and 3650",
            ));
        }
        if !(30..=86_400).contains(&self.sync_interval_seconds) {
            return Err(ApiError::bad_request(
                "sync_interval_seconds must be between 30 and 86400",
            ));
        }
        Ok(())
    }
}

async fn update_settings(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Json(input): Json<SettingsInput>,
) -> ApiResult<Json<Value>> {
    input.validate()?;
    let mut transaction = state.db.begin().await?;
    let row = sqlx::query(
        "INSERT INTO app_settings (id, retention_days, sync_interval_seconds, updated_at) VALUES (true, $1, $2, now())
        ON CONFLICT (id) DO UPDATE SET retention_days = EXCLUDED.retention_days,
        sync_interval_seconds = EXCLUDED.sync_interval_seconds, updated_at = now()
        RETURNING retention_days, sync_interval_seconds"
    ).bind(input.retention_days).bind(input.sync_interval_seconds).fetch_one(&mut *transaction).await?;
    let result = settings_json(
        row.try_get("retention_days")?,
        row.try_get("sync_interval_seconds")?,
    );
    audit_and_commit(transaction, &actor, "settings.update", "settings").await?;
    Ok(Json(result))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    limit: Option<i64>,
}

async fn list_audit(
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    let limit = query.limit.unwrap_or(100);
    if !(1..=500).contains(&limit) {
        return Err(ApiError::bad_request("limit must be between 1 and 500"));
    }
    let rows = sqlx::query("SELECT id, actor_id, action, entity, created_at FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT $1")
        .bind(limit).fetch_all(&state.db).await?;
    let items = rows
        .iter()
        .map(|row| -> ApiResult<Value> {
            Ok(json!({
                "id": row.try_get::<i64, _>("id")?,
                "actor_id": row.try_get::<Option<Uuid>, _>("actor_id")?,
                "action": row.try_get::<String, _>("action")?,
                "entity": row.try_get::<String, _>("entity")?,
                "created_at": crate::timestamp::rfc3339(row.try_get::<OffsetDateTime, _>("created_at")?),
            }))
        })
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(Value::Array(items)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(rules: &[&str], categories: &[&str]) -> PolicyInput {
        PolicyInput {
            name: "Test policy".into(),
            description: String::new(),
            categories: categories.iter().map(|value| (*value).into()).collect(),
            rules: rules.iter().map(|value| (*value).into()).collect(),
        }
    }

    #[test]
    fn normalizes_ascii_hostname_and_one_root_dot() {
        assert_eq!(
            normalize_domain("WWW.Example.COM.").unwrap(),
            "www.example.com"
        );
        assert!(normalize_domain("xn--bcher-kva.example").is_ok());
        assert!(normalize_domain("localhost").is_ok());
    }

    #[test]
    fn rejects_non_hostnames() {
        for domain in [
            "",
            ".",
            "a..b",
            "a..",
            "-a.example",
            "a-.example",
            "*.example",
            "https://example.com",
            "example.com/path",
            "example.com:53",
            "a_b.example",
            "bücher.example",
            "127.0.0.1",
            "::1",
            " example.com",
            "example.com ",
            "a\n.example",
        ] {
            assert!(normalize_domain(domain).is_err(), "accepted {domain:?}");
        }
        assert!(normalize_domain(&format!("{}.example", "a".repeat(64))).is_err());
        let maximum = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(maximum.len(), 253);
        assert!(normalize_domain(&maximum).is_ok());
        assert!(normalize_domain(&format!("{maximum}.")).is_ok());
        assert!(normalize_domain(&format!("{maximum}a")).is_err());
    }

    #[test]
    fn policy_rules_are_explicit_normalized_and_deduplicated() {
        let input = policy(
            &["Example.COM.", "||example.com^", "@@||safe.example^"],
            &[],
        )
        .validate()
        .unwrap();
        assert_eq!(input.rules, vec!["||example.com^", "@@||safe.example^"]);
        for rule in [
            "/advert/",
            "||example.com^$important",
            "example.com/path",
            "@@example.com",
            "0.0.0.0 example.com",
            "! comment",
            "||*.example^",
        ] {
            assert!(
                policy(&[rule], &[]).validate().is_err(),
                "accepted {rule:?}"
            );
        }
    }

    #[test]
    fn rejects_contradictions_categories_and_oversized_policies() {
        assert!(
            policy(&["||Example.com^", "@@||example.COM.^"], &[])
                .validate()
                .is_err()
        );
        assert!(policy(&[], &["adult"]).validate().is_err());
        let mut input = policy(&[], &[]);
        input.rules = vec!["example.com".into(); MAX_POLICY_RULES + 1];
        assert!(input.validate().is_err());
    }

    #[test]
    fn validates_device_ips_names_and_rule_kinds() {
        let device = DeviceInput {
            name: " Router ".into(),
            ip: "2001:0db8::1".into(),
            policy_id: None,
        }
        .validate()
        .unwrap();
        assert_eq!(device.ip, "2001:db8::1");
        assert_eq!(device.name, "Router");
        for ip in ["host.example", "10.1.1.1/24", "999.1.1.1", ""] {
            assert!(
                DeviceInput {
                    name: "Router".into(),
                    ip: ip.into(),
                    policy_id: None
                }
                .validate()
                .is_err()
            );
        }
        assert!(bounded_text("  ", "name", 100, true).is_err());
        assert!(bounded_text(&"x".repeat(101), "name", 100, true).is_err());
        assert!(bounded_text(&"x".repeat(100), "name", 100, true).is_ok());
        assert!(normalize_kind("allow").is_ok());
        assert!(normalize_kind("block").is_ok());
        assert!(normalize_kind("other").is_err());
    }

    #[test]
    fn settings_ranges_include_only_documented_boundaries() {
        for (retention_days, sync_interval_seconds) in [(1, 30), (3650, 86400)] {
            assert!(
                SettingsInput {
                    retention_days,
                    sync_interval_seconds
                }
                .validate()
                .is_ok()
            );
        }
        for (retention_days, sync_interval_seconds) in [(0, 60), (3651, 60), (30, 29), (30, 86401)]
        {
            assert!(
                SettingsInput {
                    retention_days,
                    sync_interval_seconds
                }
                .validate()
                .is_err()
            );
        }
    }

    #[test]
    fn search_metacharacters_are_literal() {
        assert_eq!(
            search_pattern(Some("a%b_c\\d")).unwrap().as_deref(),
            Some("%a\\%b\\_c\\\\d%")
        );
        assert!(search_pattern(Some(&"x".repeat(254))).is_err());
        assert_eq!(search_pattern(Some(" ")).unwrap(), None);
    }

    #[test]
    fn settings_reject_unknown_fields() {
        assert!(
            serde_json::from_value::<SettingsInput>(
                json!({"retention_days": 30, "sync_interval_seconds": 60, "version": "override"})
            )
            .is_err()
        );
    }
}
