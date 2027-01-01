use std::{
    collections::{BTreeSet, HashMap},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{AssertSqlSafe, PgPool, Postgres, Row, Transaction, postgres::PgRow};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    AppState,
    auth::Actor,
    error::{ApiError, ApiResult},
    providers::{self, Credentials, DnsProvider},
    timestamp,
};

const PAGE_SIZE: usize = 500;
const MAX_SYNC_PAGES: usize = 10;
const LOCK_NAMESPACE: i32 = 0x48444e53;
const INTEGRATION_COLUMNS: &str = "id,name,engine,url,enabled,status,last_error,last_sync";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/integrations", get(list).post(create))
        .route("/api/v1/integrations/{id}", put(update).delete(remove))
        .route("/api/v1/integrations/{id}/test", post(test_connection))
        .route("/api/v1/integrations/{id}/sync", post(sync))
        .route("/api/v1/integrations/{id}/apply", post(apply))
}

#[derive(Serialize)]
struct Integration {
    id: Uuid,
    name: String,
    engine: String,
    url: String,
    enabled: bool,
    status: String,
    last_error: Option<String>,
    #[serde(serialize_with = "timestamp::serialize_option")]
    last_sync: Option<OffsetDateTime>,
}

impl Integration {
    fn from_row(row: &PgRow) -> ApiResult<Self> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            engine: row.try_get("engine")?,
            url: row.try_get("url")?,
            enabled: row.try_get("enabled")?,
            status: row.try_get("status")?,
            last_error: row.try_get("last_error")?,
            last_sync: row.try_get("last_sync")?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateIntegration {
    name: String,
    url: String,
    username: String,
    password: String,
    engine: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateIntegration {
    name: Option<String>,
    url: Option<String>,
    username: Option<String>,
    password: Option<String>,
    engine: Option<String>,
    enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyRequest {
    confirm: bool,
}

#[derive(Serialize)]
struct SyncReport {
    integration_id: Uuid,
    inserted: u64,
    pages: usize,
    next_cursor: Option<String>,
    backfill_pending: bool,
}

async fn list(State(state): State<AppState>, _actor: Actor) -> ApiResult<Json<Vec<Integration>>> {
    let rows = sqlx::query(AssertSqlSafe(format!(
        "SELECT {INTEGRATION_COLUMNS} FROM integrations ORDER BY created_at,id"
    )))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.iter()
            .map(Integration::from_row)
            .collect::<ApiResult<Vec<_>>>()?,
    ))
}

fn validate_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "Integration name must contain 1–100 bytes without control characters",
        ));
    }
    Ok(name.to_owned())
}

fn validate_engine(engine: &str) -> ApiResult<()> {
    if engine != "adguard_home" {
        return Err(ApiError::bad_request("Unsupported DNS engine"));
    }
    Ok(())
}

fn encode_credentials(state: &AppState, credentials: &Credentials) -> ApiResult<String> {
    if credentials.username.len() > 1024
        || credentials.password.len() > 8192
        || credentials.username.contains([':', '\r', '\n'])
    {
        return Err(ApiError::bad_request("Invalid DNS engine credentials"));
    }
    state
        .crypto
        .encrypt(&serde_json::to_string(credentials).map_err(|_| ApiError::internal())?)
}

fn decode_credentials(state: &AppState, encrypted: &str) -> ApiResult<Credentials> {
    serde_json::from_str(&state.crypto.decrypt(encrypted)?).map_err(|_| ApiError::internal())
}

fn merge_credentials(
    credentials: &mut Credentials,
    username: Option<String>,
    password: Option<String>,
) -> bool {
    let mut changed = false;
    if let Some(username) = username.filter(|username| !username.trim().is_empty()) {
        changed |= credentials.username != username;
        credentials.username = username;
    }
    if let Some(password) = password.filter(|password| !password.trim().is_empty()) {
        changed |= credentials.password != password;
        credentials.password = password;
    }
    changed
}

async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Json(input): Json<CreateIntegration>,
) -> ApiResult<(StatusCode, Json<Integration>)> {
    let name = validate_name(&input.name)?;
    let url = providers::validate_integration_url(&input.url)?;
    let engine = input.engine.as_deref().unwrap_or("adguard_home");
    validate_engine(engine)?;
    let encrypted = encode_credentials(
        &state,
        &Credentials {
            username: input.username,
            password: input.password,
        },
    )?;
    let mut transaction = state.db.begin().await?;
    let row = sqlx::query(AssertSqlSafe(format!("INSERT INTO integrations(name,engine,url,credentials) VALUES($1,$2,$3,$4) RETURNING {INTEGRATION_COLUMNS}")))
        .bind(name).bind(engine).bind(url).bind(encrypted).fetch_one(&mut *transaction).await?;
    let integration = Integration::from_row(&row)?;
    audit_transaction(
        &mut transaction,
        &actor,
        "integration.create",
        &integration.id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(integration)))
}

async fn audit_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    actor: &Actor,
    action: &str,
    entity: &str,
) -> ApiResult<()> {
    sqlx::query("INSERT INTO audit_logs(actor_id,action,entity) VALUES($1,$2,$3)")
        .bind(actor.id)
        .bind(action)
        .bind(entity)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

fn advisory_key(id: Uuid) -> i32 {
    let digest = Sha256::digest(id.as_bytes());
    i32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

async fn locked_transaction(pool: &PgPool, id: Uuid) -> ApiResult<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1,$2)")
        .bind(LOCK_NAMESPACE)
        .bind(advisory_key(id))
        .fetch_one(&mut *transaction)
        .await?;
    if !locked {
        return Err(ApiError::conflict(
            "An operation for this integration is already in progress",
        ));
    }
    Ok(transaction)
}

async fn load_row(transaction: &mut Transaction<'_, Postgres>, id: Uuid) -> ApiResult<PgRow> {
    sqlx::query("SELECT id,name,engine,url,credentials,enabled,status,last_error,last_sync,sync_cursor FROM integrations WHERE id=$1")
        .bind(id).fetch_optional(&mut **transaction).await?
        .ok_or_else(|| ApiError::not_found("Integration not found"))
}

async fn update(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(input): Json<UpdateIntegration>,
) -> ApiResult<Json<Integration>> {
    let mut transaction = locked_transaction(&state.db, id).await?;
    let row = load_row(&mut transaction, id).await?;
    let old = Integration::from_row(&row)?;
    let name = validate_name(input.name.as_deref().unwrap_or(&old.name))?;
    let url = providers::validate_integration_url(input.url.as_deref().unwrap_or(&old.url))?;
    let engine = input.engine.as_deref().unwrap_or(&old.engine);
    validate_engine(engine)?;
    let enabled = input.enabled.unwrap_or(old.enabled);
    let mut credentials = decode_credentials(&state, row.try_get::<&str, _>("credentials")?)?;
    let credentials_changed = merge_credentials(&mut credentials, input.username, input.password);
    let encrypted = if credentials_changed {
        encode_credentials(&state, &credentials)?
    } else {
        row.try_get::<String, _>("credentials")?
    };
    let connection_changed =
        credentials_changed || url != old.url || engine != old.engine || enabled != old.enabled;
    let source_changed = url != old.url || engine != old.engine;
    let row = sqlx::query(AssertSqlSafe(format!("UPDATE integrations SET name=$2,url=$3,engine=$4,credentials=$5,enabled=$6,status=CASE WHEN NOT $6 THEN 'disabled' WHEN $7 THEN 'pending' ELSE status END,last_error=CASE WHEN $7 THEN NULL ELSE last_error END,last_sync=CASE WHEN $8 THEN NULL ELSE last_sync END,sync_cursor=CASE WHEN $8 THEN NULL ELSE sync_cursor END WHERE id=$1 RETURNING {INTEGRATION_COLUMNS}")))
        .bind(id).bind(name).bind(url).bind(engine).bind(encrypted).bind(enabled).bind(connection_changed).bind(source_changed)
        .fetch_one(&mut *transaction).await?;
    let integration = Integration::from_row(&row)?;
    audit_transaction(
        &mut transaction,
        &actor,
        "integration.update",
        &id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(integration))
}

async fn remove(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut transaction = locked_transaction(&state.db, id).await?;
    let deleted = sqlx::query("DELETE FROM integrations WHERE id=$1")
        .bind(id)
        .execute(&mut *transaction)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::not_found("Integration not found"));
    }
    audit_transaction(
        &mut transaction,
        &actor,
        "integration.delete",
        &id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

fn make_provider(state: &AppState, row: &PgRow) -> ApiResult<Box<dyn DnsProvider>> {
    providers::provider(
        row.try_get("engine")?,
        row.try_get("url")?,
        decode_credentials(state, row.try_get("credentials")?)?,
        state.http.clone(),
    )
}

async fn save_failure(
    transaction: &mut Transaction<'_, Postgres>,
    id: Uuid,
    message: &str,
) -> ApiResult<()> {
    sqlx::query("UPDATE integrations SET status=CASE WHEN enabled THEN 'error' ELSE 'disabled' END,last_error=$2 WHERE id=$1")
        .bind(id).bind(message).execute(&mut **transaction).await?;
    Ok(())
}

async fn test_connection(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<providers::ProviderStatus>> {
    crate::audit(&state, &actor, "integration.test", &id.to_string()).await?;
    let mut transaction = locked_transaction(&state.db, id).await?;
    let row = load_row(&mut transaction, id).await?;
    let result = match make_provider(&state, &row) {
        Ok(provider) => provider.status().await,
        Err(error) => Err(error),
    };
    match result {
        Ok(status) => {
            sqlx::query("UPDATE integrations SET status=CASE WHEN NOT enabled THEN 'disabled' WHEN $2 THEN 'connected' ELSE 'error' END,last_error=CASE WHEN $2 THEN NULL ELSE 'DNS engine reports that it is not running' END WHERE id=$1")
                .bind(id).bind(status.running).execute(&mut *transaction).await?;
            transaction.commit().await?;
            Ok(Json(status))
        }
        Err(error) => {
            save_failure(
                &mut transaction,
                id,
                "Connection test failed; check engine availability and credentials",
            )
            .await?;
            transaction.commit().await?;
            Err(error)
        }
    }
}

async fn sync(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<SyncReport>> {
    crate::audit(&state, &actor, "integration.sync", &id.to_string()).await?;
    Ok(Json(sync_integration(&state, id, false).await?))
}

async fn sync_integration(state: &AppState, id: Uuid, enabled_only: bool) -> ApiResult<SyncReport> {
    let mut transaction = locked_transaction(&state.db, id).await?;
    let row = load_row(&mut transaction, id).await?;
    if enabled_only && !row.try_get::<bool, _>("enabled")? {
        return Err(ApiError::conflict("Integration is disabled"));
    }
    sqlx::query("SAVEPOINT hdns_sync")
        .execute(&mut *transaction)
        .await?;
    let result = pull_queries(state, &mut transaction, &row, id).await;
    match result {
        Ok(report) => {
            sqlx::query("UPDATE integrations SET status=CASE WHEN enabled THEN 'connected' ELSE 'disabled' END,last_error=NULL,last_sync=now(),sync_cursor=$2 WHERE id=$1")
                .bind(id).bind(&report.next_cursor).execute(&mut *transaction).await?;
            transaction.commit().await?;
            Ok(report)
        }
        Err(error) => {
            sqlx::query("ROLLBACK TO SAVEPOINT hdns_sync")
                .execute(&mut *transaction)
                .await?;
            save_failure(
                &mut transaction,
                id,
                "Query log sync failed; check engine availability and credentials",
            )
            .await?;
            transaction.commit().await?;
            Err(error)
        }
    }
}

async fn retention_days(transaction: &mut Transaction<'_, Postgres>) -> ApiResult<i32> {
    let days: Option<i32> =
        sqlx::query_scalar("SELECT retention_days FROM app_settings WHERE id=true")
            .fetch_optional(&mut **transaction)
            .await?;
    Ok(days.unwrap_or(30).clamp(1, 3650))
}

async fn pull_queries(
    state: &AppState,
    transaction: &mut Transaction<'_, Postgres>,
    row: &PgRow,
    id: Uuid,
) -> ApiResult<SyncReport> {
    let provider = make_provider(state, row)?;
    let cutoff = OffsetDateTime::now_utc()
        - time::Duration::days(i64::from(retention_days(transaction).await?));
    let mut cursor: Option<String> = row.try_get("sync_cursor")?;
    let mut report = SyncReport {
        integration_id: id,
        inserted: 0,
        pages: 0,
        next_cursor: None,
        backfill_pending: false,
    };
    for page_index in 0..MAX_SYNC_PAGES {
        let page = provider.querylog(cursor.as_deref(), PAGE_SIZE).await?;
        report.pages = page_index + 1;
        let mut reached_retention = false;
        let mut known = 0_usize;
        let mut considered = 0_usize;
        let mut previous_time = cursor
            .as_deref()
            .map(timestamp::parse)
            .transpose()
            .map_err(|_| ApiError::internal())?;
        for record in &page.records {
            if previous_time.is_some_and(|time| record.occurred_at > time) {
                return Err(ApiError::bad_request(
                    "DNS engine query log is not in cursor order",
                ));
            }
            previous_time = Some(record.occurred_at);
            if record.occurred_at < cutoff {
                reached_retention = true;
                continue;
            }
            considered += 1;
            let inserted = sqlx::query("INSERT INTO dns_queries(integration_id,source_id,occurred_at,domain,client,record_type,blocked,elapsed_ms,response) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(integration_id,source_id) DO NOTHING")
                .bind(id).bind(&record.source_id).bind(record.occurred_at).bind(&record.domain).bind(&record.client)
                .bind(&record.record_type).bind(record.blocked).bind(record.elapsed_ms).bind(&record.response)
                .execute(&mut **transaction).await?.rows_affected();
            report.inserted += inserted;
            if inserted == 0 {
                known += 1;
            }
            sqlx::query("UPDATE devices SET last_seen=GREATEST(last_seen,$2) WHERE ip=$1")
                .bind(&record.client)
                .bind(record.occurred_at)
                .execute(&mut **transaction)
                .await?;
        }
        if page.records.is_empty() || reached_retention || (considered > 0 && known == considered) {
            return Ok(report);
        }
        let next = page
            .next_cursor
            .ok_or_else(|| ApiError::bad_request("DNS engine omitted the query log cursor"))?;
        let next_time = timestamp::parse(&next).map_err(|_| {
            ApiError::bad_request("DNS engine returned an invalid query log cursor")
        })?;
        if let Some(previous) = cursor.as_deref() {
            let previous = timestamp::parse(previous).map_err(|_| ApiError::internal())?;
            if next_time >= previous {
                return Err(ApiError::bad_request(
                    "DNS engine query log cursor did not advance",
                ));
            }
        }
        cursor = Some(next);
    }
    report.next_cursor = cursor;
    report.backfill_pending = report.next_cursor.is_some();
    Ok(report)
}

async fn managed_rules(transaction: &mut Transaction<'_, Postgres>) -> ApiResult<Vec<String>> {
    let unsupported: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM policies WHERE cardinality(categories)>0)")
            .fetch_one(&mut **transaction)
            .await?;
    if unsupported {
        return Err(ApiError::bad_request(
            "Category policies cannot be applied: no verified category-to-filter-list mappings are configured",
        ));
    }
    let mut rules = BTreeSet::new();
    let globals = sqlx::query("SELECT domain,kind FROM filtering_rules ORDER BY domain,kind")
        .fetch_all(&mut **transaction)
        .await?;
    for row in globals {
        rules.insert(providers::map_rule(
            row.try_get("domain")?,
            row.try_get("kind")?,
            None,
        )?);
    }
    let devices = sqlx::query("SELECT d.ip,d.policy_id,p.rules FROM devices d JOIN policies p ON p.id=d.policy_id ORDER BY d.ip,d.id")
        .fetch_all(&mut **transaction).await?;
    let mut assigned = HashMap::new();
    for row in devices {
        let ip: String = row.try_get("ip")?;
        let ip = ip
            .parse::<std::net::IpAddr>()
            .map_err(|_| ApiError::bad_request("Device policy requires a valid device IP address"))?
            .to_string();
        let policy_id: Uuid = row.try_get("policy_id")?;
        if assigned
            .insert(ip.clone(), policy_id)
            .is_some_and(|previous| previous != policy_id)
        {
            return Err(ApiError::conflict(
                "Devices with the same IP have conflicting policies",
            ));
        }
        let policy_rules: Vec<String> = row.try_get("rules")?;
        for rule in policy_rules {
            rules.insert(providers::map_policy_rule(&rule, &ip)?);
        }
    }
    if rules.len() > 100_000 {
        return Err(ApiError::bad_request("Too many managed filtering rules"));
    }
    Ok(rules.into_iter().collect())
}

async fn apply(
    State(state): State<AppState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(input): Json<ApplyRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    if !input.confirm {
        return Err(ApiError::bad_request(
            "Applying DNS rules requires an explicit confirm:true",
        ));
    }
    crate::audit(
        &state,
        &actor,
        "integration.apply.requested",
        &id.to_string(),
    )
    .await?;
    let mut transaction = locked_transaction(&state.db, id).await?;
    let row = load_row(&mut transaction, id).await?;
    let managed = managed_rules(&mut transaction).await?;
    let provider = make_provider(&state, &row)?;
    let result = async {
        let existing = provider.filtering_rules().await?;
        let merged = providers::merge_managed_rules(&existing, &managed)?;
        if existing == merged {
            return Ok(false);
        }
        if provider.filtering_rules().await? != existing {
            return Err(ApiError::conflict(
                "Remote filtering rules changed during apply; retry",
            ));
        }
        provider.set_filtering_rules(&merged).await?;
        Ok(true)
    }
    .await;
    match result {
        Ok(changed) => {
            sqlx::query("UPDATE integrations SET last_error=NULL WHERE id=$1")
                .bind(id)
                .execute(&mut *transaction)
                .await?;
            transaction.commit().await?;
            crate::audit(&state, &actor, "integration.apply", &id.to_string()).await?;
            Ok(Json(
                json!({"integration_id":id,"applied":true,"changed":changed,"managed_rules":managed.len()}),
            ))
        }
        Err(error) => {
            save_failure(
                &mut transaction,
                id,
                "Filtering apply failed; verify engine state before retrying",
            )
            .await?;
            transaction.commit().await?;
            Err(error)
        }
    }
}

pub async fn background_sync(state: AppState) {
    loop {
        let settings = sqlx::query(
            "SELECT retention_days,sync_interval_seconds FROM app_settings WHERE id=true",
        )
        .fetch_optional(&state.db)
        .await;
        let (retention, interval) = match settings {
            Ok(Some(row)) => (
                row.try_get::<i32, _>("retention_days")
                    .unwrap_or(30)
                    .clamp(1, 3650),
                row.try_get::<i32, _>("sync_interval_seconds")
                    .unwrap_or(60)
                    .clamp(30, 86400),
            ),
            Ok(None) => (30, 60),
            Err(_) => {
                tracing::warn!("Could not read integration synchronization settings");
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            }
        };
        if sqlx::query(
            "DELETE FROM dns_queries WHERE occurred_at < now() - make_interval(days => $1)",
        )
        .bind(retention)
        .execute(&state.db)
        .await
        .is_err()
        {
            tracing::warn!("Could not clean up retained DNS query records");
        }
        for statement in [
            "DELETE FROM sessions WHERE expires_at<now()",
            "DELETE FROM auth_attempts WHERE window_start<now()-interval '1 day'",
        ] {
            if sqlx::query(statement).execute(&state.db).await.is_err() {
                tracing::warn!("Could not clean up expired authentication records");
            }
        }
        match sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM integrations WHERE enabled=true ORDER BY id",
        )
        .fetch_all(&state.db)
        .await
        {
            Ok(ids) => {
                for id in ids {
                    if sync_integration(&state, id, true).await.is_err() {
                        tracing::warn!(integration_id = %id, "Read-only integration synchronization failed or is busy");
                    }
                }
            }
            Err(_) => tracing::warn!("Could not list enabled DNS integrations"),
        }
        tokio::time::sleep(Duration::from_secs(interval as u64)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test(migrations = "./migrations")]
    async fn local_mutations_and_audits_commit_or_rollback_together(pool: PgPool) {
        use std::{path::PathBuf, sync::Arc};

        struct TemporaryKey(PathBuf);
        impl Drop for TemporaryKey {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let key =
            TemporaryKey(std::env::temp_dir().join(format!("hdns-audit-{}.key", Uuid::new_v4())));
        let state = AppState {
            db: pool.clone(),
            crypto: Arc::new(crate::security::Crypto::load_or_create(&key.0).unwrap()),
            http: reqwest::Client::new(),
            config: Arc::new(crate::config::Config {
                host: "127.0.0.1".parse().unwrap(),
                port: 8080,
                database_url: String::new(),
                encryption_key_file: key.0.clone(),
                public_origin: "http://localhost:8080".into(),
                secure_cookies: false,
            }),
        };
        let missing_actor = Actor {
            id: Uuid::nil(),
            username: "missing-audit-actor".into(),
        };
        let input = || CreateIntegration {
            name: "atomic-audit".into(),
            url: "http://127.0.0.1:1".into(),
            username: "mock".into(),
            password: "mock-only-secret".into(),
            engine: None,
        };
        assert!(
            create(State(state.clone()), missing_actor.clone(), Json(input()))
                .await
                .is_err()
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM integrations")
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );

        let actor = Actor {
            id: sqlx::query_scalar("INSERT INTO users(username,password_hash) VALUES('audit-tester','unused-test-hash') RETURNING id")
                .fetch_one(&pool).await.unwrap(),
            username: "audit-tester".into(),
        };
        let (_, Json(integration)) = create(State(state.clone()), actor.clone(), Json(input()))
            .await
            .unwrap();
        let update_input = || UpdateIntegration {
            name: Some("updated-audit".into()),
            url: None,
            username: None,
            password: None,
            engine: None,
            enabled: None,
        };
        assert!(
            update(
                State(state.clone()),
                missing_actor.clone(),
                Path(integration.id),
                Json(update_input())
            )
            .await
            .is_err()
        );
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT name FROM integrations WHERE id=$1")
                .bind(integration.id)
                .fetch_one(&pool)
                .await
                .unwrap(),
            "atomic-audit"
        );
        let Json(updated) = update(
            State(state.clone()),
            actor.clone(),
            Path(integration.id),
            Json(update_input()),
        )
        .await
        .unwrap();
        assert_eq!(updated.name, "updated-audit");
        assert!(
            remove(State(state.clone()), missing_actor, Path(integration.id))
                .await
                .is_err()
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM integrations WHERE id=$1")
                .bind(integration.id)
                .fetch_one(&pool)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            remove(State(state), actor, Path(integration.id))
                .await
                .unwrap(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM integrations")
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );
        let actions = sqlx::query_scalar::<_, String>("SELECT action FROM audit_logs ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(
            actions,
            vec![
                "integration.create",
                "integration.update",
                "integration.delete"
            ]
        );
    }

    #[test]
    fn integration_serialization_never_exposes_credentials_or_cursor() {
        let integration = Integration {
            id: Uuid::nil(),
            name: "mock".into(),
            engine: "adguard_home".into(),
            url: "http://localhost/".into(),
            enabled: true,
            status: "pending".into(),
            last_error: None,
            last_sync: None,
        };
        let value = serde_json::to_value(integration).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 8);
        for key in ["username", "password", "credentials", "sync_cursor"] {
            assert!(value.get(key).is_none());
        }
    }

    #[test]
    fn apply_requires_an_explicit_boolean_confirmation() {
        assert!(serde_json::from_value::<ApplyRequest>(json!({})).is_err());
        assert!(serde_json::from_value::<ApplyRequest>(json!({"confirm":"true"})).is_err());
        assert!(
            !serde_json::from_value::<ApplyRequest>(json!({"confirm":false}))
                .unwrap()
                .confirm
        );
        assert!(
            serde_json::from_value::<ApplyRequest>(json!({"confirm":true}))
                .unwrap()
                .confirm
        );
    }

    #[test]
    fn update_accepts_missing_credentials_and_rejects_unknown_fields() {
        let input =
            serde_json::from_value::<UpdateIntegration>(json!({"name":"new name"})).unwrap();
        assert!(input.username.is_none() && input.password.is_none());
        assert!(
            serde_json::from_value::<UpdateIntegration>(json!({"credentials":"injected"})).is_err()
        );
    }

    #[test]
    fn missing_or_blank_password_preserves_existing_credentials() {
        let mut credentials = Credentials {
            username: "admin".into(),
            password: "old-secret".into(),
        };
        assert!(!merge_credentials(&mut credentials, None, None));
        assert!(!merge_credentials(
            &mut credentials,
            Some(" ".into()),
            Some("\t ".into())
        ));
        assert_eq!(credentials.username, "admin");
        assert_eq!(credentials.password, "old-secret");
        assert!(merge_credentials(
            &mut credentials,
            Some("new-admin".into()),
            None
        ));
        assert_eq!(credentials.username, "new-admin");
        assert_eq!(credentials.password, "old-secret");
        assert!(merge_credentials(
            &mut credentials,
            None,
            Some("new-secret".into())
        ));
        assert_eq!(credentials.password, "new-secret");
    }

    #[test]
    fn lock_key_is_stable_and_names_are_validated() {
        assert_eq!(advisory_key(Uuid::nil()), advisory_key(Uuid::nil()));
        assert_ne!(advisory_key(Uuid::nil()), advisory_key(Uuid::from_u128(1)));
        assert_eq!(validate_name("  mock  ").unwrap(), "mock");
        assert!(validate_name(" ").is_err());
        assert!(validate_name("bad\nname").is_err());
        assert!(validate_name(&"a".repeat(101)).is_err());
        assert!(validate_engine("unsupported").is_err());
    }
}
