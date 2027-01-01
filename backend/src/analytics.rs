use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Postgres, Row, Transaction, postgres::PgRow};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    timestamp,
};

const QUERY_COLUMNS: &str =
    "id, integration_id, occurred_at, domain, client, record_type, blocked, elapsed_ms";
const QUERY_FILTER: &str = "WHERE occurred_at >= $1 AND occurred_at < $2
    AND ($3::text IS NULL OR domain ILIKE $3 ESCAPE '\\' OR client ILIKE $3 ESCAPE '\\')
    AND ($4::boolean IS NULL OR blocked = $4)
    AND ($5::text IS NULL OR record_type = $5)
    AND ($6::text IS NULL OR client = $6)";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/dashboard", get(analytics))
        .route("/api/v1/analytics", get(analytics))
        .route("/api/v1/queries", get(list_queries))
        .route("/api/v1/queries/{id}", get(get_query))
}

fn period_hours(period: Option<&str>) -> ApiResult<i64> {
    match period.unwrap_or("24h") {
        "24h" => Ok(24),
        "7d" => Ok(7 * 24),
        "30d" => Ok(30 * 24),
        _ => Err(ApiError::bad_request("period must be 24h, 7d, or 30d")),
    }
}

fn bucket_interval(interval: Option<&str>, hours: i64) -> ApiResult<&'static str> {
    match interval.unwrap_or(if hours == 24 { "hour" } else { "day" }) {
        "hour" => Ok("hour"),
        "day" => Ok("day"),
        "week" => Ok("week"),
        _ => Err(ApiError::bad_request("interval must be hour, day, or week")),
    }
}

async fn read_snapshot(state: &AppState) -> ApiResult<Transaction<'static, Postgres>> {
    let mut transaction = state.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *transaction)
        .await?;
    Ok(transaction)
}

async fn database_now(transaction: &mut Transaction<'_, Postgres>) -> ApiResult<OffsetDateTime> {
    Ok(sqlx::query_scalar("SELECT CURRENT_TIMESTAMP")
        .fetch_one(&mut **transaction)
        .await?)
}

fn query_json(row: &PgRow) -> ApiResult<Value> {
    Ok(json!({
        "id": row.try_get::<i64, _>("id")?,
        "integration_id": row.try_get::<Uuid, _>("integration_id")?,
        "occurred_at": timestamp::rfc3339(row.try_get::<OffsetDateTime, _>("occurred_at")?),
        "domain": row.try_get::<String, _>("domain")?,
        "client": row.try_get::<String, _>("client")?,
        "record_type": row.try_get::<String, _>("record_type")?,
        "blocked": row.try_get::<bool, _>("blocked")?,
        "elapsed_ms": row.try_get::<f64, _>("elapsed_ms")?,
    }))
}

fn domain_counts(rows: &[PgRow]) -> ApiResult<Vec<Value>> {
    rows.iter()
        .map(|row| -> ApiResult<Value> {
            Ok(json!({
                "domain": row.try_get::<String, _>("domain")?,
                "queries": row.try_get::<i64, _>("queries")?,
            }))
        })
        .collect()
}

fn block_percentage(total: i64, blocked: i64) -> f64 {
    if total == 0 {
        0.0
    } else {
        blocked as f64 * 100.0 / total as f64
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnalyticsQuery {
    period: Option<String>,
    interval: Option<String>,
}

async fn analytics(
    State(state): State<AppState>,
    Query(query): Query<AnalyticsQuery>,
) -> ApiResult<Json<Value>> {
    let hours = period_hours(query.period.as_deref())?;
    let interval = bucket_interval(query.interval.as_deref(), hours)?;
    let mut transaction = read_snapshot(&state).await?;
    let end = database_now(&mut transaction).await?;
    let start = end - Duration::hours(hours);
    let counts = sqlx::query(
        "SELECT COUNT(*) AS total_queries, COUNT(*) FILTER (WHERE blocked) AS blocked_queries
        FROM dns_queries WHERE occurred_at >= $1 AND occurred_at < $2",
    )
    .bind(start)
    .bind(end)
    .fetch_one(&mut *transaction)
    .await?;
    let total: i64 = counts.try_get("total_queries")?;
    let blocked: i64 = counts.try_get("blocked_queries")?;
    let timeline_rows = sqlx::query(
        "SELECT date_trunc($3::text, occurred_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS time,
        COUNT(*) AS queries, COUNT(*) FILTER (WHERE blocked) AS blocked
        FROM dns_queries WHERE occurred_at >= $1 AND occurred_at < $2 GROUP BY 1 ORDER BY 1",
    )
    .bind(start)
    .bind(end)
    .bind(interval)
    .fetch_all(&mut *transaction)
    .await?;
    let timeline = timeline_rows
        .iter()
        .map(|row| -> ApiResult<Value> {
            Ok(json!({
                "time": timestamp::rfc3339(row.try_get::<OffsetDateTime, _>("time")?),
                "queries": row.try_get::<i64, _>("queries")?,
                "blocked": row.try_get::<i64, _>("blocked")?,
            }))
        })
        .collect::<ApiResult<Vec<_>>>()?;
    let domain_rows = sqlx::query(
        "SELECT domain, COUNT(*) AS queries FROM dns_queries WHERE occurred_at >= $1 AND occurred_at < $2
        GROUP BY domain ORDER BY queries DESC, domain ASC LIMIT $3"
    ).bind(start).bind(end).bind(10_i64).fetch_all(&mut *transaction).await?;
    let client_rows = sqlx::query(
        "SELECT client, COUNT(*) AS queries FROM dns_queries WHERE occurred_at >= $1 AND occurred_at < $2
        GROUP BY client ORDER BY queries DESC, client ASC LIMIT $3"
    ).bind(start).bind(end).bind(10_i64).fetch_all(&mut *transaction).await?;
    let clients = client_rows
        .iter()
        .map(|row| -> ApiResult<Value> {
            Ok(json!({
                "client": row.try_get::<String, _>("client")?,
                "queries": row.try_get::<i64, _>("queries")?,
            }))
        })
        .collect::<ApiResult<Vec<_>>>()?;
    let blocked_rows = sqlx::query(
        "SELECT domain, COUNT(*) AS queries FROM dns_queries WHERE occurred_at >= $1 AND occurred_at < $2 AND blocked
        GROUP BY domain ORDER BY queries DESC, domain ASC LIMIT $3"
    ).bind(start).bind(end).bind(10_i64).fetch_all(&mut *transaction).await?;
    let recent_statement = format!(
        "SELECT {QUERY_COLUMNS} FROM dns_queries WHERE occurred_at >= $1 AND occurred_at < $2 ORDER BY occurred_at DESC, id DESC LIMIT $3"
    );
    let recent_rows = sqlx::query(AssertSqlSafe(recent_statement))
        .bind(start)
        .bind(end)
        .bind(20_i64)
        .fetch_all(&mut *transaction)
        .await?;
    let integrations = sqlx::query(
        "SELECT COUNT(*) AS integration_count, MAX(last_sync) AS last_sync FROM integrations",
    )
    .fetch_one(&mut *transaction)
    .await?;
    let result = json!({
        "total_queries": total,
        "blocked_queries": blocked,
        "allowed_queries": total - blocked,
        "block_percentage": block_percentage(total, blocked),
        "queries_over_time": timeline,
        "top_domains": domain_counts(&domain_rows)?,
        "top_clients": clients,
        "top_blocked_domains": domain_counts(&blocked_rows)?,
        "recent_activity": recent_rows.iter().map(query_json).collect::<ApiResult<Vec<_>>>()?,
        "integration_count": integrations.try_get::<i64, _>("integration_count")?,
        "last_sync": integrations.try_get::<Option<OffsetDateTime>, _>("last_sync")?.map(timestamp::rfc3339),
    });
    transaction.commit().await?;
    Ok(Json(result))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryLogParams {
    search: Option<String>,
    status: Option<String>,
    #[serde(rename = "type")]
    record_type: Option<String>,
    client: Option<String>,
    page: Option<i64>,
    page_size: Option<i64>,
    period: Option<String>,
}

struct QueryFilters {
    hours: i64,
    search: Option<String>,
    blocked: Option<bool>,
    record_type: Option<String>,
    client: Option<String>,
    page: i64,
    page_size: i64,
    offset: i64,
}

fn optional_text(value: Option<String>, field: &str, maximum: usize) -> ApiResult<Option<String>> {
    value
        .map(|value| {
            if value.len() > maximum || value.chars().any(char::is_control) {
                return Err(ApiError::bad_request(format!(
                    "{field} must be at most {maximum} bytes and contain no control characters"
                )));
            }
            let value = value.trim();
            Ok(if value.is_empty() {
                None
            } else {
                Some(value.to_owned())
            })
        })
        .transpose()
        .map(Option::flatten)
}

impl QueryLogParams {
    fn validate(self) -> ApiResult<QueryFilters> {
        let hours = period_hours(self.period.as_deref())?;
        let blocked = match self.status.as_deref().unwrap_or("all") {
            "all" => None,
            "blocked" => Some(true),
            "allowed" => Some(false),
            _ => {
                return Err(ApiError::bad_request(
                    "status must be all, blocked, or allowed",
                ));
            }
        };
        let page = self.page.unwrap_or(1);
        let page_size = self.page_size.unwrap_or(50);
        if page < 1 || !(1..=200).contains(&page_size) {
            return Err(ApiError::bad_request(
                "page must be positive and page_size must be between 1 and 200",
            ));
        }
        let offset = (page - 1).checked_mul(page_size).ok_or_else(|| {
            ApiError::bad_request("Requested page exceeds the supported offset range")
        })?;
        let search = optional_text(self.search, "search", 253)?.map(|value| {
            format!(
                "%{}%",
                value
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            )
        });
        let record_type =
            optional_text(self.record_type, "type", 32)?.map(|value| value.to_ascii_uppercase());
        if record_type.as_ref().is_some_and(|value| {
            !value
                .bytes()
                .all(|character| character.is_ascii_alphanumeric() || character == b'-')
        }) {
            return Err(ApiError::bad_request(
                "type must contain only ASCII letters, digits, or hyphens",
            ));
        }
        let client = optional_text(self.client, "client", 255)?;
        Ok(QueryFilters {
            hours,
            search,
            blocked,
            record_type,
            client,
            page,
            page_size,
            offset,
        })
    }
}

async fn list_queries(
    State(state): State<AppState>,
    Query(query): Query<QueryLogParams>,
) -> ApiResult<Json<Value>> {
    let filters = query.validate()?;
    let mut transaction = read_snapshot(&state).await?;
    let end = database_now(&mut transaction).await?;
    let start = end - Duration::hours(filters.hours);
    let count_statement = format!("SELECT COUNT(*) FROM dns_queries {QUERY_FILTER}");
    let total: i64 = sqlx::query_scalar(AssertSqlSafe(count_statement))
        .bind(start)
        .bind(end)
        .bind(&filters.search)
        .bind(filters.blocked)
        .bind(&filters.record_type)
        .bind(&filters.client)
        .fetch_one(&mut *transaction)
        .await?;
    let statement = format!(
        "SELECT {QUERY_COLUMNS} FROM dns_queries {QUERY_FILTER} ORDER BY occurred_at DESC, id DESC LIMIT $7 OFFSET $8"
    );
    let rows = sqlx::query(AssertSqlSafe(statement))
        .bind(start)
        .bind(end)
        .bind(&filters.search)
        .bind(filters.blocked)
        .bind(&filters.record_type)
        .bind(&filters.client)
        .bind(filters.page_size)
        .bind(filters.offset)
        .fetch_all(&mut *transaction)
        .await?;
    let items = rows.iter().map(query_json).collect::<ApiResult<Vec<_>>>()?;
    transaction.commit().await?;
    Ok(Json(
        json!({ "items": items, "total": total, "page": filters.page, "page_size": filters.page_size }),
    ))
}

async fn get_query(State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    if id < 1 {
        return Err(ApiError::bad_request("Query id must be positive"));
    }
    let statement =
        format!("SELECT {QUERY_COLUMNS}, source_id, response FROM dns_queries WHERE id = $1");
    let row = sqlx::query(AssertSqlSafe(statement))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("Query not found"))?;
    let mut result = query_json(&row)?;
    result["source_id"] = json!(row.try_get::<String, _>("source_id")?);
    result["response"] = row.try_get::<Value, _>("response")?;
    Ok(Json(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods_and_intervals_are_allowlisted() {
        assert_eq!(period_hours(None).ok(), Some(24));
        assert_eq!(period_hours(Some("7d")).ok(), Some(168));
        assert_eq!(period_hours(Some("30d")).ok(), Some(720));
        for period in ["", "1h", "365d", "24h; DROP TABLE dns_queries"] {
            assert!(period_hours(Some(period)).is_err());
        }
        assert_eq!(bucket_interval(None, 24).ok(), Some("hour"));
        assert_eq!(bucket_interval(None, 168).ok(), Some("day"));
        for interval in ["hour", "day", "week"] {
            assert_eq!(bucket_interval(Some(interval), 24).ok(), Some(interval));
        }
        assert!(bucket_interval(Some("minute"), 24).is_err());
    }

    #[test]
    fn pagination_defaults_and_boundaries() {
        let filters = QueryLogParams::default().validate().unwrap();
        assert_eq!(
            (filters.page, filters.page_size, filters.offset),
            (1, 50, 0)
        );
        let filters = QueryLogParams {
            page: Some(3),
            page_size: Some(200),
            ..Default::default()
        }
        .validate()
        .unwrap();
        assert_eq!(filters.offset, 400);
        for (page, page_size) in [(0, 50), (-1, 50), (1, 0), (1, 201), (i64::MAX, 200)] {
            assert!(
                QueryLogParams {
                    page: Some(page),
                    page_size: Some(page_size),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
    }

    #[test]
    fn validates_filters_and_escapes_search() {
        let filters = QueryLogParams {
            search: Some("a%b_c\\d".into()),
            status: Some("blocked".into()),
            record_type: Some("aaaa".into()),
            client: Some(" 10.0.0.1 ".into()),
            ..Default::default()
        }
        .validate()
        .unwrap();
        assert_eq!(filters.search.as_deref(), Some("%a\\%b\\_c\\\\d%"));
        assert_eq!(filters.blocked, Some(true));
        assert_eq!(filters.record_type.as_deref(), Some("AAAA"));
        assert_eq!(filters.client.as_deref(), Some("10.0.0.1"));
        assert!(
            QueryLogParams {
                status: Some("unknown".into()),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            QueryLogParams {
                record_type: Some("A; DROP TABLE".into()),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            QueryLogParams {
                record_type: Some("é".into()),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            QueryLogParams {
                search: Some("a".repeat(254)),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            QueryLogParams {
                client: Some("a".repeat(256)),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(optional_text(Some("a\nb".into()), "search", 253).is_err());
    }

    #[test]
    fn distinguishes_allowed_from_all() {
        for (status, expected) in [
            ("all", None),
            ("allowed", Some(false)),
            ("blocked", Some(true)),
        ] {
            let filters = QueryLogParams {
                status: Some(status.into()),
                ..Default::default()
            }
            .validate()
            .unwrap();
            assert_eq!(filters.blocked, expected);
        }
        let filters = QueryLogParams {
            search: Some(" ".into()),
            record_type: Some("".into()),
            client: Some(" ".into()),
            ..Default::default()
        }
        .validate()
        .unwrap();
        assert!(
            filters.search.is_none() && filters.record_type.is_none() && filters.client.is_none()
        );
    }

    #[test]
    fn empty_statistics_do_not_invent_activity() {
        assert_eq!(block_percentage(0, 0), 0.0);
        assert_eq!(block_percentage(200, 50), 25.0);
        assert_eq!(block_percentage(7, 7), 100.0);
        assert_eq!(domain_counts(&[]).unwrap(), Vec::<Value>::new());
    }
}
