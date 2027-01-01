use serde::{Serialize, Serializer};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

pub fn parse(value: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(value, &Rfc3339).map(|value| value.to_offset(UtcOffset::UTC))
}

fn format(value: OffsetDateTime, fixed_nanos: bool, utc_designator: &str) -> String {
    let value = value.to_offset(UtcOffset::UTC);
    let nanos = value.nanosecond();
    let fraction = if fixed_nanos || nanos % 1_000 != 0 {
        format!(".{nanos:09}")
    } else if nanos % 1_000_000 != 0 {
        format!(".{:06}", nanos / 1_000)
    } else if nanos != 0 {
        format!(".{:03}", nanos / 1_000_000)
    } else {
        String::new()
    };
    format!(
        "{}T{:02}:{:02}:{:02}{fraction}{utc_designator}",
        value.date(),
        value.hour(),
        value.minute(),
        value.second(),
    )
}

pub fn rfc3339(value: OffsetDateTime) -> String {
    format(value, false, "Z")
}

pub fn cursor(value: OffsetDateTime) -> String {
    format(value, false, "+00:00")
}

pub fn identity(value: OffsetDateTime) -> String {
    format(value, true, "Z")
}

pub fn serialize_option<Output: Serializer>(
    value: &Option<OffsetDateTime>,
    serializer: Output,
) -> Result<Output::Ok, Output::Error> {
    value.map(rfc3339).serialize(serializer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_preserve_utc_and_fractional_wire_formats() {
        for (input, expected) in [
            ("2026-12-31T12:00:00Z", "2026-12-31T12:00:00Z"),
            ("2026-12-31T12:00:00.1Z", "2026-12-31T12:00:00.100Z"),
            ("2026-12-31T12:00:00.1234Z", "2026-12-31T12:00:00.123400Z"),
            (
                "2026-12-31T12:00:00.123456789Z",
                "2026-12-31T12:00:00.123456789Z",
            ),
            ("2026-12-31T13:00:00.123+01:00", "2026-12-31T12:00:00.123Z"),
        ] {
            let parsed = parse(input).unwrap();
            assert_eq!(rfc3339(parsed), expected);
            assert_eq!(parse(&rfc3339(parsed)).unwrap(), parsed);
            assert_eq!(cursor(parsed), expected.replace('Z', "+00:00"));
        }
        assert_eq!(
            identity(parse("2026-12-31T12:00:00Z").unwrap()),
            "2026-12-31T12:00:00.000000000Z"
        );
        assert!(parse("invalid").is_err());
    }

    #[test]
    fn optional_timestamps_remain_strings_or_null() {
        #[derive(Serialize)]
        struct Response {
            #[serde(serialize_with = "serialize_option")]
            last_sync: Option<OffsetDateTime>,
        }
        assert_eq!(
            serde_json::to_value(Response { last_sync: None }).unwrap()["last_sync"],
            serde_json::Value::Null
        );
        assert_eq!(
            serde_json::to_value(Response {
                last_sync: Some(parse("2026-12-31T12:00:00.1234Z").unwrap())
            })
            .unwrap()["last_sync"],
            "2026-12-31T12:00:00.123400Z"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn postgres_timestamps_preserve_microseconds_and_json_contract(pool: sqlx::PgPool) {
        let expected = parse("2026-12-31T13:00:00.1234+01:00").unwrap();
        let (timestamp, optional): (OffsetDateTime, Option<OffsetDateTime>) =
            sqlx::query_as("SELECT $1::timestamptz, NULL::timestamptz")
                .bind(expected)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(timestamp, expected);
        assert_eq!(rfc3339(timestamp), "2026-12-31T12:00:00.123400Z");
        assert!(optional.is_none());
    }
}
