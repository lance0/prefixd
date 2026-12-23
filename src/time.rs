//! Times where their exact text or their column type matters.
//!
//! Everywhere else a time is a plain `jiff::Timestamp`. Its own text drops
//! trailing zeros, but clients, cursors, saved diversions and rollback receipts
//! hold text with no fraction or with three, six or nine digits.
use jiff::{Timestamp, tz::Offset};
use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

fn fraction_digits(time: Timestamp) -> usize {
    match time.subsec_nanosecond() {
        0 => 0,
        nanos if nanos % 1_000_000 == 0 => 3,
        nanos if nanos % 1_000 == 0 => 6,
        _ => 9,
    }
}

/// `2026-12-22T10:00:00.120+00:00`, the text of API responses, cursors and alerts.
pub fn rfc3339(time: Timestamp) -> String {
    let digits = fraction_digits(time);
    format!("{:.digits$}", time.display_with_offset(Offset::UTC))
}

/// `2026-12-22T10:00:00.120Z`, for JSON that is compared or hashed after it was
/// stored. Another spelling of the same time would read as a changed record.
pub mod stored {
    use super::{Deserialize as _, Deserializer, Serializer, Timestamp, fraction_digits};

    pub fn serialize<S: Serializer>(time: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
        let digits = fraction_digits(*time);
        serializer.collect_str(&format_args!("{time:.digits$}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Timestamp, D::Error> {
        Timestamp::deserialize(deserializer)
    }
}

const YEAR_ZERO: Timestamp = Timestamp::constant(-62_167_219_200, 0);

/// The time in a filter or a cursor. RFC 3339 starts at year zero, and earlier
/// years soon leave PostgreSQL's range, so they are refused.
pub(crate) fn parse_rfc3339(text: &str) -> Option<Timestamp> {
    text.parse().ok().filter(|time| *time >= YEAR_ZERO)
}

/// The time in a detector's report. A detector can send looser text than RFC
/// 3339, and a refused time would refuse its ban, so text that does not parse
/// is tidied and tried once more.
pub fn parse_report(text: &str) -> Result<Timestamp, jiff::Error> {
    let time: Timestamp = text
        .parse()
        .or_else(|error| tidy(text).parse().map_err(|_| error))?;
    if time < YEAR_ZERO {
        return Err(jiff::Error::from_args(format_args!(
            "report time precedes year zero in UTC"
        )));
    }
    Ok(time)
}

/// Trims, writes `UTC` as `Z`, drops the space before an offset and cuts
/// fraction digits after the ninth.
fn tidy(text: &str) -> String {
    let text = text.trim();
    let utc = text
        .len()
        .checked_sub(3)
        .and_then(|at| text.split_at_checked(at))
        .filter(|(_, zone)| zone.eq_ignore_ascii_case("UTC"));
    let (time, zone) = match (utc, text.rfind(['Z', 'z', '+', '-'])) {
        (Some((time, _)), _) => (time, "Z"),
        (None, Some(at)) => text.split_at(at),
        (None, None) => (text, ""),
    };
    let mut time = time.trim_end();
    if let Some((seconds, fraction)) = time.split_once('.')
        && fraction.len() > 9
        && fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        time = &time[..seconds.len() + 10];
    }
    format!("{time}{zone}")
}

/// [`parse_report`] for a JSON string.
pub(crate) fn deserialize_report<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Timestamp, D::Error> {
    parse_report(&String::deserialize(deserializer)?).map_err(D::Error::custom)
}

/// A nullable column. `#[sqlx(try_from = ...)]` cannot name `Option` of a
/// foreign type.
#[derive(sqlx::Type)]
#[sqlx(transparent)]
pub struct NullableColumn(Option<jiff_sqlx::Timestamp>);

impl From<NullableColumn> for Option<Timestamp> {
    fn from(column: NullableColumn) -> Self {
        column.0.map(jiff_sqlx::Timestamp::to_jiff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loose_report_times_are_read_and_wrong_ones_refused() {
        for (text, read) in [
            (" 2026-12-22T10:00:00Z\n", "2026-12-22T10:00:00Z"),
            ("2026-12-22 10:00:00 Z", "2026-12-22T10:00:00Z"),
            ("2026-12-22 10:00:00 UTC", "2026-12-22T10:00:00Z"),
            ("2026-12-22 10:00:00utc", "2026-12-22T10:00:00Z"),
            ("2026-12-22 12:00:00  +02:00", "2026-12-22T10:00:00Z"),
            ("2026-12-22 08:00:00 -0200", "2026-12-22T10:00:00Z"),
            (
                "2026-12-22 08:00:00.1234567899 -02:00",
                "2026-12-22T10:00:00.123456789Z",
            ),
        ] {
            assert_eq!(parse_report(text).unwrap().to_string(), read, "{text}");
        }
        for text in [
            "",
            "UTC",
            "Z",
            "é",
            "2026-12-22",
            "2026-12-22 UTC",
            "2026-12-22 10:00:00",
            "2026-12-22T10:00:00.123456789xZ",
            "9999-12-31T23:59:59Z",
        ] {
            assert!(parse_report(text).is_err(), "{text}");
        }
    }
}
