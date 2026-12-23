//! Timestamp text that the API writes and accepts. Times come from JSON, so these
//! tests name no date library and hold for any other one.
use super::{
    DateRange, MitigationResponse, URL_SAFE_NO_PAD, decode_list_cursor, decode_mitigation_cursor,
    parse_date_range,
};
use crate::correlation::webhook::{CompiledAdapter, WebhookAdapter, map_payload};
use crate::domain::{AttackEvent, AttackEventInput, AttackVector, Mitigation, MitigationIntent};
use base64::Engine as _;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use uuid::Uuid;

fn at<T: DeserializeOwned>(time: &str) -> T {
    serde_json::from_value(time.into()).unwrap()
}

fn text(time: impl Serialize) -> Value {
    serde_json::to_value(time).unwrap()
}

/// A rule admitted at `time`.
fn rule(time: &str, ttl_seconds: u32) -> Mitigation {
    let intent = MitigationIntent {
        event_id: Uuid::nil(),
        customer_id: None,
        service_id: None,
        pop: "test-pop".into(),
        match_criteria: serde_json::from_value(
            json!({"dst_prefix": "203.0.113.10/32", "dst_ports": []}),
        )
        .unwrap(),
        action_type: crate::domain::ActionType::Discard,
        action_params: Default::default(),
        ttl_seconds,
        unban_hold_seconds: 0,
        reason: "test".into(),
    };
    Mitigation::from_intent_at(
        intent,
        "203.0.113.10".into(),
        AttackVector::UdpFlood,
        at(time),
    )
}

fn event(time: &str) -> Result<AttackEventInput, serde_json::Error> {
    serde_json::from_value(json!({
        "timestamp": time, "source": "test", "victim_ip": "203.0.113.10", "vector": "udp_flood",
    }))
}

/// Input, then the text without its offset: no fraction, or three, six or nine
/// digits, so trailing zeros stay.
const TIMES: [(&str, &str); 7] = [
    ("2026-12-22T10:00:00Z", "2026-12-22T10:00:00"),
    ("2026-12-22T10:00:00.1Z", "2026-12-22T10:00:00.100"),
    ("2026-12-22T10:00:00.12Z", "2026-12-22T10:00:00.120"),
    ("2026-12-22T10:00:00.1234Z", "2026-12-22T10:00:00.123400"),
    (
        "2026-12-22T10:00:00.1234567Z",
        "2026-12-22T10:00:00.123456700",
    ),
    (
        "2026-12-22T10:00:00.123456789Z",
        "2026-12-22T10:00:00.123456789",
    ),
    ("0000-01-01T00:00:00Z", "0000-01-01T00:00:00"),
];

/// Also the body of every WebSocket mitigation message.
#[test]
fn mitigations_end_times_with_a_numeric_offset() {
    for (time, text) in TIMES {
        let rule = MitigationResponse::from(&rule(time, 0));
        for written in [rule.created_at, rule.updated_at, rule.expires_at] {
            assert_eq!(written, format!("{text}+00:00"));
        }
    }
}

/// Trailing zeros are left out here.
#[test]
fn events_end_times_with_z() {
    for (time, text) in TIMES {
        let event = AttackEvent::from_input(event(time).unwrap());
        let short = if text.contains('.') {
            text.trim_end_matches('0')
        } else {
            text
        };
        assert_eq!(
            serde_json::to_value(event).unwrap()["event_timestamp"],
            format!("{short}Z")
        );
    }
}

/// Cursors that clients hold across an upgrade, in either offset spelling.
#[test]
fn cursors_keep_their_exact_instant() {
    let id = Uuid::from_u128(1);
    for (time, text) in TIMES {
        for offset in ["Z", "+00:00"] {
            let position = URL_SAFE_NO_PAD.encode(format!("{text}{offset}\n{id}"));
            let cursor = decode_list_cursor(&format!("a1.{position}"), "a1.").unwrap();
            assert_eq!((cursor.timestamp, cursor.id), (at(time), id));
            let cursor = decode_mitigation_cursor(&format!("m1.{position}")).unwrap();
            assert_eq!((cursor.created_at, cursor.mitigation_id), (at(time), id));
        }
    }
}

/// What a report and a query read, `None` when they refuse.
fn read(time: &str) -> [Option<Value>; 2] {
    let report = event(time).ok().map(|event| text(event.timestamp));

    // Webhook adapters read the same times as an event body.
    let adapter: WebhookAdapter = serde_json::from_value(json!({
        "name": "test", "auth": {"type": "none"},
        "fields": {"victim_ip": "$.ip", "timestamp": "$.at"},
    }))
    .unwrap();
    let compiled = CompiledAdapter::compile(&adapter).unwrap();
    let mapped = map_payload(
        &adapter,
        &compiled,
        &json!({"ip": "203.0.113.10", "at": time}),
    )
    .remove(0);
    assert_eq!(mapped.ok().map(|event| text(event.timestamp)), report);

    // Cursors and the observation totals read the same times as a filter.
    let filter: Option<DateRange> = parse_date_range(Some(time), None).ok();
    let filter = filter.map(|(start, _)| text(start));
    let position = URL_SAFE_NO_PAD.encode(format!("{time}\n{}", Uuid::nil()));
    let cursor = decode_list_cursor(&format!("a1.{position}"), "a1.");
    let cursor = cursor.map(|cursor| text(cursor.timestamp));
    assert_eq!(cursor, filter, "{time}");
    [report, filter]
}

#[test]
fn rfc3339_input_is_accepted_and_other_text_refused() {
    let ten = Some("2026-12-22T10:00:00Z".into());
    for time in [
        "2026-12-22T10:00:00Z",
        "2026-12-22t10:00:00z",
        "2026-12-22 10:00:00Z",
        "2026-12-22T10:00:00-00:00",
        "2026-12-22T12:30:00+02:30",
        "2026-12-21T12:00:00-22:00",
    ] {
        assert_eq!(read(time), [ten.clone(), ten.clone()], "{time}");
    }
    for time in [
        "",
        "now",
        "infinity",
        "1800000000",
        "2026-12-22",
        "2026-12-22T10:00:00",
        "2026-12-22_10:00:00Z",
        "2026-12-22T10:00:00.Z",
        "2026-12-22T10:00:61Z",
        "2026-12-22T24:00:00Z",
        "2026-02-30T10:00:00Z",
        "2026-12-22T10:00:00+02:60",
        "2026-12-22T10:00:00Zjunk",
        "10000-01-01T00:00:00Z",
    ] {
        assert_eq!(read(time), [None, None], "{time}");
    }
}

/// Not RFC 3339, or at its edge.
#[test]
fn unusual_input_is_read_as_today() {
    let some = |time: &str| Some(Value::from(time));
    let ten = some("2026-12-22T10:00:00Z");
    // Read in a report, so its ban is not refused. A query refuses it.
    for time in [
        " 2026-12-22T10:00:00Z ",
        "2026-12-22 10:00:00 Z",
        "2026-12-22 10:00:00 UTC",
        "2026-12-22 12:00:00 +02:00",
    ] {
        assert_eq!(read(time), [ten.clone(), None], "{time}");
    }
    for time in [
        "2026-12-22T12:00:00+0200",
        "2026-12-22T12:00:00+02",
        "2026-12-22T10:00Z",
        "2026-12-22T10Z",
        "20261222T100000Z",
        "2026-12-23T10:00:00+24:00",
        "2026-12-22T10:00:00Z[UTC]",
    ] {
        assert_eq!(read(time), [ten.clone(), ten.clone()], "{time}");
    }
    let half = some("2026-12-22T10:00:00.5Z");
    assert_eq!(read("2026-12-22T10:00:00,5Z"), [half.clone(), half.clone()]);
    // Refused everywhere.
    for time in ["+2026-12-22T10:00:00Z", "2026-1-2T3:04:05Z"] {
        assert_eq!(read(time), [None, None], "{time}");
    }
    // Digits past the ninth are cut, never rounded.
    assert_eq!(
        read("2026-12-22T10:00:00.1234567899Z"),
        [some("2026-12-22T10:00:00.123456789Z"), None]
    );
    // A leap second is the second before it.
    for minute in ["2016-12-31T23:59", "2026-12-22T23:59"] {
        let last = some(&format!("{minute}:59Z"));
        assert_eq!(read(&format!("{minute}:60Z")), [last.clone(), last]);
    }
}

/// Years outside 0 to 9999, and the last hours of 9999.
#[test]
fn far_years_are_refused_where_no_time_can_hold_them() {
    let some = |time: &str| Some(Value::from(time));
    let last = "9999-12-30T22:00:00.999999999Z";
    assert_eq!(read(last), [some(last), some(last)]);
    for time in [
        "9999-12-30T22:00:01Z",
        "9999-12-31T23:59:59-10:00",
        "+10000-01-01T00:00:00Z",
        "-0001-01-01T00:00:00Z",
    ] {
        assert_eq!(read(time), [None, None], "{time}");
    }
}

#[test]
fn report_year_floor_applies_after_offset_and_cleanup() {
    let first = "0000-01-01T00:00:00Z";
    let go_zero = "0001-01-01T00:00:00Z";
    for time in [first, go_zero] {
        assert_eq!(read(time), [Some(time.into()), Some(time.into())]);
    }
    assert_eq!(
        read("0000-01-01 01:00:00 +01:00"),
        [Some(first.into()), None]
    );
    for time in [
        "-000001-12-31T23:59:59Z",
        "-000001-12-31T23:59:59.999999999Z",
        "-005000-01-01T00:00:00Z",
        "0000-01-01T00:00:00+01:00",
        "0000-01-01 00:00:00 +01:00",
    ] {
        assert_eq!(read(time), [None, None], "{time}");
    }
}

/// The longest lifetime a rule can ask for.
#[test]
fn a_rule_expires_exactly_its_ttl_after_admission() {
    let rule = rule("2026-12-22T10:00:00.123456789Z", u32::MAX);
    assert_eq!(text(rule.expires_at), "2163-01-28T16:28:15.123456789Z");
}
