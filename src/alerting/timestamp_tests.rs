//! The time text that each alert destination receives.
use super::{Alert, discord, opsgenie, pagerduty, slack, teams, telegram};

/// Input, then the text without its offset: no fraction, or three, six or nine
/// digits, so trailing zeros stay.
const TIMES: [(&str, &str); 6] = [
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
];

fn alert(time: &str) -> Alert {
    serde_json::from_value(serde_json::json!({
        "event_type": "mitigation.created", "severity": "warning", "title": "t",
        "message": "m", "source": "prefixd", "timestamp": time,
        "incident_id": "i", "causes": ["withdrawal_pending"],
        "opened_at": time, "resolved_at": time,
    }))
    .unwrap()
}

/// The body that the generic webhook signs. Trailing zeros are left out here.
#[test]
fn the_generic_webhook_ends_times_with_z() {
    for (time, text) in TIMES {
        let body = serde_json::to_value(alert(time)).unwrap();
        let short = if text.contains('.') {
            text.trim_end_matches('0')
        } else {
            text
        };
        for field in ["timestamp", "opened_at", "resolved_at"] {
            assert_eq!(body[field], format!("{short}Z"), "{field}");
        }
    }
}

#[test]
fn chat_and_paging_destinations_end_times_with_a_numeric_offset() {
    for (time, text) in TIMES {
        let alert = alert(time);
        let text = format!("{text}+00:00");
        assert_eq!(
            discord::build_payload(&alert)["embeds"][0]["timestamp"],
            text
        );
        let page = pagerduty::build_payload(&alert, "key");
        assert_eq!(page["payload"]["timestamp"], text);
        let genie = opsgenie::build_payload(&alert);
        for details in [&page["payload"]["custom_details"], &genie["details"]] {
            assert_eq!(details["opened_at"], text);
            assert_eq!(details["resolved_at"], text);
        }
        let footer = format!("prefixd | {text}");
        for payload in [
            slack::build_payload(&alert, None),
            teams::build_payload(&alert),
        ] {
            assert!(payload.to_string().contains(&footer), "{payload}");
        }
        let message = telegram::build_message(&alert);
        assert!(message.ends_with("<i>prefixd | 2026-12-22 10:00:00 UTC</i>"));
    }
}
