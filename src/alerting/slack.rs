use super::Alert;

pub async fn send(
    client: &reqwest::Client,
    webhook_url: &str,
    channel: Option<&str>,
    alert: &Alert,
) -> Result<(), super::Failure> {
    let payload = build_payload(alert, channel);

    let response = client
        .post(webhook_url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| super::request_failure("slack", e))?;

    if !response.status().is_success() {
        let status = response.status();
        return Err(super::platform_failure("slack", status));
    }

    Ok(())
}

fn escape_mrkdwn(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '`' => escaped.push('ˋ'),
            _ => escaped.push(ch),
        }
    }
    escaped
}

pub fn build_payload(alert: &Alert, channel: Option<&str>) -> serde_json::Value {
    let clipped = |text: String, limit: usize| super::clip_to_limit(&text, limit).to_owned();
    let message = alert.message_with_escaped_descriptions(escape_mrkdwn);
    let mut fields = vec![
        serde_json::json!({
            "type": "mrkdwn",
            "text": clipped(format!("*Severity:* {}", alert.severity.label()), 2000)
        }),
        serde_json::json!({
            "type": "mrkdwn",
            "text": clipped(format!("*Event:* {}", alert.event_type), 2000)
        }),
    ];

    let mut fallback = format!("{}: {}", alert.title, message);
    if let Some((name, kind)) = alert.actor() {
        use std::fmt::Write;
        fields.push(serde_json::json!({
            "type": "plain_text",
            "text": clipped(format!("By {name} ({kind})"), 2000)
        }));
        // Screen readers use top-level text, where Slack parses mrkdwn.
        fallback.push_str(". By `");
        fallback.push_str(&escape_mrkdwn(name));
        write!(fallback, " ({kind})`").unwrap();
    }
    if alert.dry_run {
        fields.push(serde_json::json!({
            "type": "mrkdwn",
            "text": "*Mode:* dry run, not announced"
        }));
    }

    if let Some(ref ip) = alert.victim_ip {
        fields.push(serde_json::json!({
            "type": "mrkdwn",
            "text": clipped(format!("*Victim IP:* `{}`", ip), 2000)
        }));
    }

    if let Some(ref vector) = alert.vector {
        fields.push(serde_json::json!({
            "type": "mrkdwn",
            "text": clipped(format!("*Vector:* {}", vector), 2000)
        }));
    }

    if let Some(ref customer) = alert.customer_id {
        fields.push(serde_json::json!({
            "type": "mrkdwn",
            "text": clipped(format!("*Customer:* {}", customer), 2000)
        }));
    }

    if let Some(ref pop) = alert.pop {
        fields.push(serde_json::json!({
            "type": "mrkdwn",
            "text": clipped(format!("*POP:* {}", pop), 2000)
        }));
    }

    let mut blocks = vec![
        serde_json::json!({
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": clipped(alert.title.clone(), 150),
                "emoji": true
            }
        }),
        serde_json::json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": clipped(message.into_owned(), 3000)
            }
        }),
        serde_json::json!({
            "type": "section",
            "fields": fields
        }),
        serde_json::json!({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": clipped(format!("prefixd | {}", crate::time::rfc3339(alert.timestamp)), 3000)
            }]
        }),
    ];

    if let Some(ref mid) = alert.mitigation_id {
        blocks.push(serde_json::json!({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": clipped(format!("Mitigation ID: `{}`", mid), 3000)
            }]
        }));
    }

    if let Some(ref incident) = alert.incident_id {
        blocks.push(serde_json::json!({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": clipped(format!("Incident ID: `{}`", incident), 3000)
            }]
        }));
    }

    let mut payload = serde_json::json!({
        "text": clipped(fallback, 40000),
        "blocks": blocks,
    });
    if alert.has_untrusted_text() {
        payload["parse"] = serde_json::json!("none");
    }

    if let Some(ch) = channel {
        payload["channel"] = serde_json::json!(ch);
    }

    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slack_payload_structure() {
        let alert = Alert::test_alert();
        let payload = build_payload(&alert, Some("#test"));
        assert_eq!(payload["channel"], "#test");
        let blocks = payload["blocks"].as_array().unwrap();
        assert!(blocks.len() >= 3);
        assert_eq!(blocks[0]["type"], "header");
        assert_eq!(blocks[1]["type"], "section");
    }
}
