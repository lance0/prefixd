use super::Alert;

pub async fn send(
    client: &reqwest::Client,
    webhook_url: &str,
    alert: &Alert,
) -> Result<(), super::Failure> {
    let payload = build_payload(alert);

    let response = client
        .post(webhook_url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| super::request_failure("teams", e))?;

    if !response.status().is_success() {
        let status = response.status();
        return Err(super::platform_failure("teams", status));
    }

    Ok(())
}

fn escape_markdown(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if r"\`*_{}[]()<>#+-.!|~@&/".contains(ch) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// Build an Adaptive Card payload for Power Automate / Teams Workflows webhook
pub fn build_payload(alert: &Alert) -> serde_json::Value {
    let message = alert.message_with_escaped_descriptions(escape_markdown);
    let mut facts = vec![
        serde_json::json!({"title": "Severity", "value": alert.severity.label()}),
        serde_json::json!({"title": "Event", "value": alert.event_type.to_string()}),
    ];

    if let Some((name, kind)) = alert.actor() {
        use std::fmt::Write;
        // Fact values parse Markdown. Escape link delimiters, including bare
        // addresses, as well as backslashes supplied by the sender.
        let mut value = escape_markdown(name);
        write!(value, " ({kind})").unwrap();
        facts.push(serde_json::json!({"title": "By", "value": value}));
    }
    if alert.dry_run {
        facts.push(serde_json::json!({"title": "Mode", "value": "dry run, not announced"}));
    }
    if let Some(ref ip) = alert.victim_ip {
        facts.push(serde_json::json!({"title": "Victim IP", "value": ip}));
    }
    if let Some(ref vector) = alert.vector {
        facts.push(serde_json::json!({"title": "Vector", "value": vector}));
    }
    if let Some(ref customer) = alert.customer_id {
        facts.push(serde_json::json!({"title": "Customer", "value": customer}));
    }
    if let Some(ref pop) = alert.pop {
        facts.push(serde_json::json!({"title": "POP", "value": pop}));
    }
    if let Some(ref mid) = alert.mitigation_id {
        facts.push(serde_json::json!({"title": "Mitigation ID", "value": mid}));
    }
    if let Some(ref incident) = alert.incident_id {
        facts.push(serde_json::json!({"title": "Incident ID", "value": incident}));
    }

    serde_json::json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": [
                    {
                        "type": "TextBlock",
                        "size": "Large",
                        "weight": "Bolder",
                        "text": alert.title,
                        "color": match alert.severity {
                            super::AlertSeverity::Critical => "Attention",
                            super::AlertSeverity::Warning => "Warning",
                            super::AlertSeverity::Info => "Good",
                        }
                    },
                    {
                        "type": "TextBlock",
                        "text": message,
                        "wrap": true
                    },
                    {
                        "type": "FactSet",
                        "facts": facts
                    },
                    {
                        "type": "TextBlock",
                        "text": format!("prefixd | {}", crate::time::rfc3339(alert.timestamp)),
                        "size": "Small",
                        "isSubtle": true
                    }
                ]
            }
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_teams_payload_structure() {
        let alert = Alert::test_alert();
        let payload = build_payload(&alert);
        assert_eq!(payload["type"], "message");
        let attachments = payload["attachments"].as_array().unwrap();
        assert_eq!(attachments.len(), 1);
        assert_eq!(
            attachments[0]["contentType"],
            "application/vnd.microsoft.card.adaptive"
        );
        let body = attachments[0]["content"]["body"].as_array().unwrap();
        assert!(body.len() >= 3);
    }
}
