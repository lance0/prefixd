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
        .map_err(|e| super::request_failure("discord", e))?;

    if !response.status().is_success() {
        let status = response.status();
        return Err(super::platform_failure("discord", status));
    }

    Ok(())
}

fn escape_discord(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch == '`' {
            escaped.push('ˋ');
        } else {
            if r"\*_~|[]()<>@".contains(ch) {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
    }
    escaped
}

pub fn build_payload(alert: &Alert) -> serde_json::Value {
    let clipped = |text: String, limit: usize| super::clip_to_limit(&text, limit).to_owned();
    let mut fields = Vec::new();

    if let Some((name, kind)) = alert.actor() {
        // Reserve both backticks, the space and parentheses. Keep the kind
        // visible even for an event source filling the entire field budget.
        let mut remaining = 1024 - kind.len() - 5;
        let mut value = String::with_capacity(name.len() + kind.len() + 5);
        value.push('`');
        for ch in name.chars() {
            if ch.len_utf16() > remaining {
                if remaining == 0 {
                    value.pop();
                }
                value.push('…');
                break;
            }
            remaining -= ch.len_utf16();
            value.push(if ch == '`' { 'ˋ' } else { ch });
        }
        use std::fmt::Write;
        write!(value, " ({kind})`").unwrap();
        fields.push(serde_json::json!({"name": "By", "value": value, "inline": true}));
    }
    if alert.dry_run {
        fields.push(
            serde_json::json!({"name": "Mode", "value": "dry run, not announced", "inline": true}),
        );
    }
    if let Some(ref ip) = alert.victim_ip {
        fields.push(serde_json::json!({
            "name": "Victim IP",
            "value": clipped(format!("`{}`", ip), 1024),
            "inline": true
        }));
    }
    if let Some(ref vector) = alert.vector {
        fields.push(serde_json::json!({
            "name": "Vector",
            "value": clipped(vector.clone(), 1024),
            "inline": true
        }));
    }
    if let Some(ref action) = alert.action_type {
        fields.push(serde_json::json!({
            "name": "Action",
            "value": clipped(action.clone(), 1024),
            "inline": true
        }));
    }
    if let Some(ref customer) = alert.customer_id {
        fields.push(serde_json::json!({
            "name": "Customer",
            "value": clipped(customer.clone(), 1024),
            "inline": true
        }));
    }
    if let Some(ref pop) = alert.pop {
        fields.push(serde_json::json!({
            "name": "POP",
            "value": clipped(pop.clone(), 1024),
            "inline": true
        }));
    }
    if let Some(ref incident) = alert.incident_id {
        fields.push(serde_json::json!({
            "name": "Incident ID",
            "value": clipped(incident.clone(), 1024),
            "inline": false
        }));
    }

    let text_chars = |field: &serde_json::Value, key: &str| {
        field[key].as_str().map_or(0, |text| text.chars().count())
    };
    let title = clipped(alert.title.clone(), 256);
    let footer = "prefixd";
    let mut used = title.chars().count() + footer.chars().count();
    for field in &fields {
        used += text_chars(field, "name") + text_chars(field, "value");
    }
    let description_limit = 4096.min(6000usize.saturating_sub(used));
    let message = alert.message_with_escaped_descriptions(escape_discord);
    let description = clipped(message.into_owned(), description_limit);

    let embed = serde_json::json!({
        "title": title,
        "description": description,
        "color": alert.severity.color_hex(),
        "fields": fields,
        "footer": {"text": footer},
        "timestamp": crate::time::rfc3339(alert.timestamp),
    });

    let mut payload = serde_json::json!({
        "username": "prefixd",
        "embeds": [embed],
    });
    if alert.has_untrusted_text() {
        payload["allowed_mentions"] = serde_json::json!({"parse": []});
    }
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_discord_payload_structure() {
        let alert = Alert::test_alert();
        let payload = build_payload(&alert);
        assert_eq!(payload["username"], "prefixd");
        let embeds = payload["embeds"].as_array().unwrap();
        assert_eq!(embeds.len(), 1);
        assert_eq!(embeds[0]["title"], "Test Alert");
        assert!(embeds[0]["color"].as_u64().unwrap() > 0);
    }
}
