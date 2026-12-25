use super::Alert;

pub async fn send(
    client: &reqwest::Client,
    bot_token: &str,
    chat_id: &str,
    alert: &Alert,
) -> Result<(), super::Failure> {
    let url = format!("https://api.telegram.org/bot{}/sendMessage", bot_token);
    send_to(client, &url, chat_id, alert).await
}

pub(super) async fn send_to(
    client: &reqwest::Client,
    url: &str,
    chat_id: &str,
    alert: &Alert,
) -> Result<(), super::Failure> {
    let text = build_message(alert);

    let payload = serde_json::json!({
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": true,
    });

    let response = client
        .post(url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| super::request_failure("telegram", e))?;

    if !response.status().is_success() {
        let status = response.status();
        return Err(super::platform_failure("telegram", status));
    }

    Ok(())
}

const MAX_TEXT: usize = 4096;

/// Telegram counts characters after entities parsing. Track the visible bytes
/// of complete, closed HTML lines so the message keeps valid markup.
struct MessageBudget {
    remaining: usize,
}

impl MessageBudget {
    fn take<'a>(&mut self, fixed_visible: usize, value: &'a str) -> Option<&'a str> {
        let room = self.remaining.checked_sub(fixed_visible + 1)?;
        if room == 0 && !value.is_empty() {
            return None;
        }
        let clipped = super::clip_to_limit(value, room);
        self.remaining -= fixed_visible + clipped.len() + 1;
        Some(clipped)
    }
}

pub fn build_message(alert: &Alert) -> String {
    let icon = match alert.severity {
        super::AlertSeverity::Critical => "\u{1F534}",
        super::AlertSeverity::Warning => "\u{1F7E0}",
        super::AlertSeverity::Info => "\u{1F7E2}",
    };
    let footer_text = format!(
        "prefixd | {}",
        alert.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    );
    let mut budget = MessageBudget {
        remaining: MAX_TEXT.saturating_sub(footer_text.len() + 2),
    };
    let mut lines = Vec::new();

    if let Some(title) = budget.take(icon.len() + 1, &alert.title) {
        lines.push(format!("{} <b>{}</b>", icon, html_escape(title)));
    }
    if budget.take(0, "").is_some() {
        lines.push(String::new());
    }
    if let Some(message) = budget.take(0, &alert.message) {
        lines.push(html_escape(message));
    }
    if budget.take(0, "").is_some() {
        lines.push(String::new());
    }

    if let Some((name, kind)) = alert.actor() {
        if let Some(name) = budget.take(6 + kind.len(), name) {
            lines.push(format!(
                "<b>By</b> <code>{} ({kind})</code>",
                html_escape(name)
            ));
        }
    }
    if alert.dry_run {
        let text = "Mode: dry run, not announced";
        if budget.take(text.len(), "").is_some() {
            lines.push("<b>Mode:</b> dry run, not announced".to_string());
        }
    }
    if let Some(ip) = &alert.victim_ip {
        if let Some(ip) = budget.take("Victim IP: ".len(), ip) {
            lines.push(format!(
                "<b>Victim IP:</b> <code>{}</code>",
                html_escape(ip)
            ));
        }
    }
    if let Some(vector) = &alert.vector {
        if let Some(vector) = budget.take("Vector: ".len(), vector) {
            lines.push(format!("<b>Vector:</b> {}", html_escape(vector)));
        }
    }
    if let Some(action) = &alert.action_type {
        if let Some(action) = budget.take("Action: ".len(), action) {
            lines.push(format!("<b>Action:</b> {}", html_escape(action)));
        }
    }
    if let Some(customer) = &alert.customer_id {
        if let Some(customer) = budget.take("Customer: ".len(), customer) {
            lines.push(format!("<b>Customer:</b> {}", html_escape(customer)));
        }
    }
    if let Some(pop) = &alert.pop {
        if let Some(pop) = budget.take("POP: ".len(), pop) {
            lines.push(format!("<b>POP:</b> {}", html_escape(pop)));
        }
    }
    if let Some(mid) = &alert.mitigation_id {
        if let Some(mid) = budget.take("Mitigation: ".len(), mid) {
            lines.push(format!(
                "<b>Mitigation:</b> <code>{}</code>",
                html_escape(mid)
            ));
        }
    }
    if let Some(incident) = &alert.incident_id {
        if let Some(incident) = budget.take("Incident: ".len(), incident) {
            lines.push(format!(
                "<b>Incident:</b> <code>{}</code>",
                html_escape(incident)
            ));
        }
    }

    lines.push(String::new());
    lines.push(format!("<i>{footer_text}</i>"));

    lines.join("\n")
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_telegram_message_structure() {
        let alert = Alert::test_alert();
        let msg = build_message(&alert);
        assert!(msg.contains("<b>Test Alert</b>"));
        assert!(msg.contains("<code>203.0.113.1</code>"));
        assert!(msg.contains("prefixd"));
    }

    #[test]
    fn test_html_escape() {
        assert_eq!(html_escape("<script>"), "&lt;script&gt;");
    }
}
