//! Pause, review and resume automatic mitigations at this controller's POP.

use super::{
    CliError, Client, ExitCategory, HttpFailure, OutputFormat, confirm_prompt, format_http_error,
    human_text, parse_reason, println_redacted, response_body,
};
use clap::Subcommand;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::IsTerminal as _;

#[derive(Subcommand)]
pub(super) enum AutomationCommands {
    /// Show whether automatic mitigations are active or paused at this POP
    Status,

    /// Pause automatic mitigations at this POP (requires Admin role)
    Pause {
        /// Nonblank explanation stored in the audit log, at most 1,024 UTF-8 bytes
        #[arg(short, long, value_parser = parse_reason)]
        reason: String,
    },

    /// Review what a pause held back, then resume automatic mitigations (requires Admin role)
    Resume {
        /// Optional nonblank explanation stored in the audit log, at most 1,024 UTF-8 bytes
        #[arg(short, long, value_parser = parse_reason)]
        reason: Option<String>,

        /// Confirm resume after review without a terminal prompt
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct AutomationStatusResponse {
    state: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    revision: Option<i64>,
    #[serde(default)]
    paused_at: Option<String>,
    #[serde(default)]
    paused_by: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct AutomationChangeResponse {
    state: String,
    #[serde(default)]
    revision: Option<i64>,
    #[serde(default)]
    paused_at: Option<String>,
    #[serde(default)]
    paused_by: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    changed: bool,
    durable: bool,
    #[serde(default)]
    local_drain: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct PausedEventSummary {
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    victim_ip: Option<String>,
    #[serde(default)]
    vector: Option<String>,
    #[serde(default)]
    received_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ReviewMitigationSummary {
    mitigation_id: String,
    victim_ip: String,
    expires_at: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct UnprotectedAttackSummary {
    event_id: String,
    source: String,
    victim_ip: String,
    vector: String,
    mitigation_id: String,
    rule_ended_at: String,
    action_type: String,
    #[serde(default)]
    rate_bps: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct AutomationReviewResponse {
    state: String,
    #[serde(default)]
    revision: Option<i64>,
    #[serde(default)]
    paused_at: Option<String>,
    #[serde(default)]
    paused_by: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    paused_events_total: u64,
    #[serde(default)]
    paused_events: Vec<PausedEventSummary>,
    active_mitigations: usize,
    #[serde(default)]
    expiring_soon: Vec<ReviewMitigationSummary>,
    #[serde(default)]
    deferred_unbans: Vec<ReviewMitigationSummary>,
    unprotected_attacks_total: u64,
    #[serde(default)]
    unprotected_attacks: Vec<UnprotectedAttackSummary>,
    #[serde(default)]
    notice: String,
}

fn role_error(
    status: StatusCode,
    body: &Value,
    credential: Option<&str>,
    action: &str,
    required_role: &str,
) -> CliError {
    let failure = HttpFailure::new(status, body);
    let detail = body["error"].as_str().map(human_text);
    let message = if status == StatusCode::FORBIDDEN && failure.auth_refusal() {
        Some(match detail {
            Some(detail)
                if detail
                    .to_ascii_lowercase()
                    .contains(&required_role.to_ascii_lowercase()) =>
            {
                detail
            }
            Some(detail) => format!("{detail} ({required_role} role is required to {action})"),
            None => format!("permission denied: {required_role} role is required to {action}"),
        })
    } else {
        detail
    };
    format_http_error(failure, message, credential)
}

fn format_automation_mutation_error(
    status: StatusCode,
    body: &Value,
    credential: Option<&str>,
    action: &str,
) -> CliError {
    if matches!(
        status,
        StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::BAD_REQUEST
            | StatusCode::UNPROCESSABLE_ENTITY
    ) {
        return role_error(status, body, credential, action, "Admin");
    }
    let detail = body["error"]
        .as_str()
        .map(human_text)
        .unwrap_or_else(|| "the change was not confirmed".into());
    CliError::failure(format!(
        "{status}: {detail}. Read `prefixdctl automation status` before retrying."
    ))
}

fn print_status_lines(
    state: &str,
    revision: Option<i64>,
    paused_at: Option<&str>,
    paused_by: Option<&str>,
    reason: Option<&str>,
) {
    let rev = revision
        .map(|r| format!(" (revision {r})"))
        .unwrap_or_default();
    println_redacted(&format!("Automation: {}{rev}", human_text(state)));
    if let Some(at) = paused_at {
        println_redacted(&format!("Paused at:  {}", human_text(at)));
    }
    if let Some(by) = paused_by {
        println_redacted(&format!("Paused by:  {}", human_text(by)));
    }
    if let Some(reason) = reason {
        println_redacted(&format!("Reason:     {}", human_text(reason)));
    }
}

fn print_review_table(review: &AutomationReviewResponse) {
    print_status_lines(
        &review.state,
        review.revision,
        review.paused_at.as_deref(),
        review.paused_by.as_deref(),
        review.reason.as_deref(),
    );
    println_redacted(&format!(
        "Held events:         {}",
        review.paused_events_total
    ));
    for event in review.paused_events.iter().take(10) {
        let victim = event.victim_ip.as_deref().unwrap_or("-");
        let vector = event.vector.as_deref().unwrap_or("-");
        let source = event.source.as_deref().unwrap_or("-");
        let id = event.event_id.as_deref().unwrap_or("-");
        println_redacted(&format!(
            "  event {}  {}  {}  ({})",
            human_text(id),
            human_text(victim),
            human_text(vector),
            human_text(source)
        ));
    }
    if review.paused_events_total > review.paused_events.len().min(10) as u64 {
        let more = review
            .paused_events_total
            .saturating_sub(review.paused_events.len().min(10) as u64);
        println_redacted(&format!("  ... and {more} more held event(s)"));
    }
    println_redacted(&format!(
        "Active mitigations:  {}",
        review.active_mitigations
    ));
    println_redacted(&format!(
        "Expiring within 15m: {}",
        review.expiring_soon.len()
    ));
    for row in review.expiring_soon.iter().take(10) {
        println_redacted(&format!(
            "  {}  {}  expires {}",
            human_text(&row.mitigation_id),
            human_text(&row.victim_ip),
            human_text(&row.expires_at)
        ));
    }
    println_redacted(&format!(
        "Deferred unbans:     {}",
        review.deferred_unbans.len()
    ));
    println_redacted(&format!(
        "Unprotected attacks: {}",
        review.unprotected_attacks_total
    ));
    for attack in review.unprotected_attacks.iter().take(10) {
        println_redacted(&format!(
            "  {}  {}  {}  (ended {}, rule {})",
            human_text(&attack.victim_ip),
            human_text(&attack.vector),
            human_text(&attack.action_type),
            human_text(&attack.rule_ended_at),
            human_text(&attack.mitigation_id)
        ));
    }
    if !review.notice.is_empty() {
        println_redacted(&format!("Notice: {}", human_text(&review.notice)));
    }
}

/// Compare two review reads and describe any material change that must stop a
/// resume until the operator reviews again.
fn review_changed(
    before: &AutomationReviewResponse,
    after: &AutomationReviewResponse,
) -> Option<String> {
    if after.state != "paused" {
        return Some(format!(
            "automation state changed from paused to {}",
            human_text(&after.state)
        ));
    }
    if after.revision != before.revision {
        return Some(format!(
            "pause revision changed from {:?} to {:?}",
            before.revision, after.revision
        ));
    }
    if after.paused_events_total != before.paused_events_total {
        return Some(format!(
            "held events changed from {} to {}",
            before.paused_events_total, after.paused_events_total
        ));
    }
    if after.unprotected_attacks_total != before.unprotected_attacks_total {
        return Some(format!(
            "unprotected attacks changed from {} to {}",
            before.unprotected_attacks_total, after.unprotected_attacks_total
        ));
    }
    let before_expiring: Vec<&str> = before
        .expiring_soon
        .iter()
        .map(|row| row.mitigation_id.as_str())
        .collect();
    let after_expiring: Vec<&str> = after
        .expiring_soon
        .iter()
        .map(|row| row.mitigation_id.as_str())
        .collect();
    if before_expiring != after_expiring {
        return Some(format!(
            "expiring rules changed from {} to {}",
            before_expiring.len(),
            after_expiring.len()
        ));
    }
    let before_deferred: Vec<&str> = before
        .deferred_unbans
        .iter()
        .map(|row| row.mitigation_id.as_str())
        .collect();
    let after_deferred: Vec<&str> = after
        .deferred_unbans
        .iter()
        .map(|row| row.mitigation_id.as_str())
        .collect();
    if before_deferred != after_deferred {
        return Some(format!(
            "deferred unbans changed from {} to {}",
            before_deferred.len(),
            after_deferred.len()
        ));
    }
    None
}

async fn fetch_review(client: &Client) -> Result<(Value, AutomationReviewResponse), CliError> {
    let resp = client
        .request(reqwest::Method::GET, "/v1/automation/review")
        .send()
        .await
        .map_err(|e| client.request_failed(e))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.json::<Value>().await.unwrap_or_default();
        return Err(role_error(
            status,
            &body,
            client.credential(),
            "read automation review",
            "Viewer",
        ));
    }
    let bytes = response_body(resp).await?;
    let raw: Value = serde_json::from_slice(&bytes)
        .map_err(|e| CliError::failure(format!("parse error reading automation review: {e}")))?;
    let parsed: AutomationReviewResponse = serde_json::from_value(raw.clone())
        .map_err(|e| CliError::failure(format!("unexpected automation review response: {e}")))?;
    Ok((raw, parsed))
}

async fn cmd_status(client: &Client, format: OutputFormat) -> Result<(), CliError> {
    let resp = client
        .request(reqwest::Method::GET, "/v1/automation")
        .send()
        .await
        .map_err(|e| client.request_failed(e))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.json::<Value>().await.unwrap_or_default();
        if status == StatusCode::SERVICE_UNAVAILABLE && body["state"] == "unknown" {
            if matches!(format, OutputFormat::Json) {
                println_redacted(&serde_json::to_string_pretty(&body).unwrap());
            }
            let code = body["code"]
                .as_str()
                .unwrap_or("automation_state_unavailable");
            return Err(CliError::failure(format!(
                "503 Service Unavailable: automation state is unknown ({})",
                human_text(code)
            )));
        }
        return Err(role_error(
            status,
            &body,
            client.credential(),
            "read automation status",
            "Viewer",
        ));
    }
    let bytes = response_body(resp).await?;
    let raw: Value = serde_json::from_slice(&bytes)
        .map_err(|e| CliError::failure(format!("parse error reading automation status: {e}")))?;
    let parsed: AutomationStatusResponse = serde_json::from_value(raw.clone())
        .map_err(|e| CliError::failure(format!("unexpected automation status response: {e}")))?;
    if !matches!(parsed.state.as_str(), "active" | "paused") {
        return Err(CliError::failure(format!(
            "automation state is unknown ({})",
            human_text(&parsed.state)
        )));
    }
    match format {
        OutputFormat::Json => {
            println_redacted(&serde_json::to_string_pretty(&raw).unwrap());
        }
        OutputFormat::Table => {
            print_status_lines(
                &parsed.state,
                parsed.revision,
                parsed.paused_at.as_deref(),
                parsed.paused_by.as_deref(),
                parsed.reason.as_deref(),
            );
        }
    }
    Ok(())
}

async fn cmd_pause(client: &Client, reason: String, format: OutputFormat) -> Result<(), CliError> {
    let body = json!({ "reason": reason });
    let resp = client.post_response("/v1/automation/pause", &body).await.map_err(|error| {
        if error.category == ExitCategory::Connection {
            CliError::new(
                ExitCategory::Connection,
                format!(
                    "automation pause outcome unknown: {error}. Read `prefixdctl automation status` before retrying."
                ),
            )
        } else {
            error
        }
    })?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.json::<Value>().await.unwrap_or_default();
        return Err(format_automation_mutation_error(
            status,
            &body,
            client.credential(),
            "pause automation",
        ));
    }
    let bytes = response_body(resp).await.map_err(|error| {
        CliError::new(
            error.category,
            format!(
                "automation pause outcome unknown ({status}): {error}. Read `prefixdctl automation status` before retrying."
            ),
        )
    })?;
    let raw: Value = serde_json::from_slice(&bytes).map_err(|e| {
        CliError::failure(format!(
            "automation pause outcome unknown ({status}): parse error: {e}. Read `prefixdctl automation status` before retrying."
        ))
    })?;
    let parsed: AutomationChangeResponse = serde_json::from_value(raw.clone()).map_err(|e| {
        CliError::failure(format!(
            "unexpected automation pause response ({status}): {e}. Read `prefixdctl automation status` before retrying."
        ))
    })?;
    if parsed.state != "paused" || !parsed.durable {
        return Err(CliError::failure(format!(
            "automation pause was not confirmed (state={}, durable={}). Read `prefixdctl automation status` before retrying.",
            human_text(&parsed.state),
            parsed.durable
        )));
    }
    match format {
        OutputFormat::Json => {
            println_redacted(&serde_json::to_string_pretty(&raw).unwrap());
        }
        OutputFormat::Table => {
            let rev = parsed
                .revision
                .map(|r| format!(" (revision {r})"))
                .unwrap_or_default();
            if parsed.changed {
                println_redacted(&format!("Automation paused{rev}."));
            } else {
                println_redacted(&format!(
                    "Automation was already paused{rev}; your reason was not saved."
                ));
            }
            if let Some(at) = parsed.paused_at.as_deref() {
                println_redacted(&format!("Paused at:   {}", human_text(at)));
            }
            if let Some(by) = parsed.paused_by.as_deref() {
                println_redacted(&format!("Paused by:   {}", human_text(by)));
            }
            if let Some(reason) = parsed.reason.as_deref() {
                println_redacted(&format!("Reason:      {}", human_text(reason)));
            }
            if let Some(drain) = parsed.local_drain.as_deref() {
                println_redacted(&format!("Local drain: {}", human_text(drain)));
            }
        }
    }
    if parsed.local_drain.as_deref() != Some("finished") {
        return Err(CliError::new(
            ExitCategory::PartialSuccess,
            "automation is paused durably, but local drain is unknown; a report from before the pause may still add a rule — check active mitigations",
        ));
    }
    Ok(())
}

async fn cmd_resume(
    client: &Client,
    reason: Option<String>,
    yes: bool,
    format: OutputFormat,
) -> Result<(), CliError> {
    let (raw_review, review) = fetch_review(client).await?;
    if review.state == "active" {
        match format {
            OutputFormat::Json => {
                println_redacted(
                    &serde_json::to_string_pretty(&json!({
                        "review": raw_review,
                        "changed": false,
                    }))
                    .unwrap(),
                );
            }
            OutputFormat::Table => {
                let rev = review
                    .revision
                    .map(|r| format!(" (revision {r})"))
                    .unwrap_or_default();
                println_redacted(&format!("Automation is already active{rev}."));
            }
        }
        return Ok(());
    }
    if review.state != "paused" || review.revision.is_none() {
        return Err(CliError::failure(format!(
            "automation state is unknown ({}); refusing to resume",
            human_text(&review.state)
        )));
    }

    if matches!(format, OutputFormat::Table) {
        print_review_table(&review);
    }

    if !yes {
        if !std::io::stdin().is_terminal() {
            if matches!(format, OutputFormat::Json) {
                println_redacted(
                    &serde_json::to_string_pretty(&json!({ "review": raw_review })).unwrap(),
                );
            }
            return Err(CliError::new(
                ExitCategory::Usage,
                "confirmation required to resume automation without a terminal; review the output above and pass --yes",
            ));
        }
        if !confirm_prompt("Resume automatic mitigations? [y/N]: ")? {
            return Err(CliError::failure(
                "resume canceled; automation stays paused",
            ));
        }
    }

    // Re-read the review right before POST because the API takes no revision.
    let (fresh_raw, fresh_review) = fetch_review(client).await?;
    if let Some(diff) = review_changed(&review, &fresh_review) {
        if matches!(format, OutputFormat::Json) {
            println_redacted(
                &serde_json::to_string_pretty(&json!({
                    "review": raw_review,
                    "updated_review": fresh_raw,
                }))
                .unwrap(),
            );
        }
        return Err(CliError::failure(format!(
            "automation review changed before resume ({diff}); automation was not resumed. Review again before retrying."
        )));
    }

    let body = match reason {
        Some(reason) => json!({ "reason": reason }),
        None => json!({}),
    };
    let resp = client.post_response("/v1/automation/resume", &body).await.map_err(|error| {
        if error.category == ExitCategory::Connection {
            CliError::new(
                ExitCategory::Connection,
                format!(
                    "automation resume outcome unknown: {error}. Read `prefixdctl automation status` before retrying."
                ),
            )
        } else {
            error
        }
    })?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.json::<Value>().await.unwrap_or_default();
        return Err(format_automation_mutation_error(
            status,
            &body,
            client.credential(),
            "resume automation",
        ));
    }
    let bytes = response_body(resp).await.map_err(|error| {
        CliError::new(
            error.category,
            format!(
                "automation resume outcome unknown ({status}): {error}. Read `prefixdctl automation status` before retrying."
            ),
        )
    })?;
    let raw_result: Value = serde_json::from_slice(&bytes).map_err(|e| {
        CliError::failure(format!(
            "automation resume outcome unknown ({status}): parse error: {e}. Read `prefixdctl automation status` before retrying."
        ))
    })?;
    let parsed: AutomationChangeResponse =
        serde_json::from_value(raw_result.clone()).map_err(|e| {
            CliError::failure(format!(
                "unexpected automation resume response ({status}): {e}. Read `prefixdctl automation status` before retrying."
            ))
        })?;
    if parsed.state != "active" || !parsed.durable {
        return Err(CliError::failure(format!(
            "automation resume was not confirmed (state={}, durable={}). Read `prefixdctl automation status` before retrying.",
            human_text(&parsed.state),
            parsed.durable
        )));
    }

    match format {
        OutputFormat::Json => {
            println_redacted(
                &serde_json::to_string_pretty(&json!({
                    "review": raw_review,
                    "result": raw_result,
                }))
                .unwrap(),
            );
        }
        OutputFormat::Table => {
            let rev = parsed
                .revision
                .map(|r| format!(" (revision {r})"))
                .unwrap_or_default();
            if parsed.changed {
                println_redacted(&format!("Automation resumed{rev}."));
            } else {
                println_redacted(&format!("Automation was already active{rev}."));
            }
        }
    }
    Ok(())
}

pub(super) async fn run(
    client: &Client,
    command: AutomationCommands,
    format: OutputFormat,
) -> Result<(), CliError> {
    match command {
        AutomationCommands::Status => cmd_status(client, format).await,
        AutomationCommands::Pause { reason } => cmd_pause(client, reason, format).await,
        AutomationCommands::Resume { reason, yes } => cmd_resume(client, reason, yes, format).await,
    }
}
