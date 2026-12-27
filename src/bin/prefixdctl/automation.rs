//! Pause, review and resume automatic mitigations at this controller's POP.

use super::{
    CliError, Client, ExitCategory, HttpFailure, OutputFormat, cannot_reach_controller,
    confirm_prompt, diagnostic, format_http_error, human_text, parse_reason, println_redacted,
    response_body,
};
use clap::Subcommand;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::io::IsTerminal as _;

const STATUS_CHECK_HINT: &str = "Read `prefixdctl automation status` before retrying.";

#[derive(Subcommand)]
pub(super) enum AutomationCommands {
    /// Show whether automatic mitigations are active or paused at this POP
    Status,

    /// Pause automatic mitigations at this POP (requires Admin role)
    Pause {
        /// Nonblank explanation stored in the audit log, at most 1,024 UTF-8 bytes
        #[arg(short, long, value_parser = parse_reason)]
        reason: String,

        /// Refuse with 409 when the state no longer has this revision
        #[arg(long, value_name = "REVISION")]
        expected_revision: Option<i64>,
    },

    /// Review what a pause held back, then resume automatic mitigations (requires Admin role)
    Resume {
        /// Optional nonblank explanation stored in the audit log, at most 1,024 UTF-8 bytes
        #[arg(short, long, value_parser = parse_reason)]
        reason: Option<String>,

        /// Refuse with 409 when the state no longer has this revision
        #[arg(long, value_name = "REVISION")]
        expected_revision: Option<i64>,

        /// Confirm resume after review without a terminal prompt
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReviewCounts {
    paused_events: u64,
    unprotected_attacks: u64,
    active_mitigations: u64,
    expiring_soon: usize,
    deferred_unbans: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfirmAction {
    Proceed,
    Prompt,
    RefuseJson,
    RefuseNonTty,
}

pub(super) fn confirmation_action(
    yes: bool,
    format: OutputFormat,
    stdin_is_terminal: bool,
) -> ConfirmAction {
    if yes {
        ConfirmAction::Proceed
    } else if matches!(format, OutputFormat::Json) {
        ConfirmAction::RefuseJson
    } else if stdin_is_terminal {
        ConfirmAction::Prompt
    } else {
        ConfirmAction::RefuseNonTty
    }
}

pub(super) fn require_confirm(
    yes: bool,
    format: OutputFormat,
    json_reason: &str,
    non_tty_reason: &str,
    prompt: &str,
    canceled: &str,
) -> Result<(), CliError> {
    match confirmation_action(yes, format, std::io::stdin().is_terminal()) {
        ConfirmAction::Proceed => Ok(()),
        ConfirmAction::RefuseJson => Err(CliError::new(ExitCategory::Usage, json_reason)),
        ConfirmAction::RefuseNonTty => Err(CliError::new(ExitCategory::Usage, non_tty_reason)),
        ConfirmAction::Prompt => {
            if confirm_prompt(prompt)? {
                Ok(())
            } else {
                Err(CliError::failure(canceled))
            }
        }
    }
}

pub(super) fn print_json(value: &Value) {
    println_redacted(&serde_json::to_string_pretty(value).unwrap());
}

fn text_field(value: &Value, key: &str) -> String {
    human_text(value[key].as_str().unwrap_or("-"))
}

fn array_field<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map_or(&[], Vec::as_slice)
}

fn revision_suffix(value: &Value) -> String {
    value["revision"]
        .as_i64()
        .map_or_else(String::new, |revision| format!(" (revision {revision})"))
}

fn by_whom(value: &Value) -> String {
    let by = value["paused_by"]
        .as_str()
        .filter(|text| !text.is_empty())
        .map(human_text);
    let reason = value["reason"]
        .as_str()
        .filter(|text| !text.is_empty())
        .map(human_text);
    match (by, reason) {
        (Some(by), Some(reason)) => format!(" by {by}: {reason}"),
        (Some(by), None) => format!(" by {by}"),
        (None, Some(reason)) => format!(": {reason}"),
        (None, None) => String::new(),
    }
}

fn with_expected_revision(mut body: Value, expected_revision: Option<i64>) -> Value {
    if let Some(revision) = expected_revision {
        body["expected_revision"] = json!(revision);
    }
    body
}

/// The controller refused a stale revision, so this request changed nothing.
/// Read the current state to name who changed it in between; if that read
/// fails or times out, the refusal itself still stands.
async fn conflict_refusal(
    client: &Client,
    status: StatusCode,
    body: &Value,
    action: &str,
) -> CliError {
    let detail = body["error"]
        .as_str()
        .map(human_text)
        .filter(|text| !text.trim().is_empty())
        .unwrap_or_else(|| "automation revision changed".into());
    let detail = detail.trim_end_matches('.');
    let change = match get_json(client, "/v1/automation", "read automation status", None).await {
        Ok(state) if state["state"] == "paused" => {
            let verb = if action == "pause" {
                "Automation is paused already"
            } else {
                "Automation was paused again meanwhile"
            };
            format!("{verb}{}{}.", by_whom(&state), revision_suffix(&state))
        }
        Ok(state) if state["state"] == "active" => {
            let what = if action == "resume" {
                "Automation is active already"
            } else {
                "Automation was paused and resumed again meanwhile"
            };
            format!("{what}{}.", revision_suffix(&state))
        }
        _ => {
            "Automation changed since it was read, and its current state could not be read.".into()
        }
    };
    CliError::failure(format!("{status}: {detail}. {change} {STATUS_CHECK_HINT}"))
}

pub(super) fn role_error(
    status: StatusCode,
    body: &Value,
    credential: Option<&str>,
    action: &str,
    role: &str,
) -> CliError {
    let failure = HttpFailure::new(status, body);
    let detail = body["error"].as_str().map(human_text);
    let message = if status == StatusCode::FORBIDDEN && failure.auth_refusal() {
        let lower_role = role.to_ascii_lowercase();
        let mentions_role = |text: &str| {
            let lower_text = text.to_ascii_lowercase();
            lower_role
                .split(" or ")
                .any(|name| lower_text.contains(name))
        };
        Some(match detail {
            Some(text) if mentions_role(&text) => text,
            Some(text) => format!("{text} ({role} role is required to {action})"),
            None => format!("permission denied: {role} role is required to {action}"),
        })
    } else {
        detail
    };
    format_http_error(failure, message, credential)
}

fn print_metadata(value: &Value, include_drain: bool) {
    let width = if include_drain { 13 } else { 12 };
    for (key, label) in [
        ("paused_at", "Paused at:"),
        ("paused_by", "Paused by:"),
        ("reason", "Reason:"),
    ] {
        if let Some(text) = value[key].as_str() {
            println_redacted(&format!("{label:<width$}{}", human_text(text)));
        }
    }
    if include_drain && let Some(drain) = value["local_drain"].as_str() {
        println_redacted(&format!("{:<width$}{}", "Local drain:", human_text(drain)));
    }
}

fn review_counts(value: &Value) -> ReviewCounts {
    ReviewCounts {
        paused_events: value["paused_events_total"].as_u64().unwrap_or(0),
        unprotected_attacks: value["unprotected_attacks_total"].as_u64().unwrap_or(0),
        active_mitigations: value["active_mitigations"].as_u64().unwrap_or(0),
        expiring_soon: array_field(value, "expiring_soon").len(),
        deferred_unbans: array_field(value, "deferred_unbans").len(),
    }
}

fn print_review(value: &Value) {
    println_redacted(&format!(
        "Automation: {}{}",
        text_field(value, "state"),
        revision_suffix(value)
    ));
    print_metadata(value, false);
    let counts = review_counts(value);
    let events = array_field(value, "paused_events");
    println_redacted(&format!("Held events:         {}", counts.paused_events));
    for event in events.iter().take(10) {
        let event_id = text_field(event, "event_id");
        let victim_ip = text_field(event, "victim_ip");
        let vector = text_field(event, "vector");
        let source = text_field(event, "source");
        println_redacted(&format!(
            "  event {event_id}  {victim_ip}  {vector}  ({source})"
        ));
    }
    let shown_events = events.len().min(10) as u64;
    if counts.paused_events > shown_events {
        let remaining = counts.paused_events - shown_events;
        println_redacted(&format!("  ... and {remaining} more held event(s)"));
    }
    println_redacted(&format!(
        "Active mitigations:  {}\nExpiring within 15m: {}",
        counts.active_mitigations, counts.expiring_soon
    ));
    let expiring = array_field(value, "expiring_soon");
    for rule in expiring.iter().take(10) {
        let mitigation_id = text_field(rule, "mitigation_id");
        let victim_ip = text_field(rule, "victim_ip");
        let expires_at = text_field(rule, "expires_at");
        println_redacted(&format!(
            "  {mitigation_id}  {victim_ip}  expires {expires_at}"
        ));
    }
    if expiring.len() > 10 {
        let remaining = expiring.len() - 10;
        println_redacted(&format!(
            "  ... and {remaining} more expiring mitigation(s)"
        ));
    }
    println_redacted(&format!("Deferred unbans:     {}", counts.deferred_unbans));
    let deferred = array_field(value, "deferred_unbans");
    for rule in deferred.iter().take(10) {
        let mitigation_id = text_field(rule, "mitigation_id");
        let victim_ip = text_field(rule, "victim_ip");
        let expires_at = text_field(rule, "expires_at");
        println_redacted(&format!(
            "  {mitigation_id}  {victim_ip}  expires {expires_at}"
        ));
    }
    if deferred.len() > 10 {
        let remaining = deferred.len() - 10;
        println_redacted(&format!("  ... and {remaining} more deferred unban(s)"));
    }
    println_redacted(&format!(
        "Unprotected attacks: {}",
        counts.unprotected_attacks
    ));
    let attacks = array_field(value, "unprotected_attacks");
    for attack in attacks.iter().take(10) {
        let victim_ip = text_field(attack, "victim_ip");
        let vector = text_field(attack, "vector");
        let action_type = text_field(attack, "action_type");
        let ended_at = text_field(attack, "rule_ended_at");
        let mitigation_id = text_field(attack, "mitigation_id");
        println_redacted(&format!(
            "  {victim_ip}  {vector}  {action_type}  (ended {ended_at}, rule {mitigation_id})"
        ));
    }
    let shown_attacks = attacks.len().min(10) as u64;
    let total_attacks = counts.unprotected_attacks.max(attacks.len() as u64);
    if total_attacks > shown_attacks {
        let remaining = total_attacks - shown_attacks;
        println_redacted(&format!("  ... and {remaining} more unprotected attack(s)"));
    }
    if let Some(notice) = value["notice"].as_str().filter(|text| !text.is_empty()) {
        println_redacted(&format!("Notice: {}", human_text(notice)));
    }
}

async fn get_json(
    client: &Client,
    path: &str,
    action: &str,
    format: Option<OutputFormat>,
) -> Result<Value, CliError> {
    let response = client
        .request(reqwest::Method::GET, path)
        .send()
        .await
        .map_err(|err| client.request_failed(err))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.json::<Value>().await.unwrap_or_default();
        if status == StatusCode::SERVICE_UNAVAILABLE && body["state"] == "unknown" {
            if matches!(format, Some(OutputFormat::Json)) {
                print_json(&body);
            }
            let code = human_text(
                body["code"]
                    .as_str()
                    .unwrap_or("automation_state_unavailable"),
            );
            return Err(CliError::failure(format!(
                "503 Service Unavailable: automation state is unknown ({code})"
            )));
        }
        return Err(role_error(
            status,
            &body,
            client.credential(),
            action,
            "Viewer",
        ));
    }
    let bytes = response_body(response).await?;
    serde_json::from_slice(&bytes).map_err(|err| CliError::failure(format!("parse error: {err}")))
}

fn is_optional_string(value: &Value, key: &str) -> bool {
    value
        .get(key)
        .is_none_or(|field| field.is_null() || field.is_string())
}

fn valid_review_items(value: &Value, key: &str, required_strings: &[&str]) -> bool {
    value
        .get(key)
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items.iter().all(|item| {
                item.is_object()
                    && required_strings
                        .iter()
                        .all(|field| item[*field].is_string())
            })
        })
}

fn is_complete_review(value: &Value) -> bool {
    let Some(state) = value.as_object().and_then(|_| value["state"].as_str()) else {
        return false;
    };
    if !matches!(state, "active" | "paused") {
        return true;
    }
    value["revision"].is_i64()
        && is_optional_string(value, "paused_at")
        && is_optional_string(value, "paused_by")
        && is_optional_string(value, "reason")
        && value["paused_events_total"].is_u64()
        && valid_review_items(
            value,
            "paused_events",
            &["event_id", "victim_ip", "vector", "source"],
        )
        && value["active_mitigations"].is_u64()
        && valid_review_items(
            value,
            "expiring_soon",
            &["mitigation_id", "victim_ip", "expires_at"],
        )
        && valid_review_items(
            value,
            "deferred_unbans",
            &["mitigation_id", "victim_ip", "expires_at"],
        )
        && value["unprotected_attacks_total"].is_u64()
        && valid_review_items(
            value,
            "unprotected_attacks",
            &[
                "victim_ip",
                "vector",
                "action_type",
                "rule_ended_at",
                "mitigation_id",
            ],
        )
        && value["notice"].is_string()
}

async fn fetch_review(client: &Client) -> Result<Value, CliError> {
    let value = get_json(client, "/v1/automation/review", "read review", None).await?;
    if is_complete_review(&value) {
        Ok(value)
    } else {
        Err(CliError::failure(
            "the review is incomplete; refusing to resume",
        ))
    }
}

async fn send_mutation(
    client: &Client,
    path: &str,
    body: &Value,
    action: &str,
    expected_state: &str,
) -> Result<Value, CliError> {
    let unknown_error = |category, context| {
        CliError::new(
            category,
            format!("automation {action} outcome unknown{context}. {STATUS_CHECK_HINT}"),
        )
    };
    let response = client
        .post_change_response(path, body)
        .await
        .map_err(|err| {
            if err.not_sent {
                cannot_reach_controller(err)
            } else if err.category == ExitCategory::Connection {
                unknown_error(err.category, format!(": {err}"))
            } else {
                err
            }
        })?;
    let status = response.status();
    if !status.is_success() {
        let error_body = response.json::<Value>().await.unwrap_or_default();
        if status == StatusCode::CONFLICT
            && error_body["code"].as_str() == Some("conflict_automation_revision")
        {
            return Err(conflict_refusal(client, status, &error_body, action).await);
        }
        if matches!(status.as_u16(), 400 | 401 | 403 | 404 | 422) {
            return Err(role_error(
                status,
                &error_body,
                client.credential(),
                &format!("{action} automation"),
                "Admin",
            ));
        }
        let detail = error_body["error"]
            .as_str()
            .map(human_text)
            .filter(|text| !text.trim().is_empty());
        let detail = detail.as_deref().unwrap_or("the change was not confirmed");
        let server_directed = matches!(
            error_body["code"].as_str(),
            Some("standby" | "fence_lost" | "shutting_down")
        );
        let message = if server_directed {
            format!("{status}: {detail}")
        } else if detail.ends_with('.') {
            format!("{status}: {detail} {STATUS_CHECK_HINT}")
        } else {
            format!("{status}: {detail}. {STATUS_CHECK_HINT}")
        };
        return Err(CliError::failure(message));
    }
    let bytes = response_body(response)
        .await
        .map_err(|err| unknown_error(err.category, format!(" ({status}): {err}")))?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|err| {
        unknown_error(
            ExitCategory::Failure,
            format!(" ({status}): parse error: {err}"),
        )
    })?;
    if value["state"] == expected_state && value["durable"] == true && value["changed"].is_boolean()
    {
        return Ok(value);
    }
    Err(CliError::failure(format!(
        "automation {action} was not confirmed ({status}). {STATUS_CHECK_HINT}"
    )))
}

async fn cmd_status(client: &Client, format: OutputFormat) -> Result<(), CliError> {
    let value = get_json(
        client,
        "/v1/automation",
        "read automation status",
        Some(format),
    )
    .await?;
    let state = value["state"].as_str().unwrap_or("unknown");
    if !matches!(state, "active" | "paused") {
        return Err(CliError::failure(format!(
            "automation state is unknown ({})",
            human_text(state)
        )));
    }
    if matches!(format, OutputFormat::Json) {
        print_json(&value);
    } else {
        println_redacted(&format!(
            "Automation: {}{}",
            text_field(&value, "state"),
            revision_suffix(&value)
        ));
        print_metadata(&value, false);
    }
    Ok(())
}

async fn cmd_pause(
    client: &Client,
    reason: String,
    expected_revision: Option<i64>,
    format: OutputFormat,
) -> Result<(), CliError> {
    let body = with_expected_revision(json!({ "reason": reason }), expected_revision);
    let value = send_mutation(client, "/v1/automation/pause", &body, "pause", "paused").await?;
    if matches!(format, OutputFormat::Json) {
        print_json(&value);
    } else {
        let revision = revision_suffix(&value);
        let headline = if value["changed"] == true {
            format!("Automation paused{revision}.")
        } else {
            format!("Automation was already paused{revision}; your reason was not saved.")
        };
        println_redacted(&headline);
        print_metadata(&value, true);
    }
    if value["local_drain"] != "finished" {
        return Err(CliError::new(
            ExitCategory::PartialSuccess,
            "automation is paused durably, but local drain is unknown; check active mitigations",
        ));
    }
    Ok(())
}

fn emit_already_active(review: &Value, updated_review: Option<&Value>, format: OutputFormat) {
    if matches!(format, OutputFormat::Json) {
        let mut body = json!({ "review": review, "changed": false });
        if let Some(updated) = updated_review {
            body["updated_review"] = updated.clone();
        }
        print_json(&body);
    } else {
        let revision = revision_suffix(updated_review.unwrap_or(review));
        println_redacted(&format!("Automation is already active{revision}."));
    }
}

async fn cmd_resume(
    client: &Client,
    reason: Option<String>,
    yes: bool,
    expected_revision: Option<i64>,
    format: OutputFormat,
) -> Result<(), CliError> {
    let is_json = matches!(format, OutputFormat::Json);
    let review = fetch_review(client).await?;
    if review["state"] == "active" {
        emit_already_active(&review, None, format);
        return Ok(());
    }
    if review["state"] != "paused" || review["revision"].as_i64().is_none() {
        return Err(CliError::failure(format!(
            "automation state is unknown ({}); refusing to resume",
            text_field(&review, "state")
        )));
    }
    if is_json {
        if !yes {
            print_json(&json!({ "review": review }));
        }
    } else {
        print_review(&review);
    }
    require_confirm(
        yes,
        format,
        "confirmation required with --format json; pass --yes",
        "confirmation required without a terminal; pass --yes",
        "Resume automatic mitigations? [y/N]: ",
        "resume canceled; automation stays paused",
    )?;

    // Re-read review right before POST: check it is still the same pause (state and revision).
    let fresh = fetch_review(client).await?;
    if fresh["state"] == "active" {
        emit_already_active(&review, Some(&fresh), format);
        return Ok(());
    }
    if fresh["state"] != "paused" || fresh["revision"] != review["revision"] {
        if is_json {
            print_json(&json!({ "review": review, "updated_review": fresh }));
        }
        return Err(CliError::failure(format!(
            "automation pause changed before resume (state={}, revision {} -> {}); review again",
            text_field(&fresh, "state"),
            review["revision"],
            fresh["revision"]
        )));
    }
    let updated = review_counts(&fresh);
    if updated != review_counts(&review) {
        let line = format!(
            "Updated since review: {} held events, {} unprotected attacks, {} active ({} expiring soon, {} deferred unbans).",
            updated.paused_events,
            updated.unprotected_attacks,
            updated.active_mitigations,
            updated.expiring_soon,
            updated.deferred_unbans,
        );
        if is_json {
            let _ = diagnostic(&line);
        } else {
            println_redacted(&line);
        }
    }

    let body = with_expected_revision(
        reason.map_or_else(|| json!({}), |text| json!({ "reason": text })),
        expected_revision,
    );
    let result = send_mutation(client, "/v1/automation/resume", &body, "resume", "active").await?;
    if is_json {
        print_json(&json!({ "review": fresh, "result": result }));
    } else {
        let verb = if result["changed"] == true {
            "resumed"
        } else {
            "was already active"
        };
        println_redacted(&format!("Automation {verb}{}.", revision_suffix(&result)));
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
        AutomationCommands::Pause {
            reason,
            expected_revision,
        } => cmd_pause(client, reason, expected_revision, format).await,
        AutomationCommands::Resume {
            reason,
            yes,
            expected_revision,
        } => cmd_resume(client, reason, yes, expected_revision, format).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn conflict_refusal_survives_a_state_read_that_fails_or_times_out() {
        use axum::{
            Json, Router,
            routing::{get, post},
        };
        use std::time::Duration;
        for stall in [false, true] {
            let app = Router::new()
                .route(
                    "/v1/automation/pause",
                    post(|| async {
                        (
                            StatusCode::CONFLICT,
                            Json(json!({
                                "code": "conflict_automation_revision",
                                "error": "conflict: automation revision is 3, not the expected 2; read GET /v1/automation and repeat"
                            })),
                        )
                    }),
                )
                .route(
                    "/v1/automation",
                    get(move || async move {
                        if stall {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"state": "unknown"})),
                        )
                    }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = Client::with_builder(
                base,
                None,
                Duration::from_millis(150),
                reqwest::Client::builder,
            )
            .unwrap();
            let error = run(
                &client,
                AutomationCommands::Pause {
                    reason: "stale".into(),
                    expected_revision: Some(2),
                },
                OutputFormat::Table,
            )
            .await
            .unwrap_err();
            server.abort();
            let _ = server.await;
            let message = error.to_string();
            assert_eq!(error.code(), 1, "stall={stall}: {message}");
            assert!(message.contains("409 Conflict"), "stall={stall}: {message}");
            assert!(
                message.contains("automation revision is 3, not the expected 2"),
                "stall={stall}: {message}"
            );
            assert!(
                message.contains("current state could not be read"),
                "stall={stall}: {message}"
            );
            assert!(
                message.contains("prefixdctl automation status"),
                "stall={stall}: {message}"
            );
            assert!(
                !message.contains("outcome unknown"),
                "stall={stall}: {message}"
            );
        }
    }

    #[test]
    fn json_output_never_prompts_even_on_a_terminal() {
        assert_eq!(
            confirmation_action(false, OutputFormat::Json, true),
            ConfirmAction::RefuseJson
        );
        assert_eq!(
            confirmation_action(false, OutputFormat::Json, false),
            ConfirmAction::RefuseJson
        );
        assert_eq!(
            confirmation_action(true, OutputFormat::Json, true),
            ConfirmAction::Proceed
        );
        assert_eq!(
            confirmation_action(true, OutputFormat::Json, false),
            ConfirmAction::Proceed
        );
        assert_eq!(
            confirmation_action(false, OutputFormat::Table, true),
            ConfirmAction::Prompt
        );
        assert_eq!(
            confirmation_action(false, OutputFormat::Table, false),
            ConfirmAction::RefuseNonTty
        );
        assert_eq!(
            confirmation_action(true, OutputFormat::Table, true),
            ConfirmAction::Proceed
        );
        assert_eq!(
            confirmation_action(true, OutputFormat::Table, false),
            ConfirmAction::Proceed
        );
    }
}
