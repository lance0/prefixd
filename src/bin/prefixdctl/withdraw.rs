//! Bulk and `--all-active` mitigation withdrawals over `/v1/mitigations/withdraw`.

use super::{
    CliError, Client, ExitCategory, HttpFailure, MitigationResponse, OutputFormat, confirm_prompt,
    diagnostic, format_http_error, history, human_text, mitigation_row, println_redacted,
    response_body, same_mitigation_id,
};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::IsTerminal as _;
use std::time::Duration;

/// Matches `MAX_BULK_WITHDRAW` on `POST /v1/mitigations/withdraw`.
const MAX_BULK_WITHDRAW: usize = 100;
const ACTIVE_PAGE_LIMIT: u32 = 1000;
const PAGE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Deserialize)]
struct ApiBulkWithdrawResponse {
    results: Vec<ApiBulkWithdrawResult>,
}

#[derive(Debug, Deserialize)]
struct ApiBulkWithdrawResult {
    mitigation_id: String,
    status: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    operation_id: Option<String>,
    #[serde(default)]
    mitigation_status: Option<String>,
    #[serde(default)]
    requested_at: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct BulkItemOutcome {
    mitigation_id: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mitigation_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Debug, Default, Serialize)]
struct BulkSummary {
    withdrawn: u32,
    pending: u32,
    failed: u32,
    unknown: u32,
    #[serde(skip_serializing_if = "is_zero")]
    not_sent: u32,
    results: Vec<BulkItemOutcome>,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

fn format_bulk_http_error(
    status: StatusCode,
    body: &Value,
    credential: Option<&str>,
) -> (CliError, bool) {
    let failure = HttpFailure::new(status, body);
    let detail = body["error"].as_str().map(human_text);
    if status == StatusCode::FORBIDDEN && failure.auth_refusal() {
        let msg = match detail {
            Some(detail)
                if detail.to_ascii_lowercase().contains("operator")
                    || detail.to_ascii_lowercase().contains("admin") =>
            {
                detail
            }
            Some(detail) => {
                format!("{detail} (Operator or Admin role is required to withdraw mitigations)")
            }
            None => "permission denied: Operator or Admin role is required to withdraw mitigations"
                .into(),
        };
        return (format_http_error(failure, Some(msg), credential), true);
    }
    if failure.auth_refusal()
        || matches!(
            status,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY | StatusCode::NOT_FOUND
        )
    {
        return (format_http_error(failure, detail, credential), true);
    }
    let confirmed_not_saved =
        body["withdrawal"].as_str() == Some("not_saved") && failure.confirms_refusal();
    let message = if confirmed_not_saved {
        format!(
            "withdrawal not saved: {} This attempt saved nothing and sent no delete.",
            detail.as_deref().unwrap_or_default()
        )
    } else {
        format!(
            "withdrawal outcome unknown: {} Check pending withdrawals and audit before retrying; do not recreate the rule.",
            detail.as_deref().unwrap_or_default()
        )
    };
    (
        format_http_error(failure, Some(message), credential),
        confirmed_not_saved,
    )
}

async fn fetch_all_active(client: &Client) -> Result<Vec<MitigationResponse>, CliError> {
    let query = format!("/v1/mitigations?status=active,escalated&limit={ACTIVE_PAGE_LIMIT}");
    let mut cursor: Option<String> = None;
    let mut seen: HashSet<String> = HashSet::new();
    let mut all = Vec::new();
    loop {
        let path = match &cursor {
            Some(cursor) => format!("{query}&cursor={}", urlencoding::encode(cursor)),
            None => query.clone(),
        };
        let resp = client
            .request(reqwest::Method::GET, &path)
            .timeout(PAGE_TIMEOUT)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    CliError::new(
                        ExitCategory::Connection,
                        format!(
                            "request failed: no complete answer within {} seconds",
                            PAGE_TIMEOUT.as_secs()
                        ),
                    )
                } else {
                    client.request_failed(error)
                }
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.json::<Value>().await.unwrap_or_default();
            return Err(format_bulk_http_error(status, &body, client.credential()).0);
        }
        let bytes = response_body(resp).await?;
        let page = history::parse_mitigations(&bytes)
            .map_err(|error| CliError::failure(format!("parse error: {error}")))?;
        let next = page.next()?.map(str::to_owned);
        if let Some(next) = &next
            && !seen.insert(next.clone())
        {
            return Err(CliError::failure("the controller repeated a cursor"));
        }
        all.extend(page.rows);
        match next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(all)
}

pub(super) async fn cmd_withdraw_all_active(
    client: &Client,
    reason: String,
    yes: bool,
    format: OutputFormat,
) -> Result<(), CliError> {
    let active = fetch_all_active(client).await?;
    if active.is_empty() {
        match format {
            OutputFormat::Json => {
                println_redacted(&serde_json::to_string_pretty(&BulkSummary::default()).unwrap());
            }
            OutputFormat::Table => {
                println_redacted("No active mitigations to withdraw.");
            }
        }
        return Ok(());
    }

    let header = format!(
        "{:<36}  {:<10}  {:<15}  {:<10}  {:<9}  {:<19}  MATCH",
        "ID", "STATUS", "VICTIM_IP", "VECTOR", "ACTION", "EXPIRES"
    );
    match format {
        OutputFormat::Table => {
            println_redacted(&format!(
                "Active mitigations to withdraw ({}):",
                active.len()
            ));
            println_redacted(&header);
            println_redacted(&"-".repeat(120));
            for row in &active {
                println_redacted(&mitigation_row(row));
            }
        }
        OutputFormat::Json if !yes => {
            let _ = diagnostic(&format!(
                "Active mitigations to withdraw ({}):",
                active.len()
            ));
            for row in &active {
                let _ = diagnostic(&format!(
                    "  {}  {}  {}",
                    human_text(&row.mitigation_id),
                    human_text(row.destination_label()),
                    human_text(&row.action_type)
                ));
            }
        }
        OutputFormat::Json => {}
    }

    if !yes {
        if !std::io::stdin().is_terminal() {
            return Err(CliError::new(
                ExitCategory::Usage,
                format!(
                    "refusing to withdraw {} active mitigation(s) without a terminal; re-run interactively or pass --yes",
                    active.len()
                ),
            ));
        }
        let prompt = format!("Withdraw {} active mitigation(s)? [y/N]: ", active.len());
        if !confirm_prompt(&prompt)? {
            return Err(CliError::failure(
                "withdrawal canceled; no mitigations withdrawn",
            ));
        }
    }

    let ids: Vec<String> = active.into_iter().map(|m| m.mitigation_id).collect();
    cmd_withdraw_bulk(client, ids, reason, format).await
}

pub(super) async fn cmd_withdraw_bulk(
    client: &Client,
    ids: Vec<String>,
    reason: String,
    format: OutputFormat,
) -> Result<(), CliError> {
    for id in &ids {
        if uuid::Uuid::parse_str(id).is_err() {
            return Err(CliError::new(
                ExitCategory::Usage,
                format!(
                    "invalid mitigation ID '{}': expected a UUID",
                    human_text(id)
                ),
            ));
        }
    }

    let mut summary = BulkSummary::default();
    let mut fatal_transport: Option<CliError> = None;
    let mut fatal_http: Option<CliError> = None;
    let mut first_chunk_only_http_refusal = false;

    let chunks: Vec<&[String]> = ids.chunks(MAX_BULK_WITHDRAW).collect();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let body = json!({
            "mitigation_ids": chunk,
            "reason": reason,
        });
        let resp = match client
            .post_response("/v1/mitigations/withdraw", &body)
            .await
        {
            Ok(resp) => resp,
            Err(error) => {
                let msg = format!(
                    "withdrawal outcome unknown: {error}. Check pending withdrawals and audit before retrying; do not recreate the rule."
                );
                for id in *chunk {
                    summary.unknown += 1;
                    summary.results.push(BulkItemOutcome {
                        mitigation_id: id.clone(),
                        status: "unknown".into(),
                        code: None,
                        error: Some(msg.clone()),
                        operation_id: None,
                        mitigation_status: None,
                        requested_at: None,
                        actor: None,
                        reason: None,
                    });
                }
                mark_not_sent(
                    &mut summary,
                    &chunks[chunk_idx + 1..],
                    "skipped after transport failure",
                );
                fatal_transport = Some(CliError::new(error.category, msg));
                break;
            }
        };

        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.json::<Value>().await.unwrap_or_default();
            let (err, confirmed_not_saved) =
                format_bulk_http_error(status, &err_body, client.credential());
            let item_status = if confirmed_not_saved {
                "not_saved"
            } else {
                "unknown"
            };
            let err_text = err.to_string();
            for id in *chunk {
                if confirmed_not_saved {
                    summary.failed += 1;
                } else {
                    summary.unknown += 1;
                }
                summary.results.push(BulkItemOutcome {
                    mitigation_id: id.clone(),
                    status: item_status.into(),
                    code: err_body["code"].as_str().map(str::to_owned),
                    error: Some(err_text.clone()),
                    operation_id: None,
                    mitigation_status: None,
                    requested_at: None,
                    actor: None,
                    reason: None,
                });
            }
            mark_not_sent(
                &mut summary,
                &chunks[chunk_idx + 1..],
                "skipped after controller error",
            );
            if chunk_idx == 0 && confirmed_not_saved {
                first_chunk_only_http_refusal = true;
            }
            fatal_http = Some(err);
            break;
        }

        let bytes = match response_body(resp).await {
            Ok(bytes) => bytes,
            Err(error) => {
                let msg = format!(
                    "withdrawal outcome unknown ({status}): {error}. Check pending withdrawals and audit before retrying; do not recreate the rule."
                );
                for id in *chunk {
                    summary.unknown += 1;
                    summary.results.push(BulkItemOutcome {
                        mitigation_id: id.clone(),
                        status: "unknown".into(),
                        code: None,
                        error: Some(msg.clone()),
                        operation_id: None,
                        mitigation_status: None,
                        requested_at: None,
                        actor: None,
                        reason: None,
                    });
                }
                mark_not_sent(
                    &mut summary,
                    &chunks[chunk_idx + 1..],
                    "skipped after cut-off response",
                );
                fatal_transport = Some(CliError::new(error.category, msg));
                break;
            }
        };

        let parsed: ApiBulkWithdrawResponse = match serde_json::from_slice(&bytes) {
            Ok(parsed) => parsed,
            Err(error) => {
                let msg = format!(
                    "withdrawal outcome unknown ({status}): parse error: {error}. Check pending withdrawals and audit before retrying."
                );
                for id in *chunk {
                    summary.unknown += 1;
                    summary.results.push(BulkItemOutcome {
                        mitigation_id: id.clone(),
                        status: "unknown".into(),
                        code: None,
                        error: Some(msg.clone()),
                        operation_id: None,
                        mitigation_status: None,
                        requested_at: None,
                        actor: None,
                        reason: None,
                    });
                }
                mark_not_sent(
                    &mut summary,
                    &chunks[chunk_idx + 1..],
                    "skipped after unreadable response",
                );
                fatal_http = Some(CliError::failure(msg));
                break;
            }
        };

        let mut remaining_items: Vec<Option<ApiBulkWithdrawResult>> =
            parsed.results.into_iter().map(Some).collect();
        for id in *chunk {
            let matched = remaining_items.iter_mut().find_map(|slot| {
                slot.as_ref()
                    .is_some_and(|item| same_mitigation_id(&item.mitigation_id, id))
                    .then(|| slot.take().unwrap())
            });
            match matched {
                Some(item) => match item.status.as_str() {
                    "withdrawn" => {
                        summary.withdrawn += 1;
                        summary.results.push(BulkItemOutcome {
                            mitigation_id: id.clone(),
                            status: "withdrawn".into(),
                            code: item.code,
                            error: item.error,
                            operation_id: item.operation_id,
                            mitigation_status: item.mitigation_status,
                            requested_at: item.requested_at,
                            actor: item.actor,
                            reason: item.reason,
                        });
                    }
                    "pending" => {
                        summary.pending += 1;
                        summary.results.push(BulkItemOutcome {
                            mitigation_id: id.clone(),
                            status: "pending".into(),
                            code: item.code,
                            error: item.error,
                            operation_id: item.operation_id,
                            mitigation_status: item.mitigation_status,
                            requested_at: item.requested_at,
                            actor: item.actor,
                            reason: item.reason,
                        });
                    }
                    "not_saved" => {
                        summary.failed += 1;
                        summary.results.push(BulkItemOutcome {
                            mitigation_id: id.clone(),
                            status: "not_saved".into(),
                            code: item.code,
                            error: item.error.or_else(|| Some("not saved".into())),
                            operation_id: None,
                            mitigation_status: None,
                            requested_at: None,
                            actor: None,
                            reason: None,
                        });
                    }
                    "unknown" => {
                        summary.unknown += 1;
                        summary.results.push(BulkItemOutcome {
                            mitigation_id: id.clone(),
                            status: "unknown".into(),
                            code: item.code,
                            error: item.error.or_else(|| {
                                Some("withdrawal outcome unknown; check pending withdrawals and audit before retrying".into())
                            }),
                            operation_id: None,
                            mitigation_status: None,
                            requested_at: None,
                            actor: None,
                            reason: None,
                        });
                    }
                    other => {
                        summary.unknown += 1;
                        summary.results.push(BulkItemOutcome {
                            mitigation_id: id.clone(),
                            status: "unknown".into(),
                            code: item.code,
                            error: Some(format!(
                                "unexpected bulk withdrawal item status '{}'",
                                human_text(other)
                            )),
                            operation_id: None,
                            mitigation_status: None,
                            requested_at: None,
                            actor: None,
                            reason: None,
                        });
                    }
                },
                None => {
                    summary.unknown += 1;
                    summary.results.push(BulkItemOutcome {
                        mitigation_id: id.clone(),
                        status: "unknown".into(),
                        code: None,
                        error: Some(
                            "controller omitted this mitigation from the bulk withdrawal response"
                                .into(),
                        ),
                        operation_id: None,
                        mitigation_status: None,
                        requested_at: None,
                        actor: None,
                        reason: None,
                    });
                }
            }
        }
    }

    print_bulk_summary(&summary, format);

    if let Some(error) = fatal_transport {
        return Err(error);
    }
    if first_chunk_only_http_refusal && let Some(error) = fatal_http {
        return Err(error);
    }
    if summary.unknown > 0 {
        return Err(CliError::failure(format!(
            "withdrawal outcome unknown for {} mitigation(s) ({} withdrawn, {} pending, {} failed); check pending withdrawals and audit before retrying",
            summary.unknown, summary.withdrawn, summary.pending, summary.failed
        )));
    }
    let total = ids.len() as u32;
    if summary.withdrawn == total {
        return Ok(());
    }
    if summary.withdrawn > 0 {
        let mut rest = Vec::new();
        if summary.pending > 0 {
            rest.push(format!("{} pending", summary.pending));
        }
        if summary.failed > 0 {
            rest.push(format!("{} failed", summary.failed));
        }
        if summary.not_sent > 0 {
            rest.push(format!("{} not sent", summary.not_sent));
        }
        return Err(CliError::new(
            ExitCategory::PartialSuccess,
            format!(
                "withdrew {} of {} mitigation(s) ({})",
                summary.withdrawn,
                total,
                rest.join(", ")
            ),
        ));
    }
    if summary.pending > 0 {
        return Err(CliError::failure(format!(
            "withdrawal pending for {} mitigation(s); saved and retrying until completion",
            summary.pending
        )));
    }
    Err(CliError::new(
        ExitCategory::BadRequest,
        format!(
            "all {} mitigation withdrawal(s) were refused",
            summary.failed
        ),
    ))
}

fn mark_not_sent(summary: &mut BulkSummary, remaining: &[&[String]], reason: &str) {
    for chunk in remaining {
        for id in *chunk {
            summary.not_sent += 1;
            summary.results.push(BulkItemOutcome {
                mitigation_id: id.clone(),
                status: "not_sent".into(),
                code: None,
                error: Some(reason.into()),
                operation_id: None,
                mitigation_status: None,
                requested_at: None,
                actor: None,
                reason: None,
            });
        }
    }
}

fn print_bulk_summary(summary: &BulkSummary, format: OutputFormat) {
    match format {
        OutputFormat::Json => {
            println_redacted(&serde_json::to_string_pretty(summary).unwrap());
        }
        OutputFormat::Table => {
            for item in &summary.results {
                let id = human_text(&item.mitigation_id);
                match item.status.as_str() {
                    "withdrawn" => println_redacted(&format!("Withdrawn mitigation {id}")),
                    "pending" => {
                        let op = item.operation_id.as_deref().unwrap_or("unknown");
                        let last = item.mitigation_status.as_deref().unwrap_or("active");
                        println_redacted(&format!(
                            "Pending withdrawal for {id} (operation_id {}, last known status: {}): saved; prefixd retries until completion",
                            human_text(op),
                            human_text(last)
                        ));
                    }
                    "not_saved" => {
                        let reason = item.error.as_deref().unwrap_or("not saved");
                        let code = item
                            .code
                            .as_deref()
                            .map(|c| format!(" [{}]", human_text(c)))
                            .unwrap_or_default();
                        println_redacted(&format!("Failed {id}{code}: {}", human_text(reason)));
                    }
                    "unknown" => {
                        let reason = item.error.as_deref().unwrap_or("outcome unknown");
                        println_redacted(&format!(
                            "Unknown outcome for {id}: {}",
                            human_text(reason)
                        ));
                    }
                    _ => {
                        let reason = item.error.as_deref().unwrap_or("not sent");
                        println_redacted(&format!("Not sent {id}: {}", human_text(reason)));
                    }
                }
            }
            let mut parts = vec![
                format!("{} withdrawn", summary.withdrawn),
                format!("{} pending", summary.pending),
                format!("{} failed", summary.failed),
                format!("{} unknown", summary.unknown),
            ];
            if summary.not_sent > 0 {
                parts.push(format!("{} not sent", summary.not_sent));
            }
            println_redacted(&format!("Summary: {}", parts.join(", ")));
        }
    }
}
