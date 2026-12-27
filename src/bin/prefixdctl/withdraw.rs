//! Bulk and `--all-active` mitigation withdrawals over `/v1/mitigations/withdraw`.

use super::{
    CliError, Client, ExitCategory, HttpFailure, MitigationResponse, OutputFormat, automation,
    cannot_reach_controller, diagnostic, format_http_error, format_withdrawal_http_error, history,
    human_text, mitigation_row, println_redacted, redact_secrets, response_body,
    same_mitigation_id, valid_pending_withdrawal,
};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::Write;
use std::time::Duration;

const MAX_BULK_WITHDRAW: usize = 20;
const ACTIVE_PAGE_LIMIT: u32 = 1000;
const PAGE_TIMEOUT: Duration = Duration::from_secs(120);
const AUTOMATION_TIMEOUT: Duration = Duration::from_secs(3);
const UNKNOWN_CHECK_HINT: &str =
    "Check pending withdrawals and audit before retrying; do not recreate the rule.";

#[derive(Default)]
struct BulkSummary {
    withdrawn: u32,
    pending: u32,
    failed: u32,
    unknown: u32,
    not_sent: u32,
    results: Vec<Value>,
}

fn local_item(mitigation_id: &str, status: &str, code: Option<&str>, error: &str) -> Value {
    let mut item = json!({
        "mitigation_id": mitigation_id,
        "status": status,
        "error": error,
    });
    if let Some(code_text) = code {
        item["code"] = json!(code_text);
    }
    item
}

fn list_error(category: ExitCategory, cause: impl std::fmt::Display) -> CliError {
    CliError::new(
        category,
        format!("active mitigations list could not be read ({cause}); nothing was withdrawn"),
    )
}

fn pop_error(category: ExitCategory, cause: impl std::fmt::Display) -> CliError {
    CliError::new(
        category,
        format!("controller POP could not be read ({cause}); nothing was withdrawn"),
    )
}

async fn fetch_controller_pop(client: &Client) -> Result<String, CliError> {
    let redirects = client.redirect_count();
    let response = client
        .request(reqwest::Method::GET, "/v1/config/settings")
        .timeout(PAGE_TIMEOUT)
        .send()
        .await
        .map_err(|err| {
            if err.is_timeout() {
                pop_error(
                    ExitCategory::Connection,
                    format!("timed out after {}s", PAGE_TIMEOUT.as_secs()),
                )
            } else {
                let failed = client.request_failed(err, redirects);
                pop_error(failed.category, failed)
            }
        })?;
    let status = response.status();
    if !status.is_success() {
        let body = response.json::<Value>().await.unwrap_or_default();
        let detail = body["error"]
            .as_str()
            .map(human_text)
            .filter(|text| !text.trim().is_empty());
        if matches!(status.as_u16(), 400 | 401 | 403 | 404 | 422) {
            let err =
                format_http_error(HttpFailure::new(status, &body), detail, client.credential());
            return Err(pop_error(err.category, err));
        }
        let cause = format!("{status}: {}", detail.as_deref().unwrap_or("server error"));
        return Err(pop_error(ExitCategory::Failure, cause));
    }
    let bytes = response_body(response)
        .await
        .map_err(|err| pop_error(err.category, err))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|err| pop_error(ExitCategory::Failure, format!("parse error: {err}")))?;
    value["settings"]["pop"]
        .as_str()
        .filter(|pop| !pop.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| pop_error(ExitCategory::Failure, "missing settings.pop"))
}

async fn fetch_all_active(client: &Client, pop: &str) -> Result<Vec<MitigationResponse>, CliError> {
    let base = format!(
        "/v1/mitigations?pop={}&status=active,escalated&limit={ACTIVE_PAGE_LIMIT}",
        urlencoding::encode(pop)
    );
    let mut cursor: Option<String> = None;
    let mut seen_cursors = HashSet::new();
    let mut all_active = Vec::new();
    loop {
        let path = match cursor.as_deref() {
            Some(token) => format!("{base}&cursor={}", urlencoding::encode(token)),
            None => base.clone(),
        };
        let redirects = client.redirect_count();
        let response = client
            .request(reqwest::Method::GET, &path)
            .timeout(PAGE_TIMEOUT)
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    list_error(
                        ExitCategory::Connection,
                        format!("timed out after {}s", PAGE_TIMEOUT.as_secs()),
                    )
                } else {
                    let failed = client.request_failed(err, redirects);
                    list_error(failed.category, failed)
                }
            })?;
        let status = response.status();
        if !status.is_success() {
            let body = response.json::<Value>().await.unwrap_or_default();
            let detail = body["error"]
                .as_str()
                .map(human_text)
                .filter(|text| !text.trim().is_empty());
            if matches!(status.as_u16(), 400 | 401 | 403 | 404 | 422) {
                return Err(format_http_error(
                    HttpFailure::new(status, &body),
                    detail,
                    client.credential(),
                ));
            }
            let cause = format!("{status}: {}", detail.as_deref().unwrap_or("server error"));
            return Err(list_error(ExitCategory::Failure, cause));
        }
        let bytes = response_body(response)
            .await
            .map_err(|err| list_error(err.category, err))?;
        let page = history::parse_mitigations(&bytes)
            .map_err(|err| list_error(ExitCategory::Failure, format!("parse error: {err}")))?;
        let next = page
            .next()
            .map_err(|err| list_error(err.category, err))?
            .map(str::to_owned);
        if next
            .as_ref()
            .is_some_and(|token| !seen_cursors.insert(token.clone()))
        {
            return Err(list_error(ExitCategory::Failure, "repeated cursor"));
        }
        // A location can be called `all`, and `pop=all` makes the server list every POP.
        // A rule without a POP stays: hiding an active rule is worse than a refusal.
        all_active.extend(
            page.rows
                .into_iter()
                .filter(|row| row.pop.as_deref().is_none_or(|row_pop| row_pop == pop)),
        );
        let Some(next_cursor) = next else {
            break;
        };
        cursor = Some(next_cursor);
    }
    Ok(all_active)
}

async fn warn_if_automation_active(client: &Client) {
    let request = client
        .request(reqwest::Method::GET, "/v1/automation")
        .timeout(AUTOMATION_TIMEOUT);
    if let Ok(response) = request.send().await
        && response.status().is_success()
        && let Ok(body) = response.json::<Value>().await
        && body["state"] == "active"
    {
        let _ = diagnostic(
            "note: automatic mitigations are still active; new detector reports can add rules again (pause with `prefixdctl automation pause --reason ...`)",
        );
    }
}

pub(super) async fn cmd_withdraw_all_active(
    client: &Client,
    reason: String,
    yes: bool,
    format: OutputFormat,
) -> Result<(), CliError> {
    let pop = fetch_controller_pop(client).await?;
    let active = fetch_all_active(client, &pop).await?;
    if active.is_empty() {
        if matches!(format, OutputFormat::Json) {
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            print_bulk_json(&mut out, &BulkSummary::default());
        } else {
            println_redacted(&format!(
                "No active mitigations to withdraw at {}.",
                human_text(&pop)
            ));
        }
        warn_if_automation_active(client).await;
        return Ok(());
    }
    let count = active.len();
    match format {
        OutputFormat::Table => {
            println_redacted(&format!(
                "Active mitigations to withdraw ({count}):\n{:<36}  {:<10}  {:<15}  {:<10}  {:<9}  {:<19}  MATCH\n{}",
                "ID",
                "STATUS",
                "VICTIM_IP",
                "VECTOR",
                "ACTION",
                "EXPIRES",
                "-".repeat(120)
            ));
            for row in &active {
                println_redacted(&mitigation_row(row));
            }
            println_redacted(&format!(
                "Covers active FlowSpec rules and blackholes at {} when the list was read; not scrubber diversions (`prefixdctl diversions withdraw`), not rules added later.",
                human_text(&pop)
            ));
        }
        OutputFormat::Json => {
            if !yes {
                automation::print_json(&json!({ "targets": active }));
            }
        }
    }
    automation::require_confirm(
        yes,
        format,
        &format!(
            "refusing to withdraw {count} active mitigation(s) with --format json; pass --yes"
        ),
        &format!(
            "refusing to withdraw {count} active mitigation(s) without a terminal; pass --yes"
        ),
        &format!("Withdraw {count} active mitigation(s)? [y/N]: "),
        "withdrawal canceled; no mitigations withdrawn",
    )?;
    let ids = active
        .into_iter()
        .map(|mitigation| mitigation.mitigation_id)
        .collect();
    let result = cmd_withdraw_bulk(client, ids, reason, format).await;
    warn_if_automation_active(client).await;
    result
}

fn deduplicate_ids(ids: Vec<String>) -> Result<Vec<String>, CliError> {
    let mut seen = HashSet::with_capacity(ids.len());
    let mut unique = Vec::with_capacity(ids.len());
    for id in ids {
        let parsed = uuid::Uuid::parse_str(&id).map_err(|_| {
            CliError::new(
                ExitCategory::Usage,
                format!(
                    "invalid mitigation ID '{}': expected a UUID",
                    human_text(&id)
                ),
            )
        })?;
        if seen.insert(parsed) {
            unique.push(id);
        }
    }
    Ok(unique)
}

fn fail_chunks(
    summary: &mut BulkSummary,
    remaining_chunks: &[&[String]],
    status: &str,
    code: Option<&str>,
    message: &str,
) {
    let failed_chunk = remaining_chunks[0];
    match status {
        "not_saved" => summary.failed += failed_chunk.len() as u32,
        "not_sent" => summary.not_sent += failed_chunk.len() as u32,
        _ => summary.unknown += failed_chunk.len() as u32,
    }
    summary.results.extend(
        failed_chunk
            .iter()
            .map(|id| local_item(id, status, code, message)),
    );
    for id in remaining_chunks[1..].iter().flat_map(|chunk| chunk.iter()) {
        summary.not_sent += 1;
        summary.results.push(local_item(
            id,
            "not_sent",
            None,
            "skipped after earlier chunk error",
        ));
    }
}

enum ChunkError {
    BeforeSend(CliError),
    NotSent(CliError),
    Failed {
        error: CliError,
        not_saved: bool,
        code: Option<String>,
    },
}

async fn send_chunk(
    client: &Client,
    chunk: &[String],
    reason: &str,
) -> Result<Vec<Value>, ChunkError> {
    let unknown_error = |category, context| ChunkError::Failed {
        error: CliError::new(
            category,
            format!("withdrawal outcome unknown{context}. {UNKNOWN_CHECK_HINT}"),
        ),
        not_saved: false,
        code: None,
    };
    let body = json!({ "mitigation_ids": chunk, "reason": reason });
    let response = client
        .post_change_response("/v1/mitigations/withdraw", &body)
        .await
        .map_err(|err| {
            if err.not_sent {
                ChunkError::NotSent(err)
            } else if err.category == ExitCategory::Connection {
                unknown_error(err.category, format!(": {err}"))
            } else {
                ChunkError::BeforeSend(err)
            }
        })?;
    let status = response.status();
    if !status.is_success() {
        let error_body = response.json::<Value>().await.unwrap_or_default();
        let (error, not_saved) =
            format_withdrawal_http_error(status, &error_body, client.credential(), true);
        return Err(ChunkError::Failed {
            error,
            not_saved,
            code: error_body["code"].as_str().map(str::to_owned),
        });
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
    value["results"].as_array().cloned().ok_or_else(|| {
        unknown_error(
            ExitCategory::Failure,
            format!(" ({status}): missing results array"),
        )
    })
}

fn record_items(summary: &mut BulkSummary, chunk: &[String], results: Vec<Value>) {
    let mut pool: Vec<Option<Value>> = results.into_iter().map(Some).collect();
    for id in chunk {
        let found = pool.iter_mut().find_map(|slot| {
            let item_id = slot
                .as_ref()
                .and_then(|value| value["mitigation_id"].as_str())?;
            same_mitigation_id(item_id, id).then(|| slot.take().unwrap())
        });
        let Some(mut item) = found else {
            summary.unknown += 1;
            summary.results.push(local_item(
                id,
                "unknown",
                None,
                "controller omitted this mitigation from the bulk response",
            ));
            continue;
        };
        item["mitigation_id"] = json!(id);
        let fill_default_error = |value: &mut Value, fallback: &str| {
            if value["error"].as_str().is_none() {
                value["error"] = json!(fallback);
            }
        };
        match item["status"].as_str().unwrap_or("") {
            "withdrawn" => summary.withdrawn += 1,
            "pending" => {
                if valid_pending_withdrawal(
                    item["mitigation_status"].as_str(),
                    item["operation_id"].as_str(),
                ) {
                    summary.pending += 1;
                } else {
                    summary.unknown += 1;
                    item = local_item(
                        id,
                        "unknown",
                        item["code"].as_str(),
                        "incomplete pending withdrawal response",
                    );
                }
            }
            "not_saved" => {
                summary.failed += 1;
                fill_default_error(&mut item, "not saved");
            }
            "unknown" => {
                summary.unknown += 1;
                fill_default_error(&mut item, "withdrawal outcome unknown");
            }
            other => {
                summary.unknown += 1;
                let message = format!("unexpected status '{}'", human_text(other));
                item = local_item(id, "unknown", item["code"].as_str(), &message);
            }
        }
        summary.results.push(item);
    }
}

fn write_redacted(out: &mut impl Write, text: &str) {
    let _ = writeln!(out, "{}", redact_secrets(text));
}

fn print_table_items(out: &mut impl Write, items: &[Value]) {
    for item in items {
        let mitigation_id = human_text(item["mitigation_id"].as_str().unwrap_or("?"));
        let error = human_text(item["error"].as_str().unwrap_or(""));
        let line = match item["status"].as_str().unwrap_or("") {
            "withdrawn" => format!("Withdrawn mitigation {mitigation_id}"),
            "pending" => {
                let operation_id = human_text(item["operation_id"].as_str().unwrap_or("unknown"));
                let mitigation_status =
                    human_text(item["mitigation_status"].as_str().unwrap_or("active"));
                format!(
                    "Pending withdrawal for {mitigation_id} (operation_id {operation_id}, last known status: {mitigation_status}): saved; retrying"
                )
            }
            "not_saved" => {
                let code = item["code"]
                    .as_str()
                    .map_or_else(String::new, |text| format!(" [{}]", human_text(text)));
                format!("Failed {mitigation_id}{code}: {error}")
            }
            "unknown" => format!("Unknown outcome for {mitigation_id}: {error}"),
            _ => format!("Not sent {mitigation_id}: {error}"),
        };
        write_redacted(out, &line);
    }
    let _ = out.flush();
}

fn print_bulk_json(out: &mut impl Write, summary: &BulkSummary) {
    let mut output = json!({
        "withdrawn": summary.withdrawn,
        "pending": summary.pending,
        "failed": summary.failed,
        "unknown": summary.unknown,
        "results": summary.results,
    });
    if summary.not_sent > 0 {
        output["not_sent"] = json!(summary.not_sent);
    }
    write_redacted(out, &serde_json::to_string_pretty(&output).unwrap());
}

fn print_table_footer(out: &mut impl Write, summary: &BulkSummary) {
    let not_sent = if summary.not_sent > 0 {
        format!(", {} not sent", summary.not_sent)
    } else {
        String::new()
    };
    write_redacted(
        out,
        &format!(
            "Summary: {} withdrawn, {} pending, {} failed, {} unknown{not_sent}",
            summary.withdrawn, summary.pending, summary.failed, summary.unknown
        ),
    );
}

pub(super) async fn cmd_withdraw_bulk(
    client: &Client,
    ids: Vec<String>,
    reason: String,
    format: OutputFormat,
) -> Result<(), CliError> {
    cmd_withdraw_bulk_to(client, ids, reason, format, &mut std::io::stdout()).await
}

pub(super) async fn cmd_withdraw_bulk_to(
    client: &Client,
    ids: Vec<String>,
    reason: String,
    format: OutputFormat,
    out: &mut impl Write,
) -> Result<(), CliError> {
    let unique_ids = deduplicate_ids(ids)?;
    let mut summary = BulkSummary::default();
    let mut fatal: Option<CliError> = None;
    let chunks: Vec<&[String]> = unique_ids.chunks(MAX_BULK_WITHDRAW).collect();
    for (index, chunk) in chunks.iter().enumerate() {
        let batch_start = summary.results.len();
        match send_chunk(client, chunk, &reason).await {
            Ok(results) => {
                record_items(&mut summary, chunk, results);
                if matches!(format, OutputFormat::Table) {
                    print_table_items(out, &summary.results[batch_start..]);
                }
            }
            Err(ChunkError::BeforeSend(err)) => {
                if index == 0 {
                    return Err(err);
                }
                fail_chunks(
                    &mut summary,
                    &chunks[index..],
                    "not_saved",
                    None,
                    &err.to_string(),
                );
                if matches!(format, OutputFormat::Table) {
                    print_table_items(out, &summary.results[batch_start..]);
                }
                fatal = Some(err);
                break;
            }
            Err(ChunkError::NotSent(err)) => {
                let fatal_error = cannot_reach_controller(err);
                fail_chunks(
                    &mut summary,
                    &chunks[index..],
                    "not_sent",
                    None,
                    &fatal_error.to_string(),
                );
                if matches!(format, OutputFormat::Table) {
                    print_table_items(out, &summary.results[batch_start..]);
                }
                fatal = Some(fatal_error);
                break;
            }
            Err(ChunkError::Failed {
                error,
                not_saved,
                code,
            }) => {
                let status = if not_saved { "not_saved" } else { "unknown" };
                fail_chunks(
                    &mut summary,
                    &chunks[index..],
                    status,
                    code.as_deref(),
                    &error.to_string(),
                );
                if matches!(format, OutputFormat::Table) {
                    print_table_items(out, &summary.results[batch_start..]);
                }
                if matches!(
                    error.category,
                    ExitCategory::Connection | ExitCategory::Auth
                ) || (index == 0 && not_saved)
                {
                    fatal = Some(error);
                }
                break;
            }
        }
    }

    match format {
        OutputFormat::Json => print_bulk_json(out, &summary),
        OutputFormat::Table => print_table_footer(out, &summary),
    }
    if let Some(err) = fatal {
        return Err(err);
    }

    let total = unique_ids.len() as u32;
    if summary.unknown > 0 {
        Err(CliError::failure(format!(
            "withdrawal outcome unknown for {} mitigation(s) ({} withdrawn, {} pending, {} failed); check pending withdrawals and audit",
            summary.unknown, summary.withdrawn, summary.pending, summary.failed
        )))
    } else if summary.withdrawn == total {
        Ok(())
    } else if summary.withdrawn > 0 {
        let remaining: Vec<String> = [
            (summary.pending, "pending"),
            (summary.failed, "failed"),
            (summary.not_sent, "not sent"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, label)| format!("{count} {label}"))
        .collect();
        Err(CliError::new(
            ExitCategory::PartialSuccess,
            format!(
                "withdrew {} of {total} mitigation(s) ({})",
                summary.withdrawn,
                remaining.join(", ")
            ),
        ))
    } else if summary.pending > 0 {
        Err(CliError::failure(format!(
            "withdrawal pending for {} mitigation(s); saved and retrying",
            summary.pending
        )))
    } else {
        Err(CliError::new(
            ExitCategory::BadRequest,
            format!(
                "all {} mitigation withdrawal(s) were refused",
                summary.failed
            ),
        ))
    }
}
