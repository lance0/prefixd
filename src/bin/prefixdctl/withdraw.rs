//! Bulk and `--all-active` mitigation withdrawals over `/v1/mitigations/withdraw`.

use super::{
    CliError, Client, ExitCategory, HttpFailure, MitigationResponse, OutputFormat, automation,
    diagnostic, format_http_error, history, human_text, mitigation_row, println_redacted,
    response_body, same_mitigation_id,
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::time::Duration;

const MAX_BULK_WITHDRAW: usize = 100;
const ACTIVE_PAGE_LIMIT: u32 = 1000;
const PAGE_TIMEOUT: Duration = Duration::from_secs(120);
const AUTO_TIMEOUT: Duration = Duration::from_secs(3);
const CHECK_MSG: &str =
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

fn local_item(id: &str, status: &str, code: Option<&str>, error: &str) -> Value {
    let mut item = json!({ "mitigation_id": id, "status": status, "error": error });
    if let Some(c) = code {
        item["code"] = json!(c);
    }
    item
}

fn list_err(cat: ExitCategory, cause: impl std::fmt::Display) -> CliError {
    let m = format!("active mitigations list could not be read ({cause}); nothing was withdrawn");
    CliError::new(cat, m)
}

fn format_bulk_error(st: StatusCode, body: &Value, cred: Option<&str>) -> (CliError, bool) {
    let fail = HttpFailure::new(st, body);
    if st == StatusCode::FORBIDDEN && fail.auth_refusal() {
        let err = automation::role_err(st, body, cred, "withdraw mitigations", "Operator or Admin");
        return (err, true);
    }
    let detail = body["error"].as_str().map(human_text);
    if fail.auth_refusal() || matches!(st.as_u16(), 400 | 404 | 422) {
        return (format_http_error(fail, detail, cred), true);
    }
    let not_saved = body["withdrawal"] == "not_saved" && fail.confirms_refusal();
    let d = detail.as_deref().unwrap_or_default();
    let msg = if not_saved {
        format!("withdrawal not saved: {d} This attempt saved nothing and sent no delete.")
    } else {
        format!("withdrawal outcome unknown: {d} {CHECK_MSG}")
    };
    (format_http_error(fail, Some(msg), cred), not_saved)
}

async fn fetch_all_active(client: &Client) -> Result<Vec<MitigationResponse>, CliError> {
    let base = format!("/v1/mitigations?status=active,escalated&limit={ACTIVE_PAGE_LIMIT}");
    let (mut cursor, mut seen, mut all) = (None::<String>, HashSet::new(), Vec::new());
    loop {
        let path = match cursor.as_deref() {
            Some(c) => format!("{base}&cursor={}", urlencoding::encode(c)),
            None => base.clone(),
        };
        let req = client
            .request(reqwest::Method::GET, &path)
            .timeout(PAGE_TIMEOUT);
        let resp = req.send().await.map_err(|e| {
            let m = if e.is_timeout() {
                format!("timed out after {}s", PAGE_TIMEOUT.as_secs())
            } else {
                client.request_failed(e).to_string()
            };
            list_err(ExitCategory::Connection, m)
        })?;
        let st = resp.status();
        if !st.is_success() {
            let b = resp.json::<Value>().await.unwrap_or_default();
            let detail = b["error"].as_str().map(human_text);
            if matches!(st.as_u16(), 400 | 401 | 403 | 404 | 422) {
                let fail = HttpFailure::new(st, &b);
                return Err(format_http_error(fail, detail, client.credential()));
            }
            let cause = format!("{st}: {}", detail.as_deref().unwrap_or("server error"));
            return Err(list_err(ExitCategory::Failure, cause));
        }
        let bytes = response_body(resp)
            .await
            .map_err(|e| list_err(e.category, e))?;
        let page = history::parse_mitigations(&bytes)
            .map_err(|e| list_err(ExitCategory::Failure, format!("parse error: {e}")))?;
        let next = page.next().map_err(|e| list_err(e.category, e))?;
        let next = next.map(str::to_owned);
        if next.as_ref().is_some_and(|c| !seen.insert(c.clone())) {
            return Err(list_err(ExitCategory::Failure, "repeated cursor"));
        }
        all.extend(page.rows);
        let Some(c) = next else { break };
        cursor = Some(c);
    }
    Ok(all)
}

async fn warn_if_automation_active(client: &Client) {
    let req = client
        .request(reqwest::Method::GET, "/v1/automation")
        .timeout(AUTO_TIMEOUT);
    if let Ok(resp) = req.send().await
        && resp.status().is_success()
        && let Ok(b) = resp.json::<Value>().await
        && b["state"] == "active"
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
    fmt: OutputFormat,
) -> Result<(), CliError> {
    let active = fetch_all_active(client).await?;
    if active.is_empty() {
        if matches!(fmt, OutputFormat::Json) {
            print_bulk_summary(&BulkSummary::default(), fmt);
        } else {
            println_redacted("No active mitigations to withdraw.");
        }
        warn_if_automation_active(client).await;
        return Ok(());
    }
    let n = active.len();
    if matches!(fmt, OutputFormat::Table) {
        let hdr = format!(
            "Active mitigations to withdraw ({n}):\n{:<36}  {:<10}  {:<15}  {:<10}  {:<9}  {:<19}  MATCH\n{}",
            "ID",
            "STATUS",
            "VICTIM_IP",
            "VECTOR",
            "ACTION",
            "EXPIRES",
            "-".repeat(120)
        );
        println_redacted(&hdr);
        for row in &active {
            println_redacted(&mitigation_row(row));
        }
    }
    automation::require_confirm(
        yes,
        &format!("refusing to withdraw {n} active mitigation(s) without a terminal; pass --yes"),
        &format!("Withdraw {n} active mitigation(s)? [y/N]: "),
        "withdrawal canceled; no mitigations withdrawn",
    )?;
    let ids = active.into_iter().map(|m| m.mitigation_id).collect();
    let res = cmd_withdraw_bulk(client, ids, reason, fmt).await;
    warn_if_automation_active(client).await;
    res
}

fn fail_chunks(s: &mut BulkSummary, rest: &[&[String]], st: &str, code: Option<&str>, msg: &str) {
    let chunk = rest[0];
    *(if st == "not_saved" {
        &mut s.failed
    } else {
        &mut s.unknown
    }) += chunk.len() as u32;
    s.results
        .extend(chunk.iter().map(|id| local_item(id, st, code, msg)));
    let skip = "skipped after earlier chunk error";
    for id in rest[1..].iter().flat_map(|c| c.iter()) {
        s.not_sent += 1;
        s.results.push(local_item(id, "not_sent", None, skip));
    }
}

async fn send_chunk(
    client: &Client,
    chunk: &[String],
    reason: &str,
) -> Result<Vec<Value>, (CliError, bool, Option<String>)> {
    let unk = |cat, ctx| {
        let err = CliError::new(cat, format!("withdrawal outcome unknown{ctx}. {CHECK_MSG}"));
        (err, false, None)
    };
    let body = json!({ "mitigation_ids": chunk, "reason": reason });
    let resp = client
        .post_response("/v1/mitigations/withdraw", &body)
        .await;
    let resp = resp.map_err(|e| unk(e.category, format!(": {e}")))?;
    let st = resp.status();
    if !st.is_success() {
        let b = resp.json::<Value>().await.unwrap_or_default();
        let (err, not_saved) = format_bulk_error(st, &b, client.credential());
        return Err((err, not_saved, b["code"].as_str().map(str::to_owned)));
    }
    let fail = |ctx| unk(ExitCategory::Failure, format!(" ({st}): {ctx}"));
    let bytes = response_body(resp)
        .await
        .map_err(|e| unk(e.category, format!(" ({st}): {e}")))?;
    let val: Value =
        serde_json::from_slice(&bytes).map_err(|e| fail(format!("parse error: {e}")))?;
    val["results"]
        .as_array()
        .cloned()
        .ok_or_else(|| fail("missing results array".into()))
}

fn record_items(s: &mut BulkSummary, chunk: &[String], results: Vec<Value>) {
    let mut pool: Vec<Option<Value>> = results.into_iter().map(Some).collect();
    for id in chunk {
        let found = pool.iter_mut().find_map(|slot| {
            let m = slot.as_ref().and_then(|v| v["mitigation_id"].as_str())?;
            same_mitigation_id(m, id).then(|| slot.take().unwrap())
        });
        let Some(mut item) = found else {
            s.unknown += 1;
            let m = "controller omitted this mitigation from the bulk response";
            s.results.push(local_item(id, "unknown", None, m));
            continue;
        };
        item["mitigation_id"] = json!(id);
        let fill = |v: &mut Value, d: &str| {
            if v["error"].as_str().is_none() {
                v["error"] = json!(d);
            }
        };
        match item["status"].as_str().unwrap_or("") {
            "withdrawn" => s.withdrawn += 1,
            "pending" => s.pending += 1,
            "not_saved" => {
                s.failed += 1;
                fill(&mut item, "not saved");
            }
            "unknown" => {
                s.unknown += 1;
                fill(&mut item, "withdrawal outcome unknown");
            }
            other => {
                s.unknown += 1;
                let msg = format!("unexpected status '{}'", human_text(other));
                item = local_item(id, "unknown", item["code"].as_str(), &msg);
            }
        }
        s.results.push(item);
    }
}

pub(super) async fn cmd_withdraw_bulk(
    client: &Client,
    ids: Vec<String>,
    reason: String,
    fmt: OutputFormat,
) -> Result<(), CliError> {
    if let Some(bad) = ids.iter().find(|id| uuid::Uuid::parse_str(id).is_err()) {
        let m = format!(
            "invalid mitigation ID '{}': expected a UUID",
            human_text(bad)
        );
        return Err(CliError::new(ExitCategory::Usage, m));
    }
    let (mut s, mut fatal) = (BulkSummary::default(), None);
    let chunks: Vec<&[String]> = ids.chunks(MAX_BULK_WITHDRAW).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        match send_chunk(client, chunk, &reason).await {
            Ok(results) => record_items(&mut s, chunk, results),
            Err((err, not_saved, code)) => {
                let st = if not_saved { "not_saved" } else { "unknown" };
                fail_chunks(
                    &mut s,
                    &chunks[idx..],
                    st,
                    code.as_deref(),
                    &err.to_string(),
                );
                if err.category == ExitCategory::Connection || (idx == 0 && not_saved) {
                    fatal = Some(err);
                }
                break;
            }
        }
    }

    print_bulk_summary(&s, fmt);
    if let Some(err) = fatal {
        return Err(err);
    }
    let (u, w, p, f, total) = (
        s.unknown,
        s.withdrawn,
        s.pending,
        s.failed,
        ids.len() as u32,
    );
    if u > 0 {
        let m = format!(
            "withdrawal outcome unknown for {u} mitigation(s) ({w} withdrawn, {p} pending, {f} failed); check pending withdrawals and audit"
        );
        Err(CliError::failure(m))
    } else if w == total {
        Ok(())
    } else if w > 0 {
        let parts = [(p, "pending"), (f, "failed"), (s.not_sent, "not sent")];
        let rest: Vec<_> = parts
            .into_iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, l)| format!("{n} {l}"))
            .collect();
        let m = format!(
            "withdrew {w} of {total} mitigation(s) ({})",
            rest.join(", ")
        );
        Err(CliError::new(ExitCategory::PartialSuccess, m))
    } else if p > 0 {
        let m = format!("withdrawal pending for {p} mitigation(s); saved and retrying");
        Err(CliError::failure(m))
    } else {
        let m = format!("all {f} mitigation withdrawal(s) were refused");
        Err(CliError::new(ExitCategory::BadRequest, m))
    }
}

fn print_bulk_summary(s: &BulkSummary, fmt: OutputFormat) {
    if matches!(fmt, OutputFormat::Json) {
        let mut out = json!({
            "withdrawn": s.withdrawn, "pending": s.pending,
            "failed": s.failed, "unknown": s.unknown, "results": s.results,
        });
        if s.not_sent > 0 {
            out["not_sent"] = json!(s.not_sent);
        }
        automation::pjson(&out);
        return;
    }
    for item in &s.results {
        let id = human_text(item["mitigation_id"].as_str().unwrap_or("?"));
        let err = human_text(item["error"].as_str().unwrap_or(""));
        let line = match item["status"].as_str().unwrap_or("") {
            "withdrawn" => format!("Withdrawn mitigation {id}"),
            "pending" => {
                let op = human_text(item["operation_id"].as_str().unwrap_or("unknown"));
                let ms = human_text(item["mitigation_status"].as_str().unwrap_or("active"));
                format!(
                    "Pending withdrawal for {id} (operation_id {op}, last known status: {ms}): saved; retrying"
                )
            }
            "not_saved" => {
                let c = item["code"]
                    .as_str()
                    .map_or_else(String::new, |c| format!(" [{}]", human_text(c)));
                format!("Failed {id}{c}: {err}")
            }
            "unknown" => format!("Unknown outcome for {id}: {err}"),
            _ => format!("Not sent {id}: {err}"),
        };
        println_redacted(&line);
    }
    let extra = if s.not_sent > 0 {
        format!(", {} not sent", s.not_sent)
    } else {
        String::new()
    };
    let (w, p, f, u) = (s.withdrawn, s.pending, s.failed, s.unknown);
    let sum = format!("Summary: {w} withdrawn, {p} pending, {f} failed, {u} unknown{extra}");
    println_redacted(&sum);
}
