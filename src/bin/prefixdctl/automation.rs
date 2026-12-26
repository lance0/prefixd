//! Pause, review and resume automatic mitigations at this controller's POP.

use super::{
    CliError, Client, ExitCategory, HttpFailure, OutputFormat, confirm_prompt, diagnostic,
    format_http_error, human_text, parse_reason, println_redacted, response_body,
};
use clap::Subcommand;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::io::IsTerminal as _;

const HINT: &str = "Read `prefixdctl automation status` before retrying.";

#[derive(Subcommand)]
pub(super) enum AutomationCommands {
    /// Show whether automatic mitigations are active or paused at this POP
    Status,
    /// Pause automatic mitigations at this POP (requires Admin role)
    Pause {
        #[arg(short, long, value_parser = parse_reason)]
        reason: String,
    },
    /// Review what a pause held back, then resume automatic mitigations (requires Admin role)
    Resume {
        #[arg(short, long, value_parser = parse_reason)]
        reason: Option<String>,
        /// Confirm resume after review without a terminal prompt
        #[arg(long)]
        yes: bool,
    },
}

pub(super) fn pjson(v: &Value) {
    println_redacted(&serde_json::to_string_pretty(v).unwrap());
}

fn fld(v: &Value, k: &str) -> String {
    human_text(v[k].as_str().unwrap_or("-"))
}

fn arr<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v[k].as_array().map_or(&[], Vec::as_slice)
}

fn rev(v: &Value) -> String {
    v["revision"]
        .as_i64()
        .map_or_else(String::new, |r| format!(" (revision {r})"))
}

pub(super) fn role_err(
    st: StatusCode,
    body: &Value,
    cred: Option<&str>,
    act: &str,
    role: &str,
) -> CliError {
    let fail = HttpFailure::new(st, body);
    let detail = body["error"].as_str().map(human_text);
    let msg = if st == StatusCode::FORBIDDEN && fail.auth_refusal() {
        let low = role.to_ascii_lowercase();
        let has = |d: &str| {
            low.split(" or ")
                .any(|r| d.to_ascii_lowercase().contains(r))
        };
        Some(match detail {
            Some(d) if has(&d) => d,
            Some(d) => format!("{d} ({role} role is required to {act})"),
            None => format!("permission denied: {role} role is required to {act}"),
        })
    } else {
        detail
    };
    format_http_error(fail, msg, cred)
}

pub(super) fn require_confirm(
    yes: bool,
    no_tty: &str,
    prompt: &str,
    canceled: &str,
) -> Result<(), CliError> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(CliError::new(ExitCategory::Usage, no_tty));
    }
    if !confirm_prompt(prompt)? {
        return Err(CliError::failure(canceled));
    }
    Ok(())
}

fn print_meta(v: &Value, drain: bool) {
    let w = if drain { 13 } else { 12 };
    let rows = [
        ("paused_at", "Paused at:"),
        ("paused_by", "Paused by:"),
        ("reason", "Reason:"),
    ];
    for (k, l) in rows {
        if let Some(s) = v[k].as_str() {
            println_redacted(&format!("{l:<w$}{}", human_text(s)));
        }
    }
    if drain && let Some(s) = v["local_drain"].as_str() {
        println_redacted(&format!("{:<w$}{}", "Local drain:", human_text(s)));
    }
}

fn counts(v: &Value) -> (u64, u64, u64, usize, usize) {
    (
        v["paused_events_total"].as_u64().unwrap_or(0),
        v["unprotected_attacks_total"].as_u64().unwrap_or(0),
        v["active_mitigations"].as_u64().unwrap_or(0),
        arr(v, "expiring_soon").len(),
        arr(v, "deferred_unbans").len(),
    )
}

fn print_review(v: &Value) {
    println_redacted(&format!("Automation: {}{}", fld(v, "state"), rev(v)));
    print_meta(v, false);
    let (held, lost_n, active, exp, def) = counts(v);
    let events = arr(v, "paused_events");
    println_redacted(&format!("Held events:         {held}"));
    for e in events.iter().take(10) {
        let (id, ip) = (fld(e, "event_id"), fld(e, "victim_ip"));
        let (vec, src) = (fld(e, "vector"), fld(e, "source"));
        println_redacted(&format!("  event {id}  {ip}  {vec}  ({src})"));
    }
    if held > events.len().min(10) as u64 {
        let more = held - events.len().min(10) as u64;
        println_redacted(&format!("  ... and {more} more held event(s)"));
    }
    println_redacted(&format!(
        "Active mitigations:  {active}\nExpiring within 15m: {exp}"
    ));
    for r in arr(v, "expiring_soon").iter().take(10) {
        let (id, ip) = (fld(r, "mitigation_id"), fld(r, "victim_ip"));
        println_redacted(&format!("  {id}  {ip}  expires {}", fld(r, "expires_at")));
    }
    println_redacted(&format!(
        "Deferred unbans:     {def}\nUnprotected attacks: {lost_n}"
    ));
    for a in arr(v, "unprotected_attacks").iter().take(10) {
        let (ip, vec, act) = (fld(a, "victim_ip"), fld(a, "vector"), fld(a, "action_type"));
        let (end, id) = (fld(a, "rule_ended_at"), fld(a, "mitigation_id"));
        println_redacted(&format!("  {ip}  {vec}  {act}  (ended {end}, rule {id})"));
    }
    if let Some(n) = v["notice"].as_str().filter(|s| !s.is_empty()) {
        println_redacted(&format!("Notice: {}", human_text(n)));
    }
}

async fn get_json(
    client: &Client,
    path: &str,
    act: &str,
    fmt: Option<OutputFormat>,
) -> Result<Value, CliError> {
    let req = client.request(reqwest::Method::GET, path);
    let resp = req.send().await.map_err(|e| client.request_failed(e))?;
    let st = resp.status();
    if !st.is_success() {
        let b = resp.json::<Value>().await.unwrap_or_default();
        if st == StatusCode::SERVICE_UNAVAILABLE && b["state"] == "unknown" {
            if matches!(fmt, Some(OutputFormat::Json)) {
                pjson(&b);
            }
            let code = human_text(b["code"].as_str().unwrap_or("automation_state_unavailable"));
            let m = format!("503 Service Unavailable: automation state is unknown ({code})");
            return Err(CliError::failure(m));
        }
        return Err(role_err(st, &b, client.credential(), act, "Viewer"));
    }
    let bytes = response_body(resp).await?;
    serde_json::from_slice(&bytes).map_err(|e| CliError::failure(format!("parse error: {e}")))
}

async fn fetch_review(client: &Client) -> Result<Value, CliError> {
    let v = get_json(client, "/v1/automation/review", "read review", None).await?;
    let ok = v["state"].is_string()
        && v["paused_events_total"].is_u64()
        && v["unprotected_attacks_total"].is_u64();
    ok.then_some(v)
        .ok_or_else(|| CliError::failure("unexpected automation review response"))
}

async fn send_mutation(
    client: &Client,
    path: &str,
    body: &Value,
    act: &str,
    want: &str,
) -> Result<Value, CliError> {
    let unk = |cat, ctx| {
        CliError::new(
            cat,
            format!("automation {act} outcome unknown{ctx}. {HINT}"),
        )
    };
    let resp = client.post_response(path, body).await.map_err(|e| {
        if e.category == ExitCategory::Connection {
            unk(e.category, format!(": {e}"))
        } else {
            e
        }
    })?;
    let st = resp.status();
    if !st.is_success() {
        let b = resp.json::<Value>().await.unwrap_or_default();
        if matches!(st.as_u16(), 400 | 401 | 403 | 404 | 422) {
            let a = format!("{act} automation");
            return Err(role_err(st, &b, client.credential(), &a, "Admin"));
        }
        let d = b["error"].as_str().map(human_text);
        let d = d.as_deref().unwrap_or("the change was not confirmed");
        return Err(CliError::failure(format!("{st}: {d}. {HINT}")));
    }
    let bytes = response_body(resp)
        .await
        .map_err(|e| unk(e.category, format!(" ({st}): {e}")))?;
    let raw: Value = serde_json::from_slice(&bytes)
        .map_err(|e| unk(ExitCategory::Failure, format!(" ({st}): parse error: {e}")))?;
    if raw["state"] == want && raw["durable"] == true && raw["changed"].is_boolean() {
        return Ok(raw);
    }
    let m = format!("automation {act} was not confirmed ({st}). {HINT}");
    Err(CliError::failure(m))
}

async fn cmd_pause(client: &Client, reason: String, fmt: OutputFormat) -> Result<(), CliError> {
    let body = json!({ "reason": reason });
    let raw = send_mutation(client, "/v1/automation/pause", &body, "pause", "paused").await?;
    if matches!(fmt, OutputFormat::Json) {
        pjson(&raw);
    } else {
        let r = rev(&raw);
        let msg = if raw["changed"] == true {
            format!("Automation paused{r}.")
        } else {
            format!("Automation was already paused{r}; your reason was not saved.")
        };
        println_redacted(&msg);
        print_meta(&raw, true);
    }
    if raw["local_drain"] != "finished" {
        let m =
            "automation is paused durably, but local drain is unknown; check active mitigations";
        return Err(CliError::new(ExitCategory::PartialSuccess, m));
    }
    Ok(())
}

fn emit_active(review: &Value, updated: Option<&Value>, is_json: bool) {
    if is_json {
        let mut body = json!({ "review": review, "changed": false });
        if let Some(u) = updated {
            body["updated_review"] = u.clone();
        }
        pjson(&body);
    } else {
        let r = rev(updated.unwrap_or(review));
        println_redacted(&format!("Automation is already active{r}."));
    }
}

async fn cmd_resume(
    client: &Client,
    reason: Option<String>,
    yes: bool,
    fmt: OutputFormat,
) -> Result<(), CliError> {
    let is_json = matches!(fmt, OutputFormat::Json);
    let review = fetch_review(client).await?;
    if review["state"] == "active" {
        emit_active(&review, None, is_json);
        return Ok(());
    }
    if review["state"] != "paused" || review["revision"].as_i64().is_none() {
        let m = format!(
            "automation state is unknown ({}); refusing to resume",
            fld(&review, "state")
        );
        return Err(CliError::failure(m));
    }
    if !is_json {
        print_review(&review);
    } else if !yes && !std::io::stdin().is_terminal() {
        pjson(&json!({ "review": review }));
    }
    require_confirm(
        yes,
        "confirmation required without a terminal; pass --yes",
        "Resume automatic mitigations? [y/N]: ",
        "resume canceled; automation stays paused",
    )?;

    // Re-read review right before POST: check it is still the same pause (state and revision).
    let fresh = fetch_review(client).await?;
    if fresh["state"] == "active" {
        emit_active(&review, Some(&fresh), is_json);
        return Ok(());
    }
    if fresh["state"] != "paused" || fresh["revision"] != review["revision"] {
        if is_json {
            pjson(&json!({ "review": review, "updated_review": fresh }));
        }
        let (st, r1, r2) = (
            fld(&fresh, "state"),
            &review["revision"],
            &fresh["revision"],
        );
        let m = format!(
            "automation pause changed before resume (state={st}, revision {r1} -> {r2}); review again"
        );
        return Err(CliError::failure(m));
    }
    let (h, u, a, e, d) = counts(&fresh);
    if (h, u, a, e, d) != counts(&review) {
        let line = format!(
            "Updated since review: {h} held events, {u} unprotected attacks, {a} active ({e} expiring soon, {d} deferred unbans)."
        );
        if is_json {
            let _ = diagnostic(&line);
        } else {
            println_redacted(&line);
        }
    }

    let body = reason.map_or_else(|| json!({}), |r| json!({ "reason": r }));
    let res = send_mutation(client, "/v1/automation/resume", &body, "resume", "active").await?;
    if is_json {
        pjson(&json!({ "review": fresh, "result": res }));
    } else {
        let v = if res["changed"] == true {
            "resumed"
        } else {
            "was already active"
        };
        println_redacted(&format!("Automation {v}{}.", rev(&res)));
    }
    Ok(())
}

pub(super) async fn run(
    client: &Client,
    cmd: AutomationCommands,
    fmt: OutputFormat,
) -> Result<(), CliError> {
    match cmd {
        AutomationCommands::Status => {
            let raw = get_json(client, "/v1/automation", "read status", Some(fmt)).await?;
            let st = raw["state"].as_str().unwrap_or("unknown");
            if !matches!(st, "active" | "paused") {
                let s = human_text(st);
                return Err(CliError::failure(format!(
                    "automation state is unknown ({s})"
                )));
            }
            if matches!(fmt, OutputFormat::Json) {
                pjson(&raw);
            } else {
                println_redacted(&format!("Automation: {}{}", fld(&raw, "state"), rev(&raw)));
                print_meta(&raw, false);
            }
            Ok(())
        }
        AutomationCommands::Pause { reason } => cmd_pause(client, reason, fmt).await,
        AutomationCommands::Resume { reason, yes } => cmd_resume(client, reason, yes, fmt).await,
    }
}
