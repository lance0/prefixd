//! Paged listings: events, audit entries, signal groups and mitigations.

use super::{
    CliError, Client, DRY_RUN_NOTE, ExitCategory, INTENT_NOTE, MitigationResponse, OutputFormat,
    diagnostic, human_text, live_intent_marker, response_error,
};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::time::Duration;

const DEFAULT_LIMIT: u32 = 50;
/// The controller's largest page, so a long history takes the fewest requests.
const ALL_PAGE_LIMIT: u32 = 1000;
/// Per page, body included: a 1000-row page takes seconds even on a busy
/// controller, so two minutes without a full answer means it is stuck.
const PAGE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(clap::Args)]
pub(super) struct PageArgs {
    /// Max results (default 50); with --all, rows per request (default 1000).
    /// The controller caps a page at 1000 rows
    #[arg(short, long)]
    limit: Option<u32>,

    /// Continue from a next_cursor value; an empty value starts at the first page
    #[arg(long)]
    cursor: Option<String>,

    /// Read every page, from --cursor when given
    #[arg(long)]
    all: bool,
}

impl PageArgs {
    pub(super) fn requested(&self) -> bool {
        self.cursor.is_some() || self.all
    }
}

#[derive(clap::Args)]
pub(super) struct RangeArgs {
    /// Inclusive RFC 3339 start, such as 2026-12-21T00:00:00Z
    #[arg(long)]
    start: Option<String>,

    /// Exclusive RFC 3339 end
    #[arg(long)]
    end: Option<String>,
}

#[derive(Subcommand)]
pub(super) enum EventCommands {
    /// List detector events, newest first
    List {
        /// Filter by exact source
        #[arg(short, long)]
        source: Option<String>,

        /// Filter by exact vector
        #[arg(short, long)]
        vector: Option<String>,

        /// Filter by outcome (comma-separated), such as mitigated,safelisted
        #[arg(long)]
        outcome: Option<String>,

        /// Only bans that list this rule (UUID)
        #[arg(long)]
        mitigation_id: Option<String>,

        /// Find part of an IP address or event ID
        #[arg(long)]
        search: Option<String>,

        #[command(flatten)]
        range: RangeArgs,

        #[command(flatten)]
        page: PageArgs,
    },

    /// Show one event and the rules of its attack
    Show {
        /// Event ID
        id: uuid::Uuid,
    },

    /// Test one sample ban against the loaded playbooks or a draft (operator role
    /// or above). Policy and current checks only; nothing is saved or sent to a router
    Preview {
        /// Request JSON with `event` and `policy`, or - for stdin
        #[arg(long)]
        file: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
pub(super) enum AuditCommands {
    /// List audit entries, newest first (operator role or above)
    List {
        /// Exact action name
        #[arg(long)]
        action: Option<String>,

        /// system, detector or operator
        #[arg(long)]
        actor_type: Option<String>,

        /// Exact actor identifier
        #[arg(long)]
        actor_id: Option<String>,

        /// Recorded operation UUID
        #[arg(long)]
        operation_id: Option<String>,

        /// Exact address or network in the entry or on its targeted mitigation
        #[arg(long)]
        victim_ip: Option<String>,

        /// Address or network, or a literal substring of audit ID, action, actor or target
        #[arg(long)]
        search: Option<String>,

        /// Filter by exact target type, such as mitigation
        #[arg(long)]
        target_type: Option<String>,

        /// Filter by exact target ID, such as a mitigation ID
        #[arg(long)]
        target_id: Option<String>,

        #[command(flatten)]
        range: RangeArgs,

        #[command(flatten)]
        page: PageArgs,
    },
}

#[derive(Subcommand)]
pub(super) enum SignalGroupCommands {
    /// List signal groups, newest first
    List {
        /// Filter by status (open, resolved or expired)
        #[arg(short, long)]
        status: Option<String>,

        /// Filter by vector
        #[arg(short, long)]
        vector: Option<String>,

        #[command(flatten)]
        range: RangeArgs,

        #[command(flatten)]
        page: PageArgs,
    },

    /// Show a signal group with its contributing events
    Show {
        /// Signal group ID
        id: uuid::Uuid,
    },
}

pub(super) struct Page<T> {
    pub(super) rows: Vec<T>,
    count: usize,
    paging: Paging,
}

enum Paging {
    FirstPage {
        has_more: bool,
    },
    Cursor {
        next_cursor: Option<String>,
        has_more: bool,
    },
}

macro_rules! page_parser {
    ($parse:ident, $rows:ident, $row:ty) => {
        /// Read a page by this endpoint's own row key. Every field is required,
        /// though `next_cursor` may be null.
        pub(super) fn $parse(body: &[u8]) -> serde_json::Result<Page<$row>> {
            #[derive(Deserialize)]
            struct Body {
                $rows: Vec<$row>,
                count: usize,
                #[serde(deserialize_with = "Option::deserialize")]
                next_cursor: Option<String>,
                has_more: bool,
            }
            let body: Body = serde_json::from_slice(body)?;
            Ok(Page {
                rows: body.$rows,
                count: body.count,
                paging: Paging::Cursor {
                    next_cursor: body.next_cursor,
                    has_more: body.has_more,
                },
            })
        }
    };
}

page_parser!(parse_events, events, Value);
page_parser!(parse_audit, entries, Value);
page_parser!(parse_signal_groups, groups, Value);
page_parser!(parse_mitigations, mitigations, MitigationResponse);

#[path = "router_check.rs"]
pub(super) mod router_check;

/// A plain listing can warn about truncation without requiring a usable cursor.
/// Older controllers omit the flag; a zero limit can leave no row to resume from.
pub(super) fn parse_unpaged_mitigations(
    body: &[u8],
) -> serde_json::Result<Page<MitigationResponse>> {
    #[derive(Deserialize)]
    struct Body {
        mitigations: Vec<MitigationResponse>,
        count: usize,
        // Only an explicit true warrants a notice. A field the old parser
        // ignored must not introduce a new failure for a plain listing.
        #[serde(default)]
        has_more: Value,
    }
    let body: Body = serde_json::from_slice(body)?;
    Ok(Page {
        rows: body.mitigations,
        count: body.count,
        paging: Paging::FirstPage {
            has_more: body.has_more == Value::Bool(true),
        },
    })
}

impl<T> Page<T> {
    /// Only cursor-aware listings can continue. Refuse contradictory pages
    /// before printing them because they may be missing rows.
    pub(super) fn next(&self) -> Result<Option<&str>, CliError> {
        let Paging::Cursor {
            has_more,
            next_cursor,
        } = &self.paging
        else {
            return Ok(None);
        };
        if self.count != self.rows.len() {
            return Err(format!(
                "the controller sent {} rows but counted {}",
                self.rows.len(),
                self.count
            )
            .into());
        }
        match (*has_more, next_cursor.as_deref()) {
            (false, None) => Ok(None),
            (true, Some(_)) if self.rows.is_empty() => {
                Err("the controller sent an empty page but says more rows exist".into())
            }
            (true, Some(next)) if !next.is_empty() => Ok(Some(next)),
            _ => Err("the controller did not say clearly whether more rows exist".into()),
        }
    }
}

/// How one endpoint is read and shown. `header` and `row` make up its table.
pub(super) struct Listing<T> {
    pub path: &'static str,
    pub noun: &'static str,
    pub header: String,
    pub row: fn(&T) -> String,
    /// Live-intent note to explain under the table.
    pub note: fn(&T) -> Option<&'static str>,
    pub parse: fn(&[u8]) -> serde_json::Result<Page<T>>,
    /// Refuse `--limit 0`, which has no last row to continue from.
    pub refuse_zero: bool,
}

/// Write to stdout. `false` means the reader closed the pipe, as `head` does.
pub(super) fn emit(text: &str) -> Result<bool, CliError> {
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(false),
        Err(error) => Err(CliError::failure(format!("cannot write output: {error}"))),
    }
}

/// End output that stops early. The JSON array stays open, so a parser
/// rejects it even when a script ignores the exit code.
fn incomplete(
    format: OutputFormat,
    rows: usize,
    error: CliError,
    resume: Option<&str>,
) -> CliError {
    if matches!(format, OutputFormat::Json) {
        let _ = emit("\n");
    }
    let resume = resume.map_or_else(String::new, |cursor| {
        format!("; to continue, use --cursor {}", human_text(cursor))
    });
    CliError::new(
        error.category,
        format!("output is incomplete after {rows} rows: {error}{resume}"),
    )
}

async fn fetch<T>(
    client: &Client,
    path: &str,
    parse: fn(&[u8]) -> serde_json::Result<Page<T>>,
) -> Result<Page<T>, CliError> {
    let redirects = client.redirect_count();
    let failed = |error: reqwest::Error| {
        if error.is_timeout() {
            CliError::new(
                ExitCategory::Connection,
                format!(
                    "request failed: no complete answer within {} seconds",
                    PAGE_TIMEOUT.as_secs()
                ),
            )
        } else {
            client.request_failed(error, redirects)
        }
    };
    let response = client
        .request(reqwest::Method::GET, path)
        .timeout(PAGE_TIMEOUT)
        .send()
        .await
        .map_err(failed)?;
    if !response.status().is_success() {
        return Err(response_error(response, client.credential()).await);
    }
    let body = response.bytes().await.map_err(failed)?;
    parse(&body).map_err(|error| CliError::failure(format!("parse error: {error}")))
}

/// Print one page, or with `--all` every page as it arrives.
pub(super) async fn list<T: Serialize>(
    client: &Client,
    listing: Listing<T>,
    filters: &[(&str, Option<String>)],
    page: PageArgs,
    format: OutputFormat,
) -> Result<(), CliError> {
    if page.limit == Some(0) && listing.refuse_zero {
        return Err("--limit must be at least 1".into());
    }
    let limit = page.limit.unwrap_or(if page.all {
        ALL_PAGE_LIMIT
    } else {
        DEFAULT_LIMIT
    });
    let mut query = format!("{}?limit={limit}", listing.path);
    for (name, value) in filters {
        if let Some(value) = value {
            let _ = write!(query, "&{name}={}", urlencoding::encode(value));
        }
    }

    let mut cursor = page.cursor.filter(|cursor| !cursor.is_empty());
    let mut seen: HashSet<String> = cursor.iter().cloned().collect();
    let mut started = false;
    let mut rows = 0;
    let mut count = 0;
    let mut notes = BTreeSet::new();

    let next = loop {
        let path = match &cursor {
            Some(cursor) => format!("{query}&cursor={}", urlencoding::encode(cursor)),
            None => query.clone(),
        };
        // Nothing of a page is printed until it is known to be sound.
        let checked = fetch(client, &path, listing.parse)
            .await
            .and_then(|received| {
                let next = received.next()?.map(str::to_owned);
                match &next {
                    Some(next) if !seen.insert(next.clone()) => {
                        Err("the controller repeated a cursor".into())
                    }
                    _ => Ok((received, next)),
                }
            });
        let (received, next) = match checked {
            Ok(checked) => checked,
            Err(error) if started => {
                return Err(incomplete(format, rows, error, cursor.as_deref()));
            }
            Err(error) => return Err(error),
        };

        let mut text = String::new();
        if !started && matches!(format, OutputFormat::Json) {
            text.push('[');
        }
        started = true;
        for row in &received.rows {
            match format {
                OutputFormat::Json => {
                    // Strings escape newlines, so this only indents the layout.
                    let json = serde_json::to_string_pretty(row)
                        .map_err(|error| CliError::failure(error.to_string()))?
                        .replace('\n', "\n  ");
                    let separator = if rows == 0 { "" } else { "," };
                    let _ = write!(text, "{separator}\n  {json}");
                }
                OutputFormat::Table => {
                    if rows == 0 {
                        let _ = writeln!(text, "{}\n{}", listing.header, "-".repeat(120));
                    }
                    let _ = writeln!(text, "{}", (listing.row)(row));
                    notes.extend((listing.note)(row));
                }
            }
            rows += 1;
        }
        count += received.count;
        if !emit(&text)? {
            return Ok(());
        }

        if matches!(received.paging, Paging::FirstPage { has_more: true }) {
            // Advisory only: unlike a requested cursor, this must not change exit status.
            let _ = diagnostic("More mitigations exist. Use --all to list every matching row.");
        }
        if next.is_none() || !page.all {
            break next;
        }
        cursor = next;
    };

    let mut text = String::new();
    match format {
        OutputFormat::Json => text.push_str(if rows == 0 { "]\n" } else { "\n]\n" }),
        OutputFormat::Table if rows == 0 => {
            let _ = writeln!(text, "No {} found.", listing.noun);
        }
        OutputFormat::Table => {
            if !notes.is_empty() {
                text.push('\n');
            }
            for note in [INTENT_NOTE, DRY_RUN_NOTE] {
                if notes.contains(note) {
                    let _ = writeln!(text, "{} {note}", live_intent_marker(Some(note)));
                }
            }
            let _ = writeln!(text, "\nCount: {count}");
        }
    }
    if emit(&text)?
        && let Some(next) = next
    {
        // Without the cursor this page would look like the last one.
        diagnostic(&format!("next_cursor: {}", human_text(&next))).map_err(|error| {
            CliError::failure(format!("cannot write next_cursor to stderr: {error}"))
        })?;
    }
    Ok(())
}

/// A field as terminal-safe text; `-` when it is absent, null or empty.
pub(super) fn cell(row: &Value, field: &str) -> String {
    match &row[field] {
        Value::Null => "-".into(),
        Value::String(text) if text.is_empty() => "-".into(),
        Value::String(text) => human_text(text),
        other => human_text(&other.to_string()),
    }
}

/// An RFC 3339 field to the second.
fn time_cell(row: &Value, field: &str) -> String {
    cell(row, field).chars().take(19).collect()
}

/// The reason, or which rules an unban kept.
fn event_reason(event: &Value) -> String {
    match event["kept_mitigation_ids"].as_array() {
        Some(kept) if !kept.is_empty() => {
            let ids: Vec<_> = kept.iter().filter_map(Value::as_str).collect();
            let kept = format!("kept {}", human_text(&ids.join(", ")));
            match cell(event, "outcome_reason") {
                reason if reason == "-" => kept,
                reason => format!("{reason}; {kept}"),
            }
        }
        _ => cell(event, "outcome_reason"),
    }
}

fn event_row(event: &Value) -> String {
    format!(
        "{:<36}  {:<19}  {:<15}  {:<18}  {:<18}  {:<6}  {:<22}  {}",
        cell(event, "event_id"),
        time_cell(event, "ingested_at"),
        cell(event, "source"),
        cell(event, "victim_ip"),
        cell(event, "vector"),
        cell(event, "action"),
        cell(event, "outcome"),
        event_reason(event),
    )
}

fn audit_row(entry: &Value) -> String {
    let actor = match cell(entry, "actor_id") {
        id if id == "-" => cell(entry, "actor_type"),
        id => id,
    };
    format!(
        "{:<19}  {:<20}  {:<24}  {:<12}  {:<36}  {}",
        time_cell(entry, "timestamp"),
        actor,
        cell(entry, "action"),
        cell(entry, "target_type"),
        cell(entry, "target_id"),
        cell(&entry["details"], "reason"),
    )
}

fn signal_group_row(group: &Value) -> String {
    format!(
        "{:<36}  {:<19}  {:<8}  {:<18}  {:<18}  {:<7}  {:<10}  {}",
        cell(group, "group_id"),
        time_cell(group, "created_at"),
        cell(group, "status"),
        cell(group, "victim_ip"),
        cell(group, "vector"),
        cell(group, "source_count"),
        cell(group, "derived_confidence"),
        yes_no(group, "corroboration_met"),
    )
}

fn yes_no(row: &Value, field: &str) -> &'static str {
    match row[field].as_bool() {
        Some(true) => "yes",
        Some(false) => "no",
        None => "-",
    }
}

pub(super) async fn cmd_events(
    client: &Client,
    command: EventCommands,
    format: OutputFormat,
) -> Result<(), CliError> {
    let (source, vector, outcome, mitigation_id, search, range, page) = match command {
        EventCommands::List {
            source,
            vector,
            outcome,
            mitigation_id,
            search,
            range,
            page,
        } => (source, vector, outcome, mitigation_id, search, range, page),
        EventCommands::Show { id } => return show_event(client, id, format).await,
        EventCommands::Preview { file } => {
            return super::event_preview::run(client, &file, format).await;
        }
    };
    let listing = Listing {
        path: "/v1/events",
        noun: "events",
        header: format!(
            "{:<36}  {:<19}  {:<15}  {:<18}  {:<18}  {:<6}  {:<22}  REASON",
            "ID", "INGESTED", "SOURCE", "VICTIM_IP", "VECTOR", "ACTION", "OUTCOME"
        ),
        row: event_row,
        note: |_| None,
        parse: parse_events,
        refuse_zero: true,
    };
    let filters = [
        ("source", source),
        ("vector", vector),
        ("outcome", outcome),
        ("mitigation_id", mitigation_id),
        ("q", search),
        ("start", range.start),
        ("end", range.end),
    ];
    list(client, listing, &filters, page, format).await
}

async fn show_event(client: &Client, id: uuid::Uuid, format: OutputFormat) -> Result<(), CliError> {
    let event: Value = client.get(&format!("/v1/events/{id}")).await?;
    let text = event_output(&event, format)?;
    emit(&text).map(|_| ())
}

/// The controller's event object is the contract; JSON keeps every API field.
fn event_output(event: &Value, format: OutputFormat) -> Result<String, CliError> {
    if event["event_id"].as_str().is_none() {
        return Err("parse error: the response is not an event".into());
    }
    Ok(match format {
        OutputFormat::Json => {
            let mut text = serde_json::to_string_pretty(event)
                .map_err(|error| CliError::failure(error.to_string()))?;
            text.push('\n');
            text
        }
        OutputFormat::Table => event_detail_text(event),
    })
}

fn id_list(row: &Value, field: &str) -> String {
    let ids: Vec<_> = row[field]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(human_text)
        .collect();
    if ids.is_empty() {
        "-".into()
    } else {
        ids.join(", ")
    }
}

/// One event and the attack it opened. Each live rule shows its expiry, the
/// stop renewal holds it to, and why renewal is blocked when it is.
fn event_detail_text(event: &Value) -> String {
    let mut text = String::new();
    let outcome = match cell(event, "outcome") {
        outcome if event["outcome"] == "dry_run" => format!("{outcome} ({DRY_RUN_NOTE})"),
        outcome => outcome,
    };
    let mut fields = vec![
        ("Event ID:", cell(event, "event_id")),
        ("External ID:", cell(event, "external_event_id")),
        ("Source:", cell(event, "source")),
        ("Victim IP:", cell(event, "victim_ip")),
        ("Vector:", cell(event, "vector")),
        ("Protocol:", cell(event, "protocol")),
        ("Action:", cell(event, "action")),
        ("Event time:", cell(event, "event_timestamp")),
        ("Ingested:", cell(event, "ingested_at")),
        ("Confidence:", cell(event, "confidence")),
        ("Bps:", cell(event, "bps")),
        ("Pps:", cell(event, "pps")),
        ("Destination ports:", cell(event, "top_dst_ports_json")),
    ];
    if !event["top_src_ports_json"].is_null() {
        fields.push(("Source ports:", cell(event, "top_src_ports_json")));
    }
    fields.push(("Outcome:", outcome));
    fields.push(("Reason:", cell(event, "outcome_reason")));
    fields.push(("Mitigation IDs:", id_list(event, "outcome_mitigation_ids")));
    if event["kept_mitigation_ids"]
        .as_array()
        .is_some_and(|ids| !ids.is_empty())
    {
        fields.push(("Kept IDs:", id_list(event, "kept_mitigation_ids")));
    }
    for (label, value) in fields {
        let _ = writeln!(text, "{label:<19}{value}");
    }

    let attack = &event["attack"];
    if !attack.is_object() {
        let _ = writeln!(text, "\n{:<19}-", "Attack:");
        return text;
    }
    let state = cell(attack, "state");
    let summary = match cell(attack, "coverage") {
        coverage if coverage == "-" => state,
        coverage => format!("{state}, coverage {coverage}"),
    };
    let _ = writeln!(text, "\n{:<19}{summary}", "Attack:");
    let _ = writeln!(text, "{:<19}{}", "Rules live:", cell(attack, "rules_live"));
    let _ = writeln!(
        text,
        "{:<19}{}",
        "Rules refused:",
        cell(attack, "rules_refused")
    );
    if !attack["rule_expires_at"].is_null() {
        let _ = writeln!(
            text,
            "{:<19}{}",
            "Next rule ends:",
            cell(attack, "rule_expires_at")
        );
    }
    let _ = writeln!(text, "{:<19}{}", "Closes at:", cell(attack, "closes_at"));
    if !attack["ended_at"].is_null() {
        let ended = match cell(attack, "ended_by") {
            by if by == "-" => cell(attack, "ended_at"),
            by => format!("{} by {by}", cell(attack, "ended_at")),
        };
        let _ = writeln!(text, "{:<19}{ended}", "Ended:");
    }
    match attack["rules"].as_array() {
        Some(rules) if !rules.is_empty() => {
            let _ = writeln!(text, "\nLive rules:");
            let _ = writeln!(
                text,
                "{:<36}  {:<10}  {:<30}  {:<30}  RENEWAL_BLOCKED_REASON",
                "MITIGATION_ID", "ACTION", "EXPIRES_AT", "AUTOMATIC_STOP_AT"
            );
            let _ = writeln!(text, "{}", "-".repeat(120));
            for rule in rules {
                let _ = writeln!(
                    text,
                    "{:<36}  {:<10}  {:<30}  {:<30}  {}",
                    cell(rule, "mitigation_id"),
                    cell(rule, "action_type"),
                    cell(rule, "expires_at"),
                    cell(rule, "automatic_stop_at"),
                    cell(rule, "renewal_blocked_reason"),
                );
            }
            if let Some(total) = attack["rules_live"].as_u64()
                && total > rules.len() as u64
            {
                let _ = writeln!(text, "Showing {} of {total} live rules.", rules.len());
            }
            let _ = writeln!(
                text,
                "Rules are controller intent, not proof of router enforcement."
            );
        }
        Some(_) => {
            let _ = writeln!(text, "\nLive rules: none");
        }
        None => {}
    }
    text
}

pub(super) async fn cmd_audit(
    client: &Client,
    command: AuditCommands,
    format: OutputFormat,
) -> Result<(), CliError> {
    let AuditCommands::List {
        action,
        actor_type,
        actor_id,
        operation_id,
        victim_ip,
        search,
        target_type,
        target_id,
        range,
        page,
    } = command;
    let listing = Listing {
        path: "/v1/audit",
        noun: "audit entries",
        header: format!(
            "{:<19}  {:<20}  {:<24}  {:<12}  {:<36}  REASON",
            "TIME", "ACTOR", "ACTION", "TARGET_TYPE", "TARGET_ID"
        ),
        row: audit_row,
        note: |_| None,
        parse: parse_audit,
        refuse_zero: true,
    };
    let filters = [
        ("action", action),
        ("actor_type", actor_type),
        ("actor_id", actor_id),
        ("operation_id", operation_id),
        ("victim_ip", victim_ip),
        ("q", search),
        ("target_type", target_type),
        ("target_id", target_id),
        ("start", range.start),
        ("end", range.end),
    ];
    list(client, listing, &filters, page, format).await
}

pub(super) async fn cmd_signal_groups(
    client: &Client,
    command: SignalGroupCommands,
    format: OutputFormat,
) -> Result<(), CliError> {
    let (status, vector, range, page) = match command {
        SignalGroupCommands::List {
            status,
            vector,
            range,
            page,
        } => (status, vector, range, page),
        SignalGroupCommands::Show { id } => return show_signal_group(client, id, format).await,
    };
    let listing = Listing {
        path: "/v1/signal-groups",
        noun: "signal groups",
        header: format!(
            "{:<36}  {:<19}  {:<8}  {:<18}  {:<18}  {:<7}  {:<10}  CORROBORATED",
            "ID", "CREATED", "STATUS", "VICTIM_IP", "VECTOR", "SOURCES", "CONFIDENCE"
        ),
        row: signal_group_row,
        note: |_| None,
        parse: parse_signal_groups,
        refuse_zero: true,
    };
    let filters = [
        ("status", status),
        ("vector", vector),
        ("start", range.start),
        ("end", range.end),
    ];
    list(client, listing, &filters, page, format).await
}

async fn show_signal_group(
    client: &Client,
    id: uuid::Uuid,
    format: OutputFormat,
) -> Result<(), CliError> {
    let group: Value = client.get(&format!("/v1/signal-groups/{id}")).await?;
    let Some(events) = group["events"].as_array() else {
        return Err("parse error: the response is not a signal group".into());
    };
    let mut text = String::new();
    if matches!(format, OutputFormat::Json) {
        text = serde_json::to_string_pretty(&group).map_err(|error| error.to_string())?;
        text.push('\n');
    } else {
        for (label, value) in [
            ("Signal group ID:", cell(&group, "group_id")),
            ("Status:", cell(&group, "status")),
            ("Victim IP:", cell(&group, "victim_ip")),
            ("Vector:", cell(&group, "vector")),
            ("Confidence:", cell(&group, "derived_confidence")),
            ("Sources:", cell(&group, "source_count")),
            ("Corroborated:", yes_no(&group, "corroboration_met").into()),
            ("Playbook:", cell(&group, "playbook_name")),
            ("Mitigation ID:", cell(&group, "mitigation_id")),
            ("Created:", cell(&group, "created_at")),
            ("Window ends:", cell(&group, "window_expires_at")),
        ] {
            let _ = writeln!(text, "{label:<17}{value}");
        }
        let _ = writeln!(
            text,
            "\n{:<36}  {:<19}  {:<15}  {:<13}  {:<10}  WEIGHT\n{}",
            "EVENT_ID",
            "INGESTED",
            "SOURCE",
            "ROLE",
            "CONFIDENCE",
            "-".repeat(120)
        );
        for event in events {
            let role = match event["is_corroborating"].as_bool() {
                Some(true) => "corroborating",
                Some(false) => "primary",
                None => "-",
            };
            let _ = writeln!(
                text,
                "{:<36}  {:<19}  {:<15}  {role:<13}  {:<10}  {}",
                cell(event, "event_id"),
                time_cell(event, "ingested_at"),
                cell(event, "source"),
                cell(event, "confidence"),
                cell(event, "source_weight"),
            );
        }
    }
    emit(&text).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Uri};
    use std::sync::Arc;
    use tokio::sync::Notify;

    fn event_detail_event() -> Value {
        serde_json::json!({
            "event_id": "550e8400-e29b-41d4-a716-446655440000",
            "external_event_id": "fm-evt-1234",
            "source": "fastnetmon",
            "event_timestamp": "2026-01-18T10:29:58Z",
            "ingested_at": "2026-01-18T10:30:00Z",
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood",
            "protocol": 17,
            "bps": 1200000000,
            "pps": 800000,
            "top_dst_ports_json": "[53,123]",
            "confidence": 0.95,
            "action": "ban",
            "outcome": "mitigated",
            "outcome_reason": null,
            "outcome_mitigation_ids": ["660e8400-e29b-41d4-a716-446655440001"],
            "attack": {
                "state": "open",
                "coverage": "some",
                "rules_refused": 1,
                "rules_live": 3,
                "rule_expires_at": "2026-01-18T10:32:00Z",
                "rules": [
                    {
                        "mitigation_id": "660e8400-e29b-41d4-a716-446655440001",
                        "action_type": "blackhole",
                        "expires_at": "2026-01-18T10:32:00Z",
                        "automatic_stop_at": "2026-01-18T10:32:00Z",
                        "renewal_blocked_reason": "blackhole"
                    },
                    {
                        "mitigation_id": "660e8400-e29b-41d4-a716-446655440002",
                        "action_type": "police",
                        "expires_at": "2026-01-18T10:35:00Z",
                        "automatic_stop_at": "2026-01-18T16:30:00Z"
                    }
                ],
                "closes_at": "2026-01-18T16:30:00Z"
            }
        })
    }

    #[test]
    fn event_detail_shows_each_rule_stop_and_renewal_reason() {
        let text = event_detail_text(&event_detail_event());
        let attack = text
            .lines()
            .find(|line| line.starts_with("Attack:"))
            .unwrap();
        assert_eq!(
            attack.split_whitespace().collect::<Vec<_>>(),
            ["Attack:", "open,", "coverage", "some"],
            "{text}"
        );
        assert!(text.contains("AUTOMATIC_STOP_AT"), "{text}");
        assert!(text.contains("RENEWAL_BLOCKED_REASON"), "{text}");
        let blocked = text
            .lines()
            .find(|line| line.starts_with("660e8400-e29b-41d4-a716-446655440001"))
            .unwrap();
        assert!(blocked.contains("blackhole"), "{blocked:?}");
        assert_eq!(blocked.matches("2026-01-18T10:32:00Z").count(), 2);
        assert!(blocked.ends_with("blackhole"), "{blocked:?}");
        let renewable = text
            .lines()
            .find(|line| line.contains("660e8400-e29b-41d4-a716-446655440002"))
            .unwrap();
        assert!(renewable.contains("police"), "{renewable:?}");
        assert!(renewable.contains("2026-01-18T10:35:00Z"), "{renewable:?}");
        assert!(renewable.contains("2026-01-18T16:30:00Z"), "{renewable:?}");
        assert!(renewable.ends_with("  -"), "{renewable:?}");
        assert!(text.contains("Showing 2 of 3 live rules."), "{text}");
        assert!(text.contains("not proof of router enforcement"), "{text}");
    }

    #[test]
    fn event_output_keeps_api_fields_in_json_and_refuses_a_non_event() {
        let event = event_detail_event();
        let printed = event_output(&event, OutputFormat::Json).unwrap();
        let echoed: Value = serde_json::from_str(&printed).unwrap();
        assert_eq!(echoed, event);
        assert!(printed.contains("\"automatic_stop_at\""));
        assert!(printed.contains("\"renewal_blocked_reason\""));
        let error = event_output(
            &serde_json::json!({"error": "not found"}),
            OutputFormat::Table,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "parse error: the response is not an event"
        );
    }

    #[test]
    fn event_detail_labels_simulation_and_escapes_detector_text() {
        let mut event = event_detail_event();
        event["source"] = "detector\u{1b}[2J".into();
        event["outcome"] = "dry_run".into();
        event["outcome_reason"] = "refused\u{1b}[31m".into();
        event["attack"]["rules"][0]["renewal_blocked_reason"] = "paused\u{1b}[0m".into();
        let text = event_detail_text(&event);
        assert!(text.contains("dry_run (dry run; nothing sent)"), "{text}");
        assert!(text.contains("\\u{1b}[2J"), "{text}");
        assert!(text.contains("\\u{1b}[31m"), "{text}");
        assert!(text.contains("paused\\u{1b}[0m"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
    }

    #[test]
    fn event_detail_handles_a_missing_or_ended_attack() {
        let event = serde_json::json!({
            "event_id": "550e8400-e29b-41d4-a716-446655440000",
            "outcome": "safelisted",
            "outcome_mitigation_ids": [],
            "attack": null
        });
        let text = event_detail_text(&event);
        let attack = text
            .lines()
            .find(|line| line.starts_with("Attack:"))
            .unwrap();
        assert_eq!(
            attack.split_whitespace().collect::<Vec<_>>(),
            ["Attack:", "-"]
        );
        assert!(!text.contains("Live rules"), "{text}");

        let ended = serde_json::json!({
            "event_id": "550e8400-e29b-41d4-a716-446655440000",
            "outcome": "mitigated",
            "outcome_mitigation_ids": [],
            "attack": {
                "state": "ended",
                "rules_refused": 0,
                "rules_live": 0,
                "rules": [],
                "closes_at": "2026-01-18T16:30:00Z",
                "ended_at": "2026-01-18T16:30:00Z",
                "ended_by": "max_age"
            }
        });
        let text = event_detail_text(&ended);
        let attack = text
            .lines()
            .find(|line| line.starts_with("Attack:"))
            .unwrap();
        assert_eq!(
            attack.split_whitespace().collect::<Vec<_>>(),
            ["Attack:", "ended"]
        );
        let ended_line = text
            .lines()
            .find(|line| line.starts_with("Ended:"))
            .unwrap();
        assert_eq!(
            ended_line.split_whitespace().collect::<Vec<_>>(),
            ["Ended:", "2026-01-18T16:30:00Z", "by", "max_age"]
        );
        assert!(text.contains("Live rules: none"), "{text}");
    }

    #[tokio::test]
    async fn event_show_reads_one_event_once() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let records = seen.clone();
        let event = event_detail_event().to_string();
        let app = axum::Router::new().fallback(move |uri: Uri| {
            let records = records.clone();
            let event = event.clone();
            async move {
                records.lock().unwrap().push(uri.to_string());
                Body::from(event)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = Client::new(api, None).unwrap();
        let id = uuid::Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        show_event(&client, id, OutputFormat::Json).await.unwrap();
        server.abort();
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec!["/v1/events/550e8400-e29b-41d4-a716-446655440000"]
        );
    }

    #[test]
    fn an_event_names_the_rules_that_an_unban_kept() {
        let mut event = serde_json::json!({"outcome": "rule_kept", "outcome_reason": null});
        assert!(event_row(&event).ends_with(&format!("{:<22}  -", "rule_kept")));
        event["kept_mitigation_ids"] = serde_json::json!(["one", "two\u{1b}[2J"]);
        let row = event_row(&event);
        assert!(row.contains("  kept one, two"), "{row:?}");
        assert!(!row.contains('\u{1b}'), "{row:?}");
        event["outcome_reason"] = "409 Conflict".into();
        assert!(event_row(&event).contains("  409 Conflict; kept one, two"));
    }

    /// Page two stalls, before its headers or partway through its body, until
    /// the test releases it.
    async fn stalled_list(in_body: bool, release_in_time: bool) -> Result<(), CliError> {
        let reached = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let (arrived, gate) = (reached.clone(), release.clone());
        let app = axum::Router::new().fallback(move |uri: Uri| async move {
            if !uri.query().unwrap_or_default().contains("cursor=") {
                return Body::from(
                    r#"{"events":[{}],"count":1,"next_cursor":"e1.b","has_more":true}"#,
                );
            }
            let stall = async move {
                arrived.notify_one();
                gate.notified().await;
            };
            let last = r#""events":[],"count":0,"next_cursor":null,"has_more":false}"#;
            if !in_body {
                stall.await;
                return Body::from(format!("{{{last}"));
            }
            let rest = futures_util::stream::once(async move {
                stall.await;
                Ok::<_, std::io::Error>(last)
            });
            let first = futures_util::stream::iter([Ok("{")]);
            Body::from_stream(futures_util::StreamExt::chain(first, rest))
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = Client::new(api, None).unwrap();
        let page = PageArgs {
            limit: None,
            cursor: None,
            all: true,
        };
        let command = EventCommands::List {
            source: None,
            vector: None,
            outcome: None,
            mitigation_id: None,
            search: None,
            range: RangeArgs {
                start: None,
                end: None,
            },
            page,
        };
        let started = tokio::time::Instant::now();
        let listing = cmd_events(&client, command, OutputFormat::Json);
        tokio::pin!(listing);
        tokio::select! {
            result = &mut listing => panic!("finished before page two stalled: {result:?}"),
            () = reached.notified() => {}
        }
        // From here the clock moves only when every task waits on it.
        tokio::time::pause();
        if release_in_time {
            tokio::time::advance(PAGE_TIMEOUT / 2).await;
            tokio::time::resume();
            release.notify_one();
        }
        let result = tokio::time::timeout(PAGE_TIMEOUT * 2, listing)
            .await
            .expect("each page has a deadline");
        if !release_in_time {
            assert!(started.elapsed() >= PAGE_TIMEOUT);
            release.notify_one();
        }
        server.abort();
        result
    }

    #[tokio::test]
    async fn a_stalled_later_page_times_out_as_incomplete() {
        for in_body in [false, true] {
            let error = stalled_list(in_body, false).await.unwrap_err();
            tokio::time::resume();
            assert_eq!(error.code(), 3, "{error}");
            assert_eq!(
                error.to_string(),
                "output is incomplete after 1 rows: request failed: no complete answer within \
                 120 seconds; to continue, use --cursor e1.b"
            );
            // A slow page that arrives before the deadline is a normal page.
            stalled_list(in_body, true).await.unwrap();
        }
    }
}
