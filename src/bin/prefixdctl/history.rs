//! Paged listings: events, audit entries, signal groups and mitigations.

use super::{
    CliError, Client, DRY_RUN_NOTE, INTENT_NOTE, OutputFormat, human_text, live_intent_marker,
};
use clap::Subcommand;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::io::Write as _;

const DEFAULT_LIMIT: u32 = 50;
/// The controller's largest page, so a long history takes the fewest requests.
const ALL_PAGE_LIMIT: u32 = 1000;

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

        /// Find part of an IP address or event ID
        #[arg(long)]
        search: Option<String>,

        #[command(flatten)]
        range: RangeArgs,

        #[command(flatten)]
        page: PageArgs,
    },
}

#[derive(Subcommand)]
pub(super) enum AuditCommands {
    /// List audit entries, newest first (operator role or above)
    List {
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

/// One page of any listing; each endpoint names its rows differently.
#[derive(Deserialize)]
struct Page<T> {
    #[serde(
        alias = "events",
        alias = "entries",
        alias = "groups",
        alias = "mitigations"
    )]
    rows: Vec<T>,
    count: usize,
    #[serde(default)]
    next_cursor: Option<String>,
    #[serde(default)]
    has_more: Option<bool>,
}

/// How one endpoint is read and shown. `header` and `row` make up its table.
pub(super) struct Listing<T> {
    pub path: &'static str,
    pub noun: &'static str,
    pub header: String,
    pub row: fn(&T) -> String,
    /// Live-intent note to explain under the table.
    pub note: fn(&T) -> Option<&'static str>,
    /// Report `next_cursor`, and refuse an answer that leaves it unclear
    /// whether more rows exist.
    pub report_cursor: bool,
}

/// Write to stdout. `false` means the reader closed the pipe, as `head` does.
fn emit(text: &str) -> Result<bool, CliError> {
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

/// Print one page, or with `--all` every page as it arrives.
pub(super) async fn list<T: DeserializeOwned + Serialize>(
    client: &Client,
    listing: Listing<T>,
    filters: &[(&str, Option<String>)],
    page: PageArgs,
    format: OutputFormat,
) -> Result<(), CliError> {
    if listing.report_cursor && page.limit == Some(0) {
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
        let received: Page<T> = match client.get(&path).await {
            Ok(received) => received,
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

        if !listing.report_cursor {
            break None;
        }
        let next = match (received.has_more, received.next_cursor) {
            (Some(false), None) => break None,
            (Some(true), Some(next)) if !next.is_empty() => next,
            _ => {
                let error = "the controller did not say clearly whether more rows exist".into();
                return Err(incomplete(format, rows, error, None));
            }
        };
        if !seen.insert(next.clone()) {
            let error = "the controller repeated a cursor".into();
            return Err(incomplete(format, rows, error, None));
        }
        if !page.all {
            break Some(next);
        }
        cursor = Some(next);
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
        let _ = writeln!(std::io::stderr(), "next_cursor: {}", human_text(&next));
    }
    Ok(())
}

/// A field as terminal-safe text; `-` when it is absent, null or empty.
fn cell(row: &Value, field: &str) -> String {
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
        cell(event, "outcome_reason"),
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
    let EventCommands::List {
        source,
        vector,
        outcome,
        search,
        range,
        page,
    } = command;
    let listing = Listing {
        path: "/v1/events",
        noun: "events",
        header: format!(
            "{:<36}  {:<19}  {:<15}  {:<18}  {:<18}  {:<6}  {:<22}  REASON",
            "ID", "INGESTED", "SOURCE", "VICTIM_IP", "VECTOR", "ACTION", "OUTCOME"
        ),
        row: event_row,
        note: |_| None,
        report_cursor: true,
    };
    let filters = [
        ("source", source),
        ("vector", vector),
        ("outcome", outcome),
        ("q", search),
        ("start", range.start),
        ("end", range.end),
    ];
    list(client, listing, &filters, page, format).await
}

pub(super) async fn cmd_audit(
    client: &Client,
    command: AuditCommands,
    format: OutputFormat,
) -> Result<(), CliError> {
    let AuditCommands::List {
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
        report_cursor: true,
    };
    let filters = [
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
        report_cursor: true,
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
