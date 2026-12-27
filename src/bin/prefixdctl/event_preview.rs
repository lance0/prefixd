//! `events preview`: one sample ban against loaded or draft playbooks.

use super::{
    CliError, Client, ExitCategory, HttpFailure, OutputFormat, format_http_error,
    history::{cell, emit},
    human_text, match_summary, response_body, vpn_scope_summary,
};
use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;
use std::fmt::Write as _;
use std::io::Read;
use std::path::Path;

const PATH: &str = "/v1/events/preview";
/// The controller's request limit.
const MAX_REQUEST_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
struct Report {
    pop: String,
    mode: String,
    read_at: String,
    playbooks_version: String,
    inventory: Value,
    policy: Policy,
    not_checked: Vec<String>,
}

#[derive(Deserialize)]
struct Policy {
    kind: String,
    status: Status,
    code: Option<String>,
    attempts: Vec<Attempt>,
    rules: Vec<Rule>,
    omitted_dst_ports: Vec<u16>,
    /// Missing from an older controller, as is the protocol.
    #[serde(default)]
    disallowed_dst_ports: Vec<u16>,
    disallowed_protocol: Option<String>,
    #[serde(default)]
    port_zero_reported: bool,
    correlation_enabled: bool,
    corroborating_only: bool,
    thresholds: Option<Value>,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    OutgoingOnly,
    NotReached,
    NoMatch,
    Refused,
    Selected,
}

#[derive(Deserialize)]
struct Attempt {
    vector: String,
    fallback_reason: Option<String>,
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    playbook: String,
    result: String,
    failure: Option<String>,
    shadowed_by: Option<usize>,
}

#[derive(Deserialize)]
struct Rule {
    match_criteria: prefixd::domain::MatchCriteria,
    action_type: String,
    rate_bps: Option<u64>,
    ttl_seconds: u32,
    unban_hold_seconds: u32,
    check: Check,
    code: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Check {
    Passed,
    Refused,
    NotRun,
}

/// The request as written. The controller, not this command, reports a
/// duplicate or unknown field, so the text is never rebuilt.
fn read_request(file: &Path) -> Result<Box<RawValue>, CliError> {
    let name = if file == Path::new("-") {
        "standard input".to_owned()
    } else {
        human_text(&file.display().to_string())
    };
    let failed = |error: std::io::Error| format!("cannot read {name}: {error}");
    let reader: Box<dyn Read> = if file == Path::new("-") {
        Box::new(std::io::stdin().lock())
    } else {
        Box::new(std::fs::File::open(file).map_err(failed)?)
    };
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err(format!("{name} is larger than 1 MiB").into());
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("{name} is not a JSON request: {error}").into())
}

pub(super) async fn run(
    client: &Client,
    file: &Path,
    format: OutputFormat,
) -> Result<(), CliError> {
    let request = read_request(file)?;
    let asked: Value = serde_json::from_str(request.get()).map_err(|error| error.to_string())?;
    let response = client.post_response(PATH, &request).await?;
    let status = response.status();
    if !status.is_success() {
        let body = response.json::<Value>().await.unwrap_or_default();
        let mut message = body["error"].as_str().map(human_text);
        for error in body["details"]["errors"].as_array().into_iter().flatten() {
            if let (Some(message), Some(error)) = (&mut message, error.as_str()) {
                let _ = write!(message, "\n  {}", human_text(error));
            }
        }
        return Err(format_http_error(
            HttpFailure::new(status, &body),
            message,
            client.credential(),
        ));
    }
    let parse = |error| CliError::failure(format!("parse error: {error}"));
    let body: Value = serde_json::from_slice(&response_body(response).await?).map_err(parse)?;
    let report = Report::deserialize(&body).map_err(parse)?;
    if asked["policy"]["kind"] != report.policy.kind.as_str() {
        return Err("the controller tested other playbooks than the request named".into());
    }
    let text = match format {
        OutputFormat::Json => {
            let mut text =
                serde_json::to_string_pretty(&body).map_err(|error| error.to_string())?;
            text.push('\n');
            text
        }
        OutputFormat::Table => report.text(),
    };
    emit(&text)?;
    report.verdict()
}

impl Report {
    /// Success means that a playbook matched and every rule passed.
    fn verdict(&self) -> Result<(), CliError> {
        let refused = |rule: &Rule| rule.check != Check::Passed;
        let reason = match self.policy.status {
            Status::OutgoingOnly => "outgoing only: no destination rule",
            Status::NoMatch => "no playbook matches the sample",
            Status::NotReached | Status::Refused => "the sample is refused",
            Status::Selected if self.policy.rules.is_empty() => {
                return Err("the controller selected a playbook but listed no rule".into());
            }
            Status::Selected if self.policy.rules.iter().any(refused) => {
                "at least one rule is refused"
            }
            Status::Selected => return Ok(()),
        };
        let code = self
            .policy
            .code
            .as_deref()
            .or_else(|| self.policy.rules.iter().find_map(|r| r.code.as_deref()));
        let code = code.map_or_else(String::new, |code| format!(" ({})", human_text(code)));
        Err(CliError::new(
            ExitCategory::Failure,
            format!("{reason}{code}"),
        ))
    }

    fn text(&self) -> String {
        let policy = &self.policy;
        let mut out = String::from(
            "Policy and current checks only. Ingest checks again.\n\
             Nothing was saved, and nothing was sent to the speaker or a router.\n\n",
        );
        let mut line = |label: &str, value: String| {
            let _ = writeln!(out, "{label:<14}{value}");
        };
        let version: String = self.playbooks_version.chars().take(12).collect();
        line(
            "Tested:",
            human_text(&format!("{} playbooks, version {version}", policy.kind)),
        );
        line(
            "Controller:",
            human_text(&format!(
                "{} ({}), read {}",
                self.pop, self.mode, self.read_at
            )),
        );
        line(
            "Inventory:",
            format!(
                "{}, customer {}, service {}",
                cell(&self.inventory, "status"),
                cell(&self.inventory, "customer_id"),
                cell(&self.inventory, "service_id"),
            ),
        );
        let result = match policy.status {
            Status::NotReached => "refused before any playbook was tried",
            Status::OutgoingOnly => "outgoing only: no destination rule",
            Status::NoMatch => "no playbook matches",
            Status::Refused => "refused",
            Status::Selected => "a playbook was selected",
        };
        let code = policy
            .code
            .as_deref()
            .map_or_else(String::new, |code| format!(" ({})", human_text(code)));
        line("Result:", format!("{result}{code}"));
        if policy.corroborating_only {
            line(
                "Source:",
                "corroborating only, so it cannot submit a ban".into(),
            );
        }
        if let Some(thresholds) = policy
            .thresholds
            .as_ref()
            .filter(|_| policy.correlation_enabled)
        {
            line(
                "Correlation:",
                format!(
                    "not checked; needs {} source(s) and confidence {}",
                    cell(thresholds, "min_sources"),
                    cell(thresholds, "confidence_threshold"),
                ),
            );
        }
        for attempt in &policy.attempts {
            let fallback = attempt
                .fallback_reason
                .as_deref()
                .map_or_else(String::new, |reason| {
                    format!(" (fallback: {})", human_text(reason))
                });
            let _ = writeln!(
                out,
                "\nPlaybooks for {}{fallback}:",
                human_text(&attempt.vector)
            );
            for (i, entry) in attempt.entries.iter().enumerate() {
                let why = match (&entry.failure, entry.shadowed_by) {
                    (Some(failure), _) => format!(": {}", human_text(failure)),
                    (None, Some(by)) => format!(" by {by}"),
                    (None, None) => String::new(),
                };
                let _ = writeln!(
                    out,
                    "  {}. {}  {}{why}",
                    i + 1,
                    human_text(&entry.playbook),
                    human_text(&entry.result)
                );
            }
        }
        if !policy.rules.is_empty() {
            out.push_str("\nRules, in admission order:\n");
        }
        for (i, rule) in policy.rules.iter().enumerate() {
            let _ = writeln!(out, "  {}. {}", i + 1, human_text(&rule.text()));
        }
        let list = |ports: &[u16]| {
            let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
            ports.join(", ")
        };
        if !policy.omitted_dst_ports.is_empty() {
            let _ = writeln!(out, "\nPorts left out: {}", list(&policy.omitted_dst_ports));
        }
        let protocol = policy
            .disallowed_protocol
            .as_deref()
            .map_or_else(String::new, |name| {
                format!(" for {}", human_text(&name.to_uppercase()))
            });
        if !policy.disallowed_dst_ports.is_empty() {
            let _ = writeln!(
                out,
                "\nPorts not allowed{protocol} by this service's inventory: {}",
                list(&policy.disallowed_dst_ports)
            );
        }
        if policy.port_zero_reported {
            let _ = writeln!(
                out,
                "\nPort 0 was reported (fragments or unknown ports); destination-port rules do not cover non-first fragments."
            );
        }
        if policy.code.as_deref() == Some("no_allowed_ports") {
            let _ = writeln!(
                out,
                "\nThis service's inventory allows none of the sample's destination ports{protocol}.\n\
                 prefixd refuses such a ban. It never makes a rule for all ports instead."
            );
        }
        let _ = writeln!(
            out,
            "\nNot checked: {}",
            human_text(&self.not_checked.join(", ").replace('_', " "))
        );
        out
    }
}

impl Rule {
    fn text(&self) -> String {
        let m = &self.match_criteria;
        let mut traffic = if self.action_type == "blackhole" {
            "all traffic".to_owned()
        } else {
            match_summary(
                m.protocol,
                m.src_prefix.as_deref(),
                &m.dst_ports,
                &m.src_ports,
                m.fragment.map(|fragment| match fragment {
                    prefixd::domain::FragmentMatch::NonFirst => "non_first",
                }),
                m.packet_length
                    .as_ref()
                    .map(|length| (length.min, length.max)),
                m.tcp_flags.as_ref(),
                m.icmp_type,
                m.icmp_code,
            )
        };
        if let Some(scope) = &m.scope {
            let _ = write!(
                traffic,
                "; {}",
                vpn_scope_summary(Some(&scope.identity), &scope.route_targets)
            );
        }
        let rate = self
            .rate_bps
            .map_or_else(String::new, |rate| format!(" to {rate} bps"));
        let hold = match self.unban_hold_seconds {
            0 => String::new(),
            hold => format!(", unban hold {hold} s"),
        };
        let check = match self.check {
            Check::Passed => "passed",
            Check::Refused => "refused",
            Check::NotRun => "not checked",
        };
        let code = self
            .code
            .as_deref()
            .map_or_else(String::new, |code| format!(" ({code})"));
        format!(
            "{} {} {traffic}{rate}, TTL {} s{hold}: {check}{code}",
            self.action_type, m.dst_prefix, self.ttl_seconds
        )
    }
}
