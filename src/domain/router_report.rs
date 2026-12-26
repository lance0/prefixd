//! Reports of the router reader (ADR 043): the file format, and what a report
//! lets the controller say about one rule. Nothing here reads a file or a clock.

use std::{
    collections::HashMap,
    fmt,
    net::IpAddr,
    time::{Duration, Instant},
};

use ipnet::IpNet;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use super::{ActionType, FlowSpecAction, MatchCriteria};

/// Largest report the reader writes and the controller reads.
pub const MAX_REPORT_BYTES: usize = 1024 * 1024;
/// Longest time from the start of a complete read to the next one: 20 s to read
/// and 120 s to wait. A failed read may announce up to 330 s; it claims nothing.
const MAX_INTERVAL: u32 = 140;
const MAX_FAILED_INTERVAL: u32 = 330;
/// A rule can take some seconds to appear, so a read that begins sooner does not
/// show that it is absent.
const SETTLE: SignedDuration = SignedDuration::from_secs(15);
/// Junos versions whose answers were compared with received packets.
const TESTED_VERSIONS: [&str; 1] = ["25.4R1.12"];

/// Junos version as the router names it. The only router text that may reach a
/// page or a log, so its characters are limited.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct JunosVersion(String);

impl TryFrom<String> for JunosVersion {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b".-_".contains(&b);
        if (1..=48).contains(&text.len()) && text.bytes().all(allowed) {
            Ok(Self(text))
        } else {
            Err("unusable Junos version")
        }
    }
}

impl From<JunosVersion> for String {
    fn from(version: JunosVersion) -> Self {
        version.0
    }
}

impl fmt::Display for JunosVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl JunosVersion {
    pub fn is_tested(&self) -> bool {
        TESTED_VERSIONS.contains(&self.0.as_str())
    }
}

/// Name an operator gave a router, from its configuration file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RouterName(String);

impl TryFrom<String> for RouterName {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if (1..=32).contains(&text.len()) && text.bytes().all(allowed) {
            Ok(Self(text))
        } else {
            Err("a router name has 1 to 32 lowercase letters, digits or hyphens")
        }
    }
}

impl From<RouterName> for String {
    fn from(name: RouterName) -> Self {
        name.0
    }
}

impl fmt::Display for RouterName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReportSchema {
    #[serde(rename = "prefixd-router-report-v1")]
    V1,
}

/// Why a read, or one address family of it, gave no usable answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadError {
    /// The private key file is missing or others can open it.
    Key,
    /// No NETCONF session, or it was lost during the read.
    Connect,
    /// The login does not have exactly the documented restricted rights.
    Rights,
    /// The router names no usable version.
    Version,
    /// The router has no Established session with the speaker.
    SessionDown,
    /// Not a direct external session in the main routing instance.
    NotCovered,
    Timeout,
    /// A reply or the report is too large.
    Size,
    /// A reply is not in the expected form.
    Reply,
    /// The speaker's session or its counts changed during the read.
    Changed,
    /// The session does not carry this FlowSpec family.
    NotNegotiated,
    /// The router has not received all routes of the session yet.
    Loading,
    CountsDiffer,
    TableMissing,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.serialize(f)
    }
}

/// One read of one router.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterReport {
    pub schema: ReportSchema,
    pub router: RouterName,
    /// The router's BGP address.
    pub local: IpAddr,
    /// The speaker's BGP address.
    pub peer: IpAddr,
    pub version: Option<JunosVersion>,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    /// From the start of this read to the start of the next one.
    pub interval_seconds: u32,
    /// Set when the whole read failed; `families` is then absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ReadError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub families: Option<ReportFamilies>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportFamilies {
    pub ipv4: ReportFamily,
    pub ipv6: ReportFamily,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFamily {
    Rows(Vec<ReportRow>),
    Error(ReadError),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportRow {
    pub dst: IpNet,
    /// `None`: the destination could be read, the rest of the match could not.
    #[serde(rename = "match")]
    pub matches: Option<RowMatch>,
    /// Bytes per second; 0 discards. `None`: it could not be read.
    pub rate: Option<u64>,
    pub state: RowState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<UnclearReason>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowMatch {
    /// `None` matches every protocol.
    pub protocol: Option<u8>,
    /// Sorted and unique; empty matches every port.
    pub dst_ports: Vec<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowState {
    /// Route, programming text and filter entry agree.
    Installed,
    Adding,
    /// Rejected by the router's import policy.
    Refused,
    Unclear,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnclearReason {
    /// The match could not be read.
    Match,
    /// More than one path or entry has this match.
    SecondPath,
    /// The path is not from the speaker.
    OtherPeer,
    /// Not exactly one community, or no known rate.
    Action,
    /// The route is active, but the filter has no entry for it.
    NoFilterEntry,
    /// The filter entry or its limit does not agree with the route.
    FilterDiffers,
    /// Another part of the route could not be read.
    Route,
}

impl RouterReport {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_REPORT_BYTES {
            return Err("report too large");
        }
        let report: Self = serde_json::from_slice(bytes).map_err(|_| "unreadable report")?;
        report.validate()?;
        Ok(report)
    }

    fn validate(&self) -> Result<(), &'static str> {
        let longest = match (&self.error, &self.families, &self.version) {
            (Some(_), None, _) => MAX_FAILED_INTERVAL,
            (None, Some(_), Some(_)) => MAX_INTERVAL,
            _ => return Err("report has neither an answer nor one error"),
        };
        if !(1..=longest).contains(&self.interval_seconds) || self.started_at > self.finished_at {
            return Err("report times are out of range");
        }
        let Some(families) = &self.families else {
            return Ok(());
        };
        for (family, ipv4) in [(&families.ipv4, true), (&families.ipv6, false)] {
            let ReportFamily::Rows(rows) = family else {
                continue;
            };
            for row in rows {
                let ports_sorted = row.matches.as_ref().is_none_or(|m| {
                    m.dst_ports.first() != Some(&0) && m.dst_ports.is_sorted_by(|a, b| a < b)
                });
                if row.dst.addr().is_ipv4() != ipv4 || row.dst != row.dst.trunc() || !ports_sorted {
                    return Err("report row is not in its fixed form");
                }
            }
        }
        Ok(())
    }
}

/// A report as the controller holds it. `bytes` tell a new report from one it
/// already judged.
struct Held {
    bytes: Vec<u8>,
    first_seen: Instant,
    report: RouterReport,
    standing: Standing,
}

#[derive(Clone, Copy, PartialEq)]
enum Standing {
    Usable,
    /// Already there at the first load. When it was written is not known.
    FromBefore,
    /// Its times were in the future when first seen. Waiting does not cure that:
    /// a rule created in between would look older than the read.
    Future,
}

/// The latest report of each router. Whoever reads the files passes both clocks.
#[derive(Default)]
pub struct RouterReports {
    held: HashMap<String, Held>,
    loaded: bool,
}

/// One enforced rule and one peer whose export of it is committed. A standby, a
/// simulation, a pending withdrawal and a speaker without export evidence are
/// for the caller to exclude.
pub struct ExportedRule<'a> {
    pub criteria: &'a MatchCriteria,
    pub action_type: ActionType,
    pub rate_bps: Option<u64>,
    /// Never `updated_at`: every repeated ban and extension moves that. A new
    /// rate or action is a new row.
    pub created_at: Timestamp,
    /// When this controller first saw the rule committed to this peer.
    pub first_exported_at: Option<Timestamp>,
    pub peer: IpAddr,
    pub session_age_seconds: Option<f64>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum RouterVerdict {
    /// The router reports a matching entry. That does not prove dropped traffic.
    Matching {
        router: RouterName,
        version: JunosVersion,
    },
    Adding(RouterName),
    Refused(RouterName),
    /// Absent from one complete read.
    NotSeen(RouterName),
    Unknown(UnknownReason),
    NotChecked(NotCheckedReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCheckedReason {
    NoReport,
    RuleKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnknownReason {
    TwoReports,
    /// No read counts for this rule yet.
    WaitingForRead,
    /// The report's times were in the future.
    Clock,
    Expired,
    SessionAge,
    Read(ReadError),
    /// An entry that could be this rule, or cover it, could not be read.
    UnreadEntry,
    Entry(UnclearReason),
    OtherRate,
}

impl RouterReports {
    /// Replace the held reports by the files found in one pass, by router name.
    /// A file that cannot be used is absent.
    pub fn load(&mut self, files: Vec<(String, Vec<u8>)>, wall: Timestamp, mono: Instant) {
        let mut next = HashMap::with_capacity(files.len());
        for (name, bytes) in files {
            if let Some(same) = self.held.remove(&name).filter(|old| old.bytes == bytes) {
                next.insert(name, same);
                continue;
            }
            let Ok(report) = RouterReport::parse(&bytes) else {
                continue;
            };
            if report.router.0 != name {
                continue;
            }
            let standing = if report.finished_at > wall {
                Standing::Future
            } else if !self.loaded {
                Standing::FromBefore
            } else {
                Standing::Usable
            };
            next.insert(
                name,
                Held {
                    bytes,
                    first_seen: mono,
                    report,
                    standing,
                },
            );
        }
        self.held = next;
        self.loaded = true;
    }

    pub fn verdict(
        &self,
        rule: &ExportedRule<'_>,
        wall: Timestamp,
        mono: Instant,
    ) -> RouterVerdict {
        use RouterVerdict::{NotChecked, Unknown};
        let Some((host, wanted, rate)) = expected(rule) else {
            return NotChecked(NotCheckedReason::RuleKind);
        };
        let mut reports = self.held.values().filter(|h| h.report.local == rule.peer);
        let Some(held) = reports.next() else {
            return NotChecked(NotCheckedReason::NoReport);
        };
        if reports.next().is_some() {
            return Unknown(UnknownReason::TwoReports);
        }
        let report = &held.report;
        match held.standing {
            Standing::Usable => {}
            Standing::FromBefore => return Unknown(UnknownReason::WaitingForRead),
            Standing::Future => return Unknown(UnknownReason::Clock),
        }
        // Either clock alone can be wrong: the wall clock can be set back, and
        // the monotonic one does not know how long the file lay unseen.
        let seen_for = mono.saturating_duration_since(held.first_seen);
        let since_read = wall.duration_since(report.finished_at);
        let limit = 2 * i64::from(report.interval_seconds) + 30;
        if since_read.is_negative()
            || since_read > SignedDuration::from_secs(limit)
            || seen_for > Duration::from_secs(limit.unsigned_abs())
        {
            return Unknown(UnknownReason::Expired);
        }
        let (families, version) = match (&report.error, &report.families, &report.version) {
            (None, Some(families), Some(version)) => (families, version),
            (error, ..) => return Unknown(UnknownReason::Read(error.unwrap_or(ReadError::Reply))),
        };
        let Some(session_start) = rule
            .session_age_seconds
            .and_then(|age| SignedDuration::try_from_secs_f64(age).ok())
            .and_then(|age| wall.checked_sub(age).ok())
        else {
            return Unknown(UnknownReason::SessionAge);
        };
        // The second test holds when the wall clock was set back in between.
        let rule_age = wall.duration_since(rule.created_at);
        if report.started_at <= rule.created_at
            || report.started_at <= session_start
            || Duration::try_from(rule_age).is_ok_and(|age| seen_for >= age)
            || rule_age.is_negative()
        {
            return Unknown(UnknownReason::WaitingForRead);
        }
        let family = if host.is_ipv4() {
            &families.ipv4
        } else {
            &families.ipv6
        };
        let rows = match family {
            ReportFamily::Rows(rows) => rows,
            ReportFamily::Error(error) => return Unknown(UnknownReason::Read(*error)),
        };
        if rows
            .iter()
            .any(|row| row.matches.is_none() && row.dst.contains(&host))
        {
            return Unknown(UnknownReason::UnreadEntry);
        }
        let mut same = rows
            .iter()
            .filter(|row| row.dst == IpNet::from(host) && row.matches.as_ref() == Some(&wanted));
        let Some(row) = same.next() else {
            let ready = rule
                .first_exported_at
                .map(|at| at.max(rule.created_at).max(session_start))
                .and_then(|at| at.checked_add(SETTLE).ok());
            return match ready {
                Some(ready) if report.started_at >= ready => {
                    RouterVerdict::NotSeen(report.router.clone())
                }
                _ => Unknown(UnknownReason::WaitingForRead),
            };
        };
        if same.next().is_some() {
            return Unknown(UnknownReason::Entry(UnclearReason::SecondPath));
        }
        match row.state {
            RowState::Unclear => Unknown(UnknownReason::Entry(
                row.reason.unwrap_or(UnclearReason::Route),
            )),
            _ if row.rate != Some(rate) => Unknown(UnknownReason::OtherRate),
            RowState::Adding => RouterVerdict::Adding(report.router.clone()),
            RowState::Refused => RouterVerdict::Refused(report.router.clone()),
            RowState::Installed => RouterVerdict::Matching {
                router: report.router.clone(),
                version: version.clone(),
            },
        }
    }
}

/// The entry a rule should produce, for the kinds that are compared: one host
/// with no protocol, with UDP or TCP and at most one port, or with ICMP.
fn expected(rule: &ExportedRule<'_>) -> Option<(IpAddr, RowMatch, u64)> {
    let c = rule.criteria;
    if c.scope.is_some()
        || c.src_prefix.is_some()
        || !c.src_ports.is_empty()
        || c.fragment.is_some()
        || c.packet_length.is_some()
        || c.tcp_flags.is_some()
    {
        return None;
    }
    let dst: IpNet = c.dst_prefix.parse().ok()?;
    if dst.prefix_len() != dst.max_prefix_len() {
        return None;
    }
    let mut dst_ports = c.dst_ports.clone();
    dst_ports.sort_unstable();
    dst_ports.dedup();
    let action = FlowSpecAction {
        dscp: None,
        action_type: rule.action_type,
        rate_bps: rule.rate_bps,
    };
    let rate = match action.traffic_rate_bytes_per_second().ok()? {
        0.0 => 0,
        125_000.0 => 125_000,
        625_000.0 => 625_000,
        1_250_000.0 => 1_250_000,
        _ => return None,
    };
    let covered = match c.protocol {
        None => dst_ports.is_empty(),
        Some(6 | 17) => dst_ports.len() <= 1,
        Some(1) => dst.addr().is_ipv4() && dst_ports.is_empty() && rate == 0,
        Some(58) => dst.addr().is_ipv6() && dst_ports.is_empty() && rate == 0,
        Some(_) => false,
    };
    covered.then_some((
        dst.addr(),
        RowMatch {
            protocol: c.protocol,
            dst_ports,
        },
        rate,
    ))
}

#[cfg(test)]
#[path = "router_report_tests.rs"]
mod tests;
