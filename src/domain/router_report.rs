//! Reports of the router reader (ADR 043): the file format, and what a report
//! lets the controller say about one rule. Nothing here reads a file or a clock.

use std::{
    collections::HashMap,
    fmt,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use ipnet::IpNet;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{ActionType, ExportedPeer, FlowSpecAction, MatchCriteria, Mitigation};

/// Largest report the reader writes and the controller reads.
pub const MAX_REPORT_BYTES: usize = 1024 * 1024;
/// Longest time from the start of a complete read to the next one: 20 s to read
/// and 120 s to wait. A read without any answer may announce up to 330 s; it
/// claims nothing.
const MAX_INTERVAL: u32 = 140;
const MAX_FAILED_INTERVAL: u32 = 330;
/// A rule can take some seconds to appear, so a read that begins sooner does not
/// show that it is absent.
const SETTLE: Duration = Duration::from_secs(15);
/// Junos versions whose answers were compared with received packets.
const TESTED_VERSIONS: [&str; 1] = ["25.4R1.12"];

/// The clocks may move apart by this much before a report counts as undated.
const CLOCKS_AGREE: SignedDuration = SignedDuration::from_secs(2);
/// Far longer than one read and the pass after it. A clock set back by more than those
/// makes a read from before end before it began, or end in the future.
const LONGEST_HOLD: Duration = Duration::from_secs(600);
/// Every rate whose answers were captured: bytes per second, programming text and
/// filter limit. Not a general Junos rounding rule.
pub const RATES: [(u64, &str, Option<&str>); 4] = [
    (0, "discard", None),
    (125_000, "rate-limit 1000kbps", Some("1M")),
    (625_000, "rate-limit 5000kbps", Some("5M")),
    (1_250_000, "rate-limit 10000kbps", Some("10M")),
];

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
    /// The reader's wall clock was set back during the read.
    ClockSetBack,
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

impl ReportFamilies {
    fn both_failed(&self) -> bool {
        let failed = |family: &ReportFamily| matches!(family, ReportFamily::Error(_));
        failed(&self.ipv4) && failed(&self.ipv6)
    }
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

impl RowMatch {
    /// Whether one packet can match both, at the same destination.
    fn overlaps(&self, other: &Self) -> bool {
        (self.protocol.is_none() || other.protocol.is_none() || self.protocol == other.protocol)
            && (self.dst_ports.is_empty()
                || other.dst_ports.is_empty()
                || self.dst_ports.iter().any(|p| other.dst_ports.contains(p)))
    }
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

    /// The read answered nothing about any rule.
    pub fn failed(&self) -> bool {
        (self.families.as_ref()).is_none_or(ReportFamilies::both_failed)
    }

    fn validate(&self) -> Result<(), &'static str> {
        let longest = match (&self.error, &self.families, &self.version) {
            (Some(_), None, _) => MAX_FAILED_INTERVAL,
            (None, Some(_), Some(_)) if self.failed() => MAX_FAILED_INTERVAL,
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
    /// The wall clock at `first_seen`.
    first_seen_at: Timestamp,
    report: RouterReport,
    standing: Standing,
    /// Once found, also after the clock was set right again.
    clock_was_set: AtomicBool,
}

impl Held {
    /// The standing now. When the wall clock was set since the report was first seen,
    /// it says nothing about what came first, the read, the rule or the session.
    /// Setting it right again does not cure that.
    fn standing(&self, wall: Timestamp, mono: Instant) -> Standing {
        let by_mono = SignedDuration::try_from(mono.saturating_duration_since(self.first_seen));
        let by_wall = wall.duration_since(self.first_seen_at);
        let is_set = by_mono.is_ok_and(|by_mono| (by_wall - by_mono).abs() > CLOCKS_AGREE);
        let was_set = self.clock_was_set.fetch_or(is_set, Ordering::Relaxed);
        match self.standing {
            Standing::Usable if is_set || was_set => Standing::Clock,
            standing => standing,
        }
    }

    /// When the read began, by the clock that nobody sets. It began before the
    /// report was seen, by as much as the wall clock says.
    fn read_began(&self) -> Option<Instant> {
        let before = self.first_seen_at.duration_since(self.report.started_at);
        self.first_seen.checked_sub(before.try_into().ok()?)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Standing {
    Usable,
    /// Already there at the first load, or new after a pass that could not read it
    /// or list the folder. When it was written is not known.
    FromBefore,
    /// Its times were in the future when first seen. Waiting does not cure that.
    Clock,
}

/// The latest report of each router. Whoever reads the files passes both clocks.
#[derive(Default)]
pub struct RouterReports {
    held: HashMap<String, Arc<Held>>,
    /// The files that could not be used in this pass, with the report from before. It
    /// answers nothing, but what is known about it counts when the same file is back.
    unread: HashMap<String, Option<Arc<Held>>>,
    /// At least one file could not be used, so a router may be missing here.
    unusable: bool,
    /// The folder could be listed in this pass.
    loaded: bool,
    /// Both clocks in this pass.
    clocks: Option<(Timestamp, Instant)>,
    /// Set after the wall clock went back: a read from before then can seem to begin
    /// later than it did, by as much, but not later than this.
    dated_from: Option<Instant>,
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
    /// When this controller first saw the rule committed to this peer. This and the
    /// session are by a clock that nobody sets.
    pub first_exported: Instant,
    pub peer: IpAddr,
    pub session_started: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterVerdict {
    /// The router reports a matching entry. That does not prove dropped traffic.
    Matching,
    Adding,
    Refused,
    /// Absent from one complete read.
    NotSeen,
    Unknown(UnknownReason),
    NotChecked(NotCheckedReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotCheckedReason {
    NoReport,
    RuleKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    /// A report file could not be used, and it may be the one of this peer.
    UnusableReport,
    TwoReports,
    /// No read counts for this rule yet.
    WaitingForRead,
    /// The report's times were in the future, or a clock was set since.
    Clock,
    Expired,
    SessionAge,
    /// An entry that could be this rule, or overlap it, could not be judged.
    UnreadEntry,
    OtherRate,
    #[serde(untagged)]
    Read(ReadError),
    #[serde(untagged)]
    Entry(UnclearReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RouterState {
    Matching,
    Adding,
    Refused,
    NotSeen,
    Unknown,
    NotChecked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum RouterReason {
    Unknown(UnknownReason),
    NotChecked(NotCheckedReason),
}

/// What the latest report of one router says about a rule. It is about a matching
/// entry on the router, not about traffic.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct RouterEvidence {
    /// The peer that the rule is exported to.
    #[schema(example = "192.0.2.10")]
    pub peer_address: String,
    pub state: RouterState,
    /// Why the state is `unknown` or `not_checked`; `null` for the others.
    #[schema(value_type = Option<String>, example = "expired")]
    pub reason: Option<RouterReason>,
    /// Name from the settings of the reader; `null` without one report for this peer.
    #[schema(value_type = Option<String>, example = "edge-1")]
    pub router: Option<RouterName>,
    /// Junos version that the router reports.
    #[schema(value_type = Option<String>, example = "25.4R1.12")]
    pub version: Option<JunosVersion>,
    /// Whether the answers of this version were compared with received packets.
    pub version_tested: Option<bool>,
    /// When the read ended; `null`, like the version, while the time of the report
    /// cannot be trusted.
    pub read_at: Option<Timestamp>,
}

impl RouterReports {
    /// The reports after one pass over the files, by router name. `None` is a file
    /// that could not be read, or a folder that could not be listed.
    pub fn next(
        &self,
        files: Option<Vec<(String, Option<Vec<u8>>)>>,
        wall: Timestamp,
        mono: Instant,
    ) -> Self {
        let set_back = self.clocks.and_then(|(old_wall, old_mono)| {
            let by_mono = SignedDuration::try_from(mono.saturating_duration_since(old_mono));
            let by = by_mono.ok()? - wall.duration_since(old_wall);
            (by > CLOCKS_AGREE).then(|| mono + by.unsigned_abs().min(LONGEST_HOLD))
        });
        let dated_from = self.dated_from.max(set_back);
        let clocks = Some((wall, mono));
        let mut before = self.unread.clone();
        before.extend((self.held.iter()).map(|(name, old)| (name.clone(), Some(old.clone()))));
        // Notes a clock that was set, also while a file cannot be read.
        for old in before.values().flatten() {
            old.standing(wall, mono);
        }
        let Some(files) = files else {
            return Self {
                held: HashMap::new(),
                unread: before,
                unusable: true,
                loaded: false,
                clocks,
                dated_from,
            };
        };
        let mut unread = HashMap::new();
        let mut held = HashMap::with_capacity(files.len());
        for (name, bytes) in files {
            let old = before.remove(&name).flatten();
            if let Some(same) = old
                .as_ref()
                .filter(|old| Some(&old.bytes) == bytes.as_ref())
            {
                held.insert(name, same.clone());
                continue;
            }
            let report = (bytes.as_deref()).and_then(|bytes| RouterReport::parse(bytes).ok());
            let (Some(bytes), Some(report)) = (bytes, report.filter(|r| r.router.0 == name)) else {
                unread.insert(name, old);
                continue;
            };
            let mut new = Held {
                bytes,
                first_seen: mono,
                first_seen_at: wall,
                report,
                standing: Standing::Usable,
                clock_was_set: AtomicBool::new(false),
            };
            if new.report.finished_at > wall
                || dated_from.is_some_and(|from| new.read_began().is_none_or(|began| began <= from))
            {
                new.standing = Standing::Clock;
            } else if !self.loaded || self.unread.contains_key(&name) {
                new.standing = Standing::FromBefore;
            }
            held.insert(name, Arc::new(new));
        }
        Self {
            held,
            unusable: !unread.is_empty(),
            unread,
            loaded: true,
            clocks,
            dated_from,
        }
    }

    pub fn has_unusable_file(&self) -> bool {
        self.unusable
    }

    /// The only report for this peer.
    fn of_peer(&self, peer: IpAddr) -> Result<&Held, RouterVerdict> {
        let mut reports = self.held.values().filter(|h| h.report.local == peer);
        match (reports.next(), reports.next()) {
            (Some(held), None) => Ok(held),
            (Some(_), Some(_)) => Err(RouterVerdict::Unknown(UnknownReason::TwoReports)),
            (None, _) if self.unusable => {
                Err(RouterVerdict::Unknown(UnknownReason::UnusableReport))
            }
            (None, _) => Err(RouterVerdict::NotChecked(NotCheckedReason::NoReport)),
        }
    }

    pub fn evidence(
        &self,
        rule: &Mitigation,
        peer: &ExportedPeer,
        wall: Timestamp,
        mono: Instant,
    ) -> RouterEvidence {
        let exported = ExportedRule {
            criteria: &rule.match_criteria,
            action_type: rule.action_type,
            rate_bps: rule.action_params.rate_bps,
            created_at: rule.created_at,
            first_exported: peer.first_seen,
            peer: peer.address,
            session_started: peer.session_started,
        };
        let held = self.of_peer(peer.address);
        let (state, reason) = match verdict(held, &exported, wall, mono) {
            RouterVerdict::Matching => (RouterState::Matching, None),
            RouterVerdict::Adding => (RouterState::Adding, None),
            RouterVerdict::Refused => (RouterState::Refused, None),
            RouterVerdict::NotSeen => (RouterState::NotSeen, None),
            RouterVerdict::Unknown(why) => (RouterState::Unknown, Some(RouterReason::Unknown(why))),
            RouterVerdict::NotChecked(why) => {
                (RouterState::NotChecked, Some(RouterReason::NotChecked(why)))
            }
        };
        let held = held.ok();
        let dated = (held.filter(|held| held.standing(wall, mono) == Standing::Usable))
            .map(|held| &held.report);
        let version = dated.and_then(|report| report.version.clone());
        RouterEvidence {
            peer_address: peer.address.to_string(),
            state,
            reason,
            router: held.map(|held| held.report.router.clone()),
            version_tested: version.as_ref().map(JunosVersion::is_tested),
            version,
            read_at: dated.map(|report| report.finished_at),
        }
    }
}

fn verdict(
    held: Result<&Held, RouterVerdict>,
    rule: &ExportedRule<'_>,
    wall: Timestamp,
    mono: Instant,
) -> RouterVerdict {
    use RouterVerdict::{NotChecked, Unknown};
    let Some((host, wanted, rate)) = expected(rule) else {
        return NotChecked(NotCheckedReason::RuleKind);
    };
    let held = match held {
        Ok(held) => held,
        Err(verdict) => return verdict,
    };
    let report = &held.report;
    match held.standing(wall, mono) {
        Standing::Usable => {}
        Standing::FromBefore => return Unknown(UnknownReason::WaitingForRead),
        Standing::Clock => return Unknown(UnknownReason::Clock),
    }
    // The monotonic clock does not know how long the file lay unseen.
    let seen_for = mono.saturating_duration_since(held.first_seen);
    let since_read = wall.duration_since(report.finished_at);
    let limit = 2 * i64::from(report.interval_seconds) + 30;
    if since_read.is_negative()
        || since_read > SignedDuration::from_secs(limit)
        || seen_for > Duration::from_secs(limit.unsigned_abs())
    {
        return Unknown(UnknownReason::Expired);
    }
    let families = match (&report.error, &report.families) {
        (None, Some(families)) => families,
        (error, _) => return Unknown(UnknownReason::Read(error.unwrap_or(ReadError::Reply))),
    };
    let Some(session_started) = rule.session_started.filter(|start| *start <= mono) else {
        return Unknown(UnknownReason::SessionAge);
    };
    // An export is seen after the rule was created. So a read from before the rule
    // does not count, however the wall clock was set in between.
    let latest = rule.first_exported.max(session_started);
    let Some(read_began) =
        (held.read_began()).filter(|began| *began > latest && report.started_at > rule.created_at)
    else {
        return Unknown(UnknownReason::WaitingForRead);
    };
    let family = if host.is_ipv4() {
        &families.ipv4
    } else {
        &families.ipv6
    };
    let rows = match family {
        ReportFamily::Rows(rows) => rows,
        ReportFamily::Error(error) => return Unknown(UnknownReason::Read(*error)),
    };
    let own =
        |row: &&ReportRow| row.dst == IpNet::from(host) && row.matches.as_ref() == Some(&wanted);
    // An entry that cannot be judged can be about the packets of this rule.
    let hides = |row: &ReportRow| {
        row.dst.contains(&host)
            && (row.matches.as_ref())
                .is_none_or(|m| row.state == RowState::Unclear && m.overlaps(&wanted))
    };
    if rows.iter().any(|row| !own(&row) && hides(row)) {
        return Unknown(UnknownReason::UnreadEntry);
    }
    let mut same = rows.iter().filter(own);
    let Some(row) = same.next() else {
        return if read_began.saturating_duration_since(latest) >= SETTLE {
            RouterVerdict::NotSeen
        } else {
            Unknown(UnknownReason::WaitingForRead)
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
        RowState::Adding => RouterVerdict::Adding,
        RowState::Refused => RouterVerdict::Refused,
        RowState::Installed => RouterVerdict::Matching,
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
    let rate = f64::from(action.traffic_rate_bytes_per_second().ok()?);
    let &(rate, ..) = RATES.iter().find(|known| known.0 as f64 == rate)?;
    let covered = match c.protocol {
        None => dst_ports.is_empty(),
        // No router entry with port 0 was ever read.
        Some(6 | 17) => dst_ports.len() <= 1 && !dst_ports.contains(&0),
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
