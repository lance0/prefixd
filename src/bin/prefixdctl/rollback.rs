//! Rollback of one specific restore pair. Do not initialize the repository:
//! its bootstrap would upgrade the very database we are trying to inspect.
#[path = "rollback/access.rs"]
mod access;
#[path = "rollback/database.rs"]
mod database;
#[path = "rollback/lineage.rs"]
mod lineage;
#[path = "rollback/receipt.rs"]
mod receipt;
#[path = "rollback/routes.rs"]
mod routes;
#[path = "rollback/schema.rs"]
mod schema;
#[cfg(test)]
#[path = "rollback/tests.rs"]
mod tests;

use std::{collections::BTreeMap, io::Write};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{CliError, OutputFormat};

/// A stored time. Its JSON text goes into digests that a receipt keeps, so it
/// must not change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, sqlx::Type, Deserialize)]
#[sqlx(transparent)]
#[serde(from = "Timestamp")]
struct Time(jiff_sqlx::Timestamp);

impl Time {
    fn jiff(self) -> Timestamp {
        self.0.to_jiff()
    }
}

impl From<Timestamp> for Time {
    fn from(time: Timestamp) -> Self {
        Self(time.into())
    }
}

#[cfg(test)]
impl std::str::FromStr for Time {
    type Err = jiff::Error;
    fn from_str(text: &str) -> Result<Self, jiff::Error> {
        text.parse().map(|time: Timestamp| time.into())
    }
}

impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        prefixd::time::stored::serialize(&self.jiff(), serializer)
    }
}

impl std::ops::Add<SignedDuration> for Time {
    type Output = Self;
    fn add(self, duration: SignedDuration) -> Self {
        (self.jiff() + duration).into()
    }
}

impl std::ops::Sub<SignedDuration> for Time {
    type Output = Self;
    fn sub(self, duration: SignedDuration) -> Self {
        (self.jiff() - duration).into()
    }
}

type Result<T, E = Error> = std::result::Result<T, E>;

// Do not retain a driver, database or deserialization error. It may contain
// credentials or a copy of the value the server refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Error(&'static str);

const DIFFER: Error = Error("rollback counts or postconditions differ");
const DRIFT: Error = Error("rollback state differs from receipt");
const PENDING: Error = Error("rollback verification pending");
const FAILED: Error = Error("rollback verification failed");
const UNKNOWN: Error = Error("rollback commit outcome unknown");
const RECOVER: &str = "Keep both databases isolated and all controllers stopped until the outcome is known. Repeat prefixdctl rollback --commit.";

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    #[default]
    Preview,
    Commit,
    Verify,
}

fn digest(value: &impl Serialize) -> Result<String> {
    use sha2::{Digest, Sha256};
    // JSON arrays and objects delimit typed values. Stream the canonical
    // projection into the digest rather than retaining a second inventory.
    struct Sink(Sha256, u64);
    impl Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            self.1 += bytes.len() as u64;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut sink = Sink(Sha256::new().chain_update(b"prefixd.rollback.v1\0"), 0);
    serde_json::to_writer(&mut sink, value).map_err(|_| DIFFER)?;
    Ok(hex::encode(
        sink.0.chain_update(sink.1.to_be_bytes()).finalize(),
    ))
}

#[derive(Serialize)]
struct Blocker {
    message: &'static str,
    id: Option<Uuid>,
}

#[derive(Serialize)]
struct Warning {
    pop: String,
    id: Uuid,
}

#[derive(Serialize)]
struct ControllerWarning {
    pop: String,
    message: &'static str,
}

type Counts = BTreeMap<&'static str, usize>;

#[derive(Default, Serialize)]
struct Report {
    #[serde(skip)]
    mode: Mode,
    #[serde(skip)]
    repeated: bool,
    #[serde(skip)]
    missing_receipt: bool,
    #[serde(skip)]
    fence_advice: Option<String>,
    #[serde(skip)]
    access_failed: bool,
    warnings: Vec<ControllerWarning>,
    desired: BTreeMap<String, Vec<Uuid>>,
    outstanding: BTreeMap<String, Vec<Uuid>>,
    source_version: Option<i32>,
    target_version: Option<i32>,
    times: BTreeMap<&'static str, Option<String>>,
    counts: BTreeMap<String, usize>,
    blockers: Vec<Blocker>,
    per_pop: BTreeMap<String, Counts>,
    may_be_withdrawn_early: Vec<Warning>,
    sequence_floors: BTreeMap<&'static str, i64>,
    receipt_id: Option<Uuid>,
    #[serde(skip)]
    latest: Option<Time>,
}

impl Report {
    fn time(&mut self, key: &'static str, time: Option<Time>) {
        self.times
            .insert(key, time.map(|time| format!("{:.6}", time.jiff())));
    }
    fn block(&mut self, message: &'static str, id: Option<Uuid>) {
        self.blockers.push(Blocker { message, id });
    }
    fn count(&mut self, key: &'static str, n: usize) {
        self.counts.insert(key.to_owned(), n);
    }
    fn floor(&mut self, key: &'static str, n: i64) {
        self.sequence_floors.insert(key, n);
    }
    fn warn(&mut self, pop: &str, id: Uuid) {
        self.may_be_withdrawn_early.push(Warning {
            pop: pop.to_owned(),
            id,
        });
    }
    fn route(&mut self, pop: &str, key: &'static str) {
        if let Some(n) = self.counts.get_mut(key) {
            *n += 1;
        } else {
            self.count(key, 1);
        }
        if let Some(counts) = self.per_pop.get_mut(pop) {
            *counts.entry(key).or_default() += 1;
        } else {
            self.per_pop
                .insert(pop.to_owned(), BTreeMap::from([(key, 1)]));
        }
    }
    fn force(&mut self, deadline: Time) {
        self.latest = Some(self.latest.map_or(deadline, |d| d.max(deadline)));
    }
    fn check_clocks(&mut self, source: Time, target: Time, host: Time) {
        self.time("comparison", Some(source));
        self.time("target_clock", Some(target));
        self.time("host_clock", Some(host));
        self.time("latest_forced_deadline", self.latest);
        if source.max(target).max(host).jiff() - source.min(target).min(host).jiff()
            >= SignedDuration::from_hours(1)
        {
            self.block("rollback clocks differ by at least one hour", None);
        }
        if self.latest.is_some_and(|d| host <= d) {
            self.block("forced expiry is not past on this host", None);
        }
    }

    fn write(&self, format: OutputFormat, mut writer: impl Write) -> std::io::Result<()> {
        let (mode, notice) = match self.mode {
            Mode::Preview => ("preview", "preview only; nothing changed"),
            Mode::Commit => ("commit", "rollback commit"),
            Mode::Verify => ("verify", "read-only database verification"),
        };
        let activity = "activity, not backup time";
        let (result, next) = if self.blockers.iter().any(|b| b.message == UNKNOWN.0) {
            (UNKNOWN.0, RECOVER)
        } else if let Some(advice) = self.fence_advice.as_deref() {
            ("blocked", advice)
        } else if self.missing_receipt {
            (
                "blocked",
                "Verification requires a known commit and active old controllers. If startup has not begun, keep both databases isolated and repeat prefixdctl rollback --commit. Never start the old controller on an unknown outcome.",
            )
        } else if !self.blockers.is_empty() {
            (
                "blocked",
                match self.mode {
                    Mode::Verify => {
                        "Keep ingress closed. Investigate discrepancies and pending work. Repeat prefixdctl rollback verify after reconciliation."
                    }
                    _ => {
                        "Keep both databases isolated. Resolve blockers before repeating the preview. Never start the old controller on an unknown outcome."
                    }
                },
            )
        } else if self.mode == Mode::Verify {
            (
                "rollback verified",
                "Check speaker state and access in isolation before reopening. Database convergence does not prove enforcement.",
            )
        } else if self.repeated || self.mode == Mode::Commit {
            (
                if self.repeated {
                    "already applied; 0 changes"
                } else {
                    "rollback applied"
                },
                "Confirm the receipt and clock gate on every host before old startup. Keep ingress closed through reconciliation and prefixdctl rollback verify.",
            )
        } else {
            (
                "no blockers found",
                "Keep both databases isolated. Confirm the final backup independently before prefixdctl rollback --commit.",
            )
        };
        let next_action = if self.access_failed {
            std::borrow::Cow::Owned(format!(
                "Investigate the access verification failure before reopening ingress. {next}"
            ))
        } else if self.may_be_withdrawn_early.is_empty() || !self.blockers.is_empty() {
            std::borrow::Cow::Borrowed(next)
        } else {
            std::borrow::Cow::Owned(format!(
                "{next} Watch the listed rules after reopening alert delivery. Create a manual rule if one is withdrawn while the attack continues."
            ))
        };
        match format {
            OutputFormat::Json => {
                #[derive(Serialize)]
                struct Output<'a> {
                    mode: &'static str,
                    result: &'static str,
                    notice: &'static str,
                    activity: &'static str,
                    next_action: &'a str,
                    #[serde(flatten)]
                    report: &'a Report,
                }
                serde_json::to_writer(
                    &mut writer,
                    &Output {
                        mode,
                        result,
                        notice,
                        activity,
                        next_action: &next_action,
                        report: self,
                    },
                )?;
                writeln!(writer)?;
            }
            OutputFormat::Table => {
                writeln!(writer, "{notice}: {result}")?;
                if let (Some(s), Some(t)) = (self.source_version, self.target_version) {
                    writeln!(writer, "source {s:03}  target {t:03}")?;
                }
                writeln!(writer, "UTC ({activity})")?;
                for (name, value) in &self.times {
                    writeln!(writer, "  {name:<32} {}", value.as_deref().unwrap_or("-"))?;
                }
                for (name, count) in &self.counts {
                    writeln!(writer, "{name:<34} {count}")?;
                }
                for (pop, counts) in &self.per_pop {
                    write!(writer, "POP {pop}")?;
                    for (key, n) in counts {
                        write!(writer, "  {key}={n}")?;
                    }
                    writeln!(writer)?;
                }
                for (name, n) in &self.sequence_floors {
                    writeln!(writer, "sequence floor {name}: {n}")?;
                }
                for (label, rows) in [
                    ("desired", &self.desired),
                    ("outstanding", &self.outstanding),
                ] {
                    for (pop, ids) in rows {
                        for id in ids {
                            writeln!(writer, "{label}: {pop} {id}")?;
                        }
                    }
                }
                if let Some(id) = self.receipt_id {
                    writeln!(writer, "receipt: {id}")?;
                }
                for b in &self.blockers {
                    write!(writer, "blocked: {}", b.message)?;
                    if let Some(id) = b.id {
                        write!(writer, " ({id})")?;
                    }
                    writeln!(writer)?;
                }
                for warning in &self.warnings {
                    writeln!(writer, "warning: POP {}: {}", warning.pop, warning.message)?;
                }
                for w in &self.may_be_withdrawn_early {
                    writeln!(writer, "may be withdrawn early: {} {}", w.pop, w.id)?;
                }
                writeln!(writer, "{next_action}")?;
            }
        }
        writer.flush()
    }
}

async fn activity(db: &mut PgConnection, out: &mut Report) -> Result<()> {
    type Activity = (Option<Time>, Option<Time>, Option<Time>, Option<Time>);
    let (audit, ingestion, creation, update): Activity = sqlx::query_as(
        "SELECT (SELECT max(timestamp) FROM public.audit_log WHERE audit_id IS DISTINCT FROM $1),
                (SELECT max(ingested_at) FROM public.events),
                max(created_at), max(updated_at) FROM public.mitigations",
    )
    .bind(out.receipt_id)
    .fetch_one(db)
    .await?;
    out.time("target_audit", audit);
    out.time("target_event_ingestion", ingestion);
    out.time("target_mitigation_creation", creation);
    out.time("target_mitigation_update", update);
    out.time(
        "target_latest_activity",
        audit.max(ingestion).max(creation).max(update),
    );
    Ok(())
}

async fn fingerprint(db: &mut PgConnection, source: bool, exclude: Option<Uuid>) -> Result<String> {
    let activity: Option<(i64, Option<Time>, i64, Option<Time>)> = if source {
        None
    } else {
        Some(
            sqlx::query_as(
                "SELECT count(*),max(timestamp),(SELECT count(*) FROM public.events),
             (SELECT max(ingested_at) FROM public.events)
             FROM public.audit_log WHERE audit_id IS DISTINCT FROM $1",
            )
            .bind(exclude)
            .fetch_one(&mut *db)
            .await?,
        )
    };
    digest(&(
        lineage::fingerprint(db).await?,
        routes::fingerprint(db, source).await?,
        access::fingerprint(db, source).await?,
        activity,
    ))
}

// Only a fresh, fully checked write returns an ID to the COMMIT boundary.
// A receipt lookup, blocked comparison or preview always rolls back.
async fn compare(
    s: &mut PgConnection,
    t: &mut PgConnection,
    out: &mut Report,
) -> Result<Option<Uuid>> {
    let now: Time = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *s)
        .await?;
    let (clock, transaction): (Time, Time) =
        sqlx::query_as("SELECT clock_timestamp(),transaction_timestamp()")
            .fetch_one(&mut *t)
            .await?;
    let host = Time::from(Timestamp::now());
    out.time("target_transaction", Some(transaction));
    let (bindings, key) = lineage::compare(s, t, out).await?;
    let prior = receipt::read(t, &key).await.inspect_err(|error| {
        out.missing_receipt = out.mode == Mode::Verify && *error == receipt::INVALID;
    })?;
    out.receipt_id = prior.as_ref().map(|(id, _)| *id);
    activity(t, out).await?;
    if let Some((id, details)) = prior {
        out.latest = details.latest_forced_deadline;
        out.check_clocks(now, clock, host);
        out.time("comparison", Some(details.comparison_time));
        out.time("source_clock", Some(now));
        out.time("target_transaction", Some(details.transaction_time));
        for key in ["scrubber_admission_revision", "oidc_sign_in_order"] {
            out.floor(key, details.sequence_floors[key]);
        }
        if !out.blockers.is_empty()
            || fingerprint(s, true, None).await? != details.source_fingerprint
        {
            return Err(DRIFT);
        }
        if out.mode == Mode::Verify {
            // Access checks can record per-account blockers as well as a global
            // failure. Report both before a pending route error reaches stderr.
            let routes = routes::verify(s, t, &bindings, &details, host.max(clock), out).await;
            let before_access = out.blockers.len();
            if let Err(error) = access::verify(s, t, &details, out).await {
                out.block(error.0, None);
            }
            out.access_failed = out.blockers.len() != before_access;
            routes?;
        } else {
            if fingerprint(t, false, Some(id)).await? != details.target_after {
                return Err(DRIFT);
            }
            access::repeat(s, t, &details, out).await?;
            routes::repeat(s, t, &bindings, &details, out).await?;
            out.counts = details
                .counts
                .into_iter()
                .map(|(k, n)| Ok((k, usize::try_from(n).map_err(|_| DRIFT)?)))
                .collect::<Result<_>>()?;
            out.repeated = true;
        }
        return Ok(None);
    }
    if out.mode == Mode::Verify {
        out.missing_receipt = true;
        return Err(receipt::INVALID);
    }
    let routes = routes::compare(s, t, &bindings, now, transaction, out).await?;
    out.check_clocks(now, clock, host);
    let access = access::compare(s, t, transaction, out).await?;
    if out.mode != Mode::Commit || !out.blockers.is_empty() {
        return Ok(None);
    }
    let source_fingerprint = fingerprint(s, true, None).await?;
    let target_before = fingerprint(t, false, None).await?;
    routes.apply(t).await?;
    access.apply(t).await?;
    routes.check(t).await?;
    access.check(t).await?;
    let (routes_after, live, draining) = routes::stable(t).await?;
    let details = receipt::Details {
        version: 1,
        source_version: 28,
        target_version: 27,
        comparison_time: now,
        transaction_time: transaction,
        source_fingerprint,
        target_before,
        target_after: fingerprint(t, false, None).await?,
        access_after: access::stable(t).await?,
        routes_after,
        live,
        draining,
        counts: out
            .counts
            .iter()
            .map(|(key, n)| (key.clone(), *n as u64))
            .collect(),
        sequence_floors: out
            .sequence_floors
            .iter()
            .map(|(&key, &n)| (key.to_owned(), n))
            .collect(),
        latest_forced_deadline: out.latest,
        deadlines: routes.deadlines,
        pending_operations: routes.pending_operations,
        may_be_withdrawn_early: out.may_be_withdrawn_early.iter().map(|w| w.id).collect(),
        checksum: String::new(),
    };
    receipt::insert(t, &key, details).await.map(Some)
}

pub(super) async fn run(mode: Mode, format: OutputFormat) -> Result<(), CliError> {
    let mut out = Report {
        mode,
        ..Default::default()
    };
    if let Err(error) = database::run(&mut out).await {
        out.block(error.0, None);
    }
    out.write(format, std::io::stdout().lock())
        .map_err(|_| CliError::failure(if mode == Mode::Commit {
            "cannot write rollback result; keep both databases isolated and repeat prefixdctl rollback --commit"
        } else { "cannot write rollback result" }))?;
    match out.blockers.first() {
        Some(blocker) => Err(CliError::failure(blocker.message)),
        None => Ok(()),
    }
}
