//! Offline preview of one specific restore pair. Do not initialize the repository:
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

use std::{collections::BTreeMap, io::Write, time::Duration};

use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{CliError, OutputFormat};

type Time = chrono::DateTime<Utc>;
type Result<T, E = Error> = std::result::Result<T, E>;

// Do not retain a driver, database or deserialization error. It may contain
// credentials or a copy of the value the server refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Error(&'static str);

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

type Counts = BTreeMap<&'static str, usize>;

#[derive(Default, Serialize)]
struct Report {
    source_version: Option<i32>,
    target_version: Option<i32>,
    times: BTreeMap<&'static str, Option<String>>,
    counts: Counts,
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
        self.times.insert(
            key,
            time.map(|t| t.to_rfc3339_opts(SecondsFormat::Micros, true)),
        );
    }
    fn block(&mut self, message: &'static str, id: Option<Uuid>) {
        self.blockers.push(Blocker { message, id });
    }
    fn count(&mut self, key: &'static str, n: usize) {
        self.counts.insert(key, n);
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
        *self.counts.entry(key).or_default() += 1;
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
        if source.max(target).max(host) - source.min(target).min(host) >= chrono::Duration::hours(1)
        {
            self.block("rollback clocks differ by at least one hour", None);
        }
        if self.latest.is_some_and(|d| host <= d) {
            self.block("forced expiry is not past on this host", None);
        }
    }

    fn write(&self, format: OutputFormat, mut writer: impl Write) -> std::io::Result<()> {
        let result = if self.blockers.is_empty() {
            "no blockers found"
        } else {
            "blocked"
        };
        let notice = "preview only; nothing changed";
        let activity = "activity, not backup time";
        let next_action = match (
            self.blockers.is_empty(),
            self.may_be_withdrawn_early.is_empty(),
        ) {
            (true, true) => {
                "Keep both databases isolated. Confirm the final backup independently. This command cannot apply a rollback."
            }
            (false, true) => {
                "Keep both databases isolated. Resolve blockers before repeating the preview."
            }
            (_, false) => {
                "Keep both databases isolated and resolve any blockers. Watch the listed rules after reopening alert delivery. Create a manual rule if one is withdrawn while the attack continues."
            }
        };
        match format {
            OutputFormat::Json => {
                #[derive(Serialize)]
                struct Output<'a> {
                    mode: &'static str,
                    result: &'static str,
                    notice: &'static str,
                    activity: &'static str,
                    next_action: &'static str,
                    #[serde(flatten)]
                    report: &'a Report,
                }
                serde_json::to_writer(
                    &mut writer,
                    &Output {
                        mode: "preview",
                        result,
                        notice,
                        activity,
                        next_action,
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
        "SELECT (SELECT max(timestamp) FROM public.audit_log),
                (SELECT max(ingested_at) FROM public.events),
                max(created_at), max(updated_at) FROM public.mitigations",
    )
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

async fn compare(s: &mut PgConnection, t: &mut PgConnection, out: &mut Report) -> Result<()> {
    let now: Time = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *s)
        .await?;
    let (clock, transaction): (Time, Time) =
        sqlx::query_as("SELECT clock_timestamp(),transaction_timestamp()")
            .fetch_one(&mut *t)
            .await?;
    let host = Utc::now();
    out.time("target_transaction", Some(transaction));
    let (bindings, key) = lineage::compare(s, t, out).await?;
    out.receipt_id = receipt::read(t, &key).await?;
    if out.receipt_id.is_some() {
        // A previous apply needs postcondition verification, not a second plan.
        // This preview-only binary cannot certify an applied database.
        return Err(Error("rollback verification pending"));
    }
    activity(t, out).await?;
    routes::compare(s, t, &bindings, now, transaction, out).await?;
    out.check_clocks(now, clock, host);
    access::compare(s, t, out).await
}

pub(super) async fn preview(format: OutputFormat) -> Result<(), CliError> {
    let mut out = Report::default();
    if let Err(error) = tokio::time::timeout(Duration::from_secs(120), database::preview(&mut out))
        .await
        .unwrap_or(Err(Error("rollback timed out before commit")))
    {
        out.block(error.0, None);
    }
    out.write(format, std::io::stdout().lock())
        .map_err(|_| CliError::failure("cannot write rollback result"))?;
    match out.blockers.first() {
        Some(blocker) => Err(CliError::failure(blocker.message)),
        None => Ok(()),
    }
}
