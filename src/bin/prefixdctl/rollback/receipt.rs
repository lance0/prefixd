//! Only rollback receipts are evidence of a previous apply. In particular,
//! account history is not a substitute for comparing the two databases.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{Error, Result, Time};

pub(super) const INVALID: Error = Error("rollback receipt missing or invalid");

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Live {
    pub(super) before_completion: String,
    pub(super) reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Drain {
    pub(super) status: prefixd::scrubber::DiversionStatus,
    pub(super) had_reason: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Details {
    pub(super) version: u32,
    pub(super) source_version: i32,
    pub(super) target_version: i32,
    pub(super) comparison_time: Time,
    pub(super) transaction_time: Time,
    pub(super) source_fingerprint: String,
    pub(super) target_before: String,
    pub(super) target_after: String,
    pub(super) access_after: String,
    pub(super) routes_after: String,
    pub(super) live: BTreeMap<Uuid, Live>,
    pub(super) draining: BTreeMap<Uuid, Drain>,
    pub(super) counts: BTreeMap<String, u64>,
    pub(super) sequence_floors: BTreeMap<String, i64>,
    pub(super) latest_forced_deadline: Option<Time>,
    pub(super) deadlines: BTreeMap<Uuid, Time>,
    pub(super) pending_operations: BTreeMap<Uuid, Uuid>,
    pub(super) may_be_withdrawn_early: BTreeSet<Uuid>,
    pub(super) checksum: String,
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Details {
    fn validate(&self) -> Result<()> {
        let forced = *self.counts.get("forced").ok_or(INVALID)?;
        let shortened = *self.counts.get("shortened").ok_or(INVALID)?;
        // Only forced deadlines precede comparison. A shortened survivor
        // must still be live at comparison time, even if it expires later.
        let mut latest = None;
        let mut forced_count = 0;
        for &deadline in self.deadlines.values() {
            if deadline == self.comparison_time {
                return Err(INVALID);
            }
            if deadline < self.comparison_time {
                forced_count += 1;
                latest = latest.max(Some(deadline));
            }
        }
        if (self.version, self.source_version, self.target_version) != (1, 28, 27)
            || ![
                &self.source_fingerprint,
                &self.target_before,
                &self.target_after,
                &self.routes_after,
                &self.access_after,
            ]
            .into_iter()
            .all(|s| digest(s))
            || self
                .live
                .values()
                .any(|v| !digest(&v.before_completion) || !digest(&v.reason))
            || self.draining.values().any(|d| !d.status.outstanding())
            || self.deadlines.keys().any(|id| !self.live.contains_key(id))
            || self.sequence_floors.len() != 2
            || ["scrubber_admission_revision", "oidc_sign_in_order"]
                .iter()
                .any(|key| self.sequence_floors.get(*key).is_none_or(|n| *n < 2))
            || forced.checked_add(shortened) != Some(self.deadlines.len() as u64)
            || self.counts.get("pending") != Some(&(self.pending_operations.len() as u64))
            || self.pending_operations.keys().any(|id| {
                self.deadlines
                    .get(id)
                    .is_none_or(|d| *d >= self.comparison_time)
            })
            || forced_count != forced
            || latest != self.latest_forced_deadline
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    audit_id: Uuid,
    timestamp: Time,
    valid: bool,
    target_id: Option<String>,
    details_json: String,
}

pub(super) async fn insert(db: &mut PgConnection, key: &str, mut details: Details) -> Result<Uuid> {
    details.validate()?;
    let id = Uuid::new_v4();
    // Detect damage to counts and other evidence not reconstructible after
    // the purge. This is a consistency check, not authentication of the DBA.
    details.checksum = super::digest(&(id, key, &details))?;
    let encoded = serde_json::to_string(&details).map_err(|_| INVALID)?;
    let inserted: Uuid = sqlx::query_scalar(
        "INSERT INTO public.audit_log
         (audit_id,timestamp,schema_version,actor_type,actor_id,action,target_type,target_id,details_json)
         VALUES ($1,$2,1,'system','prefixdctl','rollback.apply','rollback',$3,$4)
         RETURNING audit_id")
        .bind(id).bind(details.transaction_time).bind(key).bind(encoded)
        .fetch_one(db).await?;
    if inserted != id {
        return Err(super::DIFFER);
    }
    Ok(id)
}

fn current(rows: Vec<Row>, key: &str) -> Result<Option<(Uuid, Details)>> {
    let mut found = None;
    for row in rows {
        let target = row.target_id.as_deref().ok_or(INVALID)?;
        if !row.valid || !target.strip_prefix("v1:").is_some_and(digest) {
            return Err(INVALID);
        }
        let mut details: Details = serde_json::from_str(&row.details_json).map_err(|_| INVALID)?;
        details.validate()?;
        let checksum = std::mem::take(&mut details.checksum);
        if row.timestamp != details.transaction_time
            || super::digest(&(row.audit_id, target, &details))? != checksum
        {
            return Err(INVALID);
        }
        if target == key && found.replace((row.audit_id, details)).is_some() {
            return Err(INVALID);
        }
    }
    Ok(found)
}

pub(super) async fn read(db: &mut PgConnection, key: &str) -> Result<Option<(Uuid, Details)>> {
    let rows = sqlx::query_as("SELECT audit_id,timestamp,target_id,details_json,
        (schema_version=1 AND actor_type='system' AND actor_id IS NOT DISTINCT FROM 'prefixdctl'
         AND action='rollback.apply' AND target_type IS NOT DISTINCT FROM 'rollback') AS valid
        FROM public.audit_log WHERE action='rollback.apply' OR target_type='rollback' OR target_id=$1")
        .bind(key).fetch_all(db).await?;
    current(rows, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: &str) -> Row {
        let mut row = Row {
            audit_id: Uuid::from_u128(71),
            timestamp: "2026-12-01T01:00:00Z".parse().unwrap(),
            valid: true,
            target_id: Some(key.to_owned()),
            details_json: serde_json::json!({
                "version":1, "source_version":28, "target_version":27,
                "comparison_time":"2026-12-01T01:00:00.000000Z",
                "transaction_time":"2026-12-01T01:00:00.000000Z",
                "routes_after":"e".repeat(64), "access_after":"f".repeat(64),
                "may_be_withdrawn_early":[], "checksum":"",
                "source_fingerprint":"a".repeat(64),
                "target_before":"b".repeat(64),
                "target_after":"c".repeat(64),
                "counts":{"forced":1,"shortened":0,"pending":0},
                "sequence_floors":{"oidc_sign_in_order":6,"scrubber_admission_revision":2},
                "latest_forced_deadline":"2026-12-01T00:00:00.000000Z",
                "deadlines":{Uuid::from_u128(2).to_string():"2026-12-01T00:00:00.000000Z"},
                "pending_operations":{}, "draining":{},
                "live":{Uuid::from_u128(2).to_string():{"before_completion":"b".repeat(64),"reason":"c".repeat(64)}}
            })
            .to_string(),
        };
        let mut details: Details = serde_json::from_str(&row.details_json).unwrap();
        details.checksum = super::super::digest(&(row.audit_id, key, &details)).unwrap();
        row.details_json = serde_json::to_string(&details).unwrap();
        row
    }

    fn lookup(rows: Vec<Row>, key: &str) -> Result<Option<Uuid>> {
        current(rows, key).map(|entry| entry.map(|(id, _)| id))
    }

    #[test]
    fn pending_operations_require_forced_deadlines() {
        let mut details: Details = serde_json::from_str(&row("unused").details_json).unwrap();
        let forced = Uuid::from_u128(2);
        let shortened = Uuid::from_u128(3);
        let operation = Uuid::from_u128(4);
        details.live.insert(
            shortened,
            Live {
                before_completion: "b".repeat(64),
                reason: "c".repeat(64),
            },
        );
        details.deadlines.insert(
            shortened,
            details.comparison_time + jiff::SignedDuration::from_mins(1),
        );
        details.counts.insert("pending".into(), 1);
        details.counts.insert("shortened".into(), 1);
        details.pending_operations.insert(forced, operation);
        assert_eq!(details.validate(), Ok(()));
        details.pending_operations.remove(&forced);
        details.pending_operations.insert(shortened, operation);
        assert_eq!(details.validate(), Err(INVALID));
    }

    #[test]
    fn latest_forced_deadline_excludes_shortened_survivors() {
        let mut details: Details = serde_json::from_str(&row("unused").details_json).unwrap();
        let earlier = details.comparison_time - jiff::SignedDuration::from_hours(2);
        for id in [3, 4] {
            details.live.insert(
                Uuid::from_u128(id),
                Live {
                    before_completion: "b".repeat(64),
                    reason: "c".repeat(64),
                },
            );
        }
        details.deadlines.insert(Uuid::from_u128(3), earlier);
        details.deadlines.insert(
            Uuid::from_u128(4),
            details.comparison_time + jiff::SignedDuration::from_mins(1),
        );
        details.counts.insert("forced".into(), 2);
        details.counts.insert("shortened".into(), 1);
        assert_eq!(details.validate(), Ok(()));
        details.latest_forced_deadline = Some(earlier);
        assert_eq!(details.validate(), Err(INVALID));
        details.latest_forced_deadline = details.deadlines.values().copied().max();
        assert_eq!(details.validate(), Err(INVALID));
        details.latest_forced_deadline = Some(details.deadlines[&Uuid::from_u128(2)]);
        details
            .deadlines
            .insert(Uuid::from_u128(4), details.comparison_time);
        assert_eq!(details.validate(), Err(INVALID));
        details.deadlines.insert(
            Uuid::from_u128(4),
            details.comparison_time + jiff::SignedDuration::from_mins(1),
        );
        details.counts.insert("forced".into(), 1);
        details.counts.insert("shortened".into(), 2);
        assert_eq!(details.validate(), Err(INVALID));
    }

    /// The checksum covers the text of each time, so writing other digits for
    /// the same instant would refuse every receipt already stored.
    #[test]
    fn a_stored_receipt_keeps_its_checksum() {
        let key = format!("v1:{}", "d".repeat(64));
        let mut row = row(&key);
        row.timestamp = "2026-12-01T01:00:00.123400Z".parse().unwrap();
        row.details_json = row
            .details_json
            .replace("2026-12-01T01:00:00Z", "2026-12-01T01:00:00.123400Z")
            .replace("2026-12-01T00:00:00Z", "2026-12-01T00:00:00.120Z");
        let mut details: serde_json::Value = serde_json::from_str(&row.details_json).unwrap();
        details["checksum"] =
            "4789e5e23d7a59fd1baaafde9da8726434fa1fd77c439744fc7102f7e87cccad".into();
        row.details_json = details.to_string();
        assert_eq!(lookup(vec![row], &key), Ok(Some(Uuid::from_u128(71))));
    }

    #[test]
    fn distinguish_prior_upgrade_and_reject_duplicate_or_invalid_receipts() {
        let key = format!("v1:{}", "d".repeat(64));
        let old = format!("v1:{}", "e".repeat(64));
        assert_eq!(lookup(vec![row(&old)], &key), Ok(None));
        assert_eq!(
            lookup(vec![row(&old), row(&key)], &key),
            Ok(Some(Uuid::from_u128(71)))
        );
        assert_eq!(lookup(vec![row(&key), row(&key)], &key), Err(INVALID));
        let mut bad = row(&key);
        bad.valid = false;
        assert_eq!(lookup(vec![bad], &key), Err(INVALID));
        for (field, value) in [
            ("source_version", serde_json::json!(27)),
            ("target_after", serde_json::json!("canary")),
            ("sequence_floors", serde_json::json!({})),
            (
                "counts",
                serde_json::json!({"forced":0,"shortened":0,"pending":0}),
            ),
            ("latest_forced_deadline", serde_json::Value::Null),
        ] {
            let mut bad = row(&key);
            let mut details: serde_json::Value = serde_json::from_str(&bad.details_json).unwrap();
            details[field] = value;
            bad.details_json = details.to_string();
            assert_eq!(lookup(vec![bad], &key), Err(INVALID), "{field}");
        }
    }
}
