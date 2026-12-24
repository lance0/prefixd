//! The preliminary read is not authorization. In READ COMMITTED the statement
//! after the last lock wait can see an end or a new link that the lock missed.
use super::*;
use crate::domain::{RENEWAL_ATTEMPT_MS, RenewalBatch, RenewalPolicy};

macro_rules! due_rules_sql {
    () => {
        concat!("SELECT m.mitigation_id FROM mitigations m
                 WHERE m.pop = $1 AND m.origin_mode = $2 AND m.action_type IN ('police','discard')
                   AND m.deferred_unban_operation_id IS NULL AND m.policy_decision IS NOT NULL
                   AND m.withdrawn_at IS NULL AND m.expires_at <= t + $3 * interval '1 millisecond'
                   AND ", live_rule_sql!("t"))
    };
}

impl Repository {
    pub(super) async fn probe_renewal(
        &self,
        settings: &crate::config::Settings,
        window: jiff::SignedDuration,
    ) -> Result<bool> {
        let mut db = self.bounded_read_connection().await?;
        Ok(sqlx::query_scalar(concat!(
            "WITH timing AS MATERIALIZED (SELECT clock_timestamp() AS t)
             SELECT EXISTS(",
            due_rules_sql!(),
            ") FROM timing"
        ))
        .bind(&settings.pop)
        .bind(settings.mode.as_str())
        .bind(window.as_millis() as f64)
        .fetch_one(&mut *db)
        .await?)
    }

    pub(super) async fn read_renewal_bans(
        &self,
        settings: &crate::config::Settings,
        window: jiff::SignedDuration,
    ) -> Result<(Timestamp, Vec<AttackEvent>)> {
        let mut db = self.bounded_read_connection().await?;
        // A separate statement keeps even the events table lock off idle ticks.
        let (now, ids): (jiff_sqlx::Timestamp, Vec<Uuid>) = sqlx::query_as(concat!(
            "WITH timing AS MATERIALIZED (SELECT clock_timestamp() AS t)
             SELECT t, ARRAY(",
            due_rules_sql!(),
            ") FROM timing"
        ))
        .bind(&settings.pop)
        .bind(settings.mode.as_str())
        .bind(window.as_millis() as f64)
        .fetch_one(&mut *db)
        .await?;
        let now = now.to_jiff();
        if ids.is_empty() {
            return Ok((now, Vec::new()));
        }
        // PostgreSQL prices the correlated unban probe for every attack,
        // even though only links to due rules reach it. Compiling that plan
        // can consume most of a tick's statement budget. Never alter the pool
        // session: this setting ends with the bounded read transaction.
        if matches!(db, ReadConnection::ReadOnly(..)) {
            sqlx::query("SET LOCAL jit = off").execute(&mut *db).await?;
        }
        let events = sqlx::query_as::<_, AttackEvent>(concat!(
            "SELECT e.event_id, e.external_event_id, e.source, ",
            event_time_sql!(),
            " AS event_timestamp, e.ingested_at, e.victim_ip, e.vector, e.protocol,
                    e.bps, e.pps, e.top_dst_ports_json, e.top_src_ports_json, e.confidence,
                    e.action, NULL::jsonb AS raw_details, e.outcome, NULL::text AS outcome_reason,
                    e.outcome_mitigation_ids, NULL::jsonb AS port_coverage,
                    e.ban_admission_pop, e.attack_mode
             FROM events e WHERE e.ban_admission_pop = $1 AND e.attack_mode = $2
               AND e.action = 'ban' AND e.outcome IN ('mitigated','extended','dry_run')
               AND e.outcome_mitigation_ids && $4 AND ",
            open_attack_sql!("$3")
        ))
        .bind(&settings.pop)
        .bind(settings.mode.as_str())
        .bind((now - crate::domain::AttackPolicy::max_age(settings)).to_sqlx())
        .bind(&ids)
        .fetch_all(&mut *db)
        .await?;
        Ok((now, events))
    }

    pub(super) async fn write_renewals(&self, batch: &RenewalBatch<'_>) -> Result<Vec<Mitigation>> {
        let settings = &batch.state.settings;
        let target = batch
            .state
            .verified_speaker_binding()?
            .map(|binding| binding.target_id());
        let db = self.at_deadline(batch.deadline);
        let mut tx = db
            .write_transaction(RENEWAL_ATTEMPT_MS, RENEWAL_ATTEMPT_MS)
            .await?;
        Self::hold_automation(
            &mut tx,
            &[AutomationGate {
                pop: &settings.pop,
                revision: None,
            }],
        )
        .await?;
        let ids: Vec<_> = batch.rules.iter().map(|r| r.rule.mitigation_id).collect();
        // Report a stale controller even when every candidate is busy.
        // The decision also checks for a binding inserted after an empty read.
        let bound: Option<Uuid> = sqlx::query_scalar(
            "SELECT target_id FROM speaker_pop_bindings WHERE pop = $1 FOR SHARE",
        )
        .bind(&settings.pop)
        .fetch_optional(&mut *tx)
        .await?;
        if bound != target {
            return Err(crate::domain::binding_mismatch());
        }
        let locked = sqlx::query_as::<_, MitigationRow>(
            "SELECT * FROM mitigations WHERE pop = $1 AND mitigation_id = ANY($2)
             ORDER BY mitigation_id FOR UPDATE SKIP LOCKED",
        )
        .bind(&settings.pop)
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(Mitigation::from_row)
        .collect::<Result<Vec<_>>>()?;
        // Limit server work again after the row waits. The outer deadline
        // covers the config locks, client decoding and an uncertain COMMIT.
        db.limit_transaction(&mut tx, RENEWAL_ATTEMPT_MS, RENEWAL_ATTEMPT_MS)
            .await?;
        let rows = {
            let policy = RenewalPolicy::read(batch.state).await;
            batch.ensure()?;
            // The step may have shortened during the row wait. Use the
            // preliminary database sample only to skip work, never to grant.
            let Some(window) = policy.window() else {
                return Ok(Vec::new());
            };
            let cutoff = batch.sampled_at + window;
            let sources: Vec<_> = policy
                .sources
                .sources
                .keys()
                .filter(|s| policy.sources.reports_end(s))
                .map(String::as_str)
                .collect();
            let mut rules = Vec::new();
            let mut events = Vec::new();
            let mut steps = Vec::new();
            let mut prefixes = Vec::new();
            for candidate in &batch.rules {
                let m = candidate.rule;
                let Ok(i) = locked.binary_search_by_key(&m.mitigation_id, |row| row.mitigation_id)
                else {
                    continue;
                };
                if &locked[i] != m || m.expires_at > cutoff {
                    continue;
                }
                for ban in &candidate.bans {
                    batch.ensure()?;
                    rules.push(m.mitigation_id);
                    events.push(ban.event_id);
                    steps.push(policy.step(m, ban).map(f64::from));
                    prefixes.push(m.match_criteria.dst_prefix.as_str());
                }
            }
            if rules.is_empty() {
                return Ok(Vec::new());
            }
            let ages = settings.timers.open_attack_max_age_seconds;
            batch.ensure()?;
            sqlx::query_as::<_, MitigationRow>(concat!(
                "/* renewal decision */ WITH timing AS MATERIALIZED (SELECT clock_timestamp() AS t),
                 checked AS (SELECT * FROM unnest($5::uuid[], $6::uuid[], $7::float8[], $8::text[])
                             AS p(r, b, ttl, net)),
                 listing AS MATERIALIZED (
                     SELECT e.event_id, e.ingested_at, unnest(e.outcome_mitigation_ids) AS id
                     FROM events e CROSS JOIN timing
                     WHERE e.ban_admission_pop = $1 AND e.attack_mode = $3 AND e.source = ANY($4)
                       AND e.action = 'ban' AND e.outcome IN ('mitigated','extended','dry_run')
                       AND e.outcome_mitigation_ids && $2
                       AND ", open_attack_sql!("t - make_interval(secs => greatest($9::float8, $10::float8))"), "
                 ), votes AS (
                     SELECT m.mitigation_id AS id, l.event_id, t, m.expires_at, p.ttl, p.net,
                            l.ingested_at + make_interval(secs => CASE m.action_type
                                WHEN 'police' THEN $9::float8 ELSE $10::float8 END) AS stop_at,
                            m.created_at + make_interval(secs => $11) AS life,
                            bool_and(p.b IS NOT NULL) OVER (PARTITION BY l.id) AS complete
                     FROM listing l JOIN mitigations m ON m.mitigation_id = l.id
                     CROSS JOIN timing LEFT JOIN checked p ON p.r = l.id AND p.b = l.event_id
                     WHERE m.pop = $1 AND m.mitigation_id = ANY($2) AND m.origin_mode = $3
                       AND m.action_type IN ('police','discard') AND m.withdrawn_at IS NULL
                       AND m.deferred_unban_operation_id IS NULL AND ", live_rule_sql!("t"), "
                       AND EXISTS (SELECT FROM automation_controls WHERE pop = $1 AND NOT paused)
                       AND (($13::uuid IS NULL AND NOT EXISTS (SELECT FROM speaker_pop_bindings WHERE pop = $1))
                         OR EXISTS (SELECT FROM speaker_pop_bindings WHERE pop = $1 AND target_id = $13))
                 ), winner AS (
                     SELECT DISTINCT ON (id) id, t, expires_at, ttl,
                            least(t + make_interval(secs => ttl), stop_at, life) AS deadline
                     FROM votes WHERE complete AND ttl IS NOT NULL AND stop_at > t
                       AND NOT EXISTS (SELECT FROM safelist WHERE net::inet && prefix::inet)
                     ORDER BY id, stop_at DESC, ttl, event_id
                 )
                 UPDATE mitigations m SET expires_at = w.deadline,
                     updated_at = greatest(w.t, m.updated_at + interval '1 microsecond')
                 FROM winner w WHERE m.mitigation_id = w.id
                   AND w.expires_at - w.t <= interval '0.5 second' * w.ttl
                   AND w.deadline > w.expires_at AND w.deadline - w.t >= make_interval(secs => $12)
                 RETURNING m.*"
            ))
            .bind(&settings.pop).bind(&ids).bind(settings.mode.as_str()).bind(&sources)
            .bind(&rules).bind(&events).bind(&steps).bind(&prefixes)
            .bind(f64::from(ages.police)).bind(f64::from(ages.discard))
            .bind(settings.guardrails.max_lifetime_seconds.map(f64::from))
            .bind(f64::from(settings.timers.min_ttl_seconds)).bind(target)
            .fetch_all(&mut *tx).await?
        };
        let updated = rows
            .into_iter()
            .map(Mitigation::from_row)
            .collect::<Result<Vec<_>>>()?;
        batch.ensure()?;
        self.commit_prepared(
            "renew_rules",
            CommitContext::Batch {
                count: updated.len(),
            },
            tx,
            Some(batch.turn.held()),
        )
        .await?;
        Ok(updated)
    }
}
