use async_trait::async_trait;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use serde::Serialize;
use sqlx::{Connection as _, FromRow, PgConnection, PgPool, Row};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;

use super::{
    ListParams, MitigationListParams, MitigationListRow, MitigationSort, NotificationPreferences,
    PendingWithdrawal, QuotaUsage, RepositoryTrait, UnbanReplay, WithdrawalBacklog,
};
use crate::config::{BlackholeConfig, QuotasConfig};
use crate::correlation::engine::{
    CorroboratingSignal, EventDimensions, SignalGroup, SignalGroupEvent, SignalGroupFilter,
};
use crate::domain::{
    AccessWriter, ActingSession, ActionType, ApiToken, AttackEvent, AttackScope, AutomationControl,
    AutomationGate, ClaimedOidcLogin, MAX_ATTACK_AGE, Mitigation, MitigationRow, MitigationStatus,
    NewOidcGrant, NewOidcLogin, OidcGrant, OidcLoginSecrets, OperationsIncident,
    OperationsIncidentTransition, Operator, OperatorRole, PausedEvent, Sha256Hash, SsoAccount,
    WithdrawalBatchOutcome, WithdrawalConflict, WithdrawalRequest,
};
use crate::error::{ConflictCause, GuardrailError, PrefixdError, Result, UnauthorizedCause};
use crate::observability::{ActorType, AuditEntry, CreationActor, metrics::ROW_PARSE_ERRORS};

/// One pass can commit this many expired groups and this many cache rows.
pub(crate) const EXPIRY_BATCH: i64 = 10_000;

/// The ends of attacks in one transaction. One pass stores this many that reached
/// their maximum age.
pub(crate) const ATTACK_END_BATCH: i64 = 1_000;

/// `event_timestamp` of an event, which a detector chooses. PostgreSQL holds later
/// times than `Timestamp`, and one that does not decode would fail its whole page.
/// A stored later time, which only an earlier version accepted, reads as this one.
macro_rules! event_time_sql {
    () => {
        concat!("LEAST(event_timestamp, '", latest_event_time!(), "')")
    };
}

/// `Timestamp::MAX` in PostgreSQL's microseconds.
macro_rules! latest_event_time {
    () => {
        "9999-12-30T22:00:00.999999Z"
    };
}

/// The outcomes of an event `e` that links rules its attack holds. The same list
/// as `EventOutcome::holds_rules`.
macro_rules! rule_outcomes_sql {
    () => {
        "e.outcome IN ('mitigated', 'extended', 'covered', 'dry_run')"
    };
}

/// A rule `m` that is active, before its deadline at the bound time and without
/// a pending withdrawal, whether or not the expiry check has run (ADR 045).
macro_rules! live_rule_sql {
    ($now:literal) => {
        concat!(
            "(m.status IN ('active', 'escalated') AND m.expires_at > ",
            $now,
            " AND NOT EXISTS (SELECT 1 FROM withdrawal_requests pending
                 WHERE pending.mitigation_id = m.mitigation_id AND pending.completed_at IS NULL))"
        )
    };
}

/// An attack `e` received after the bound time, which is a day ago at most, and
/// without a row in `attack_ends` (ADR 045). It locks nothing.
macro_rules! unended_sql {
    ($after:literal) => {
        concat!(
            "e.attack_mode IS NOT NULL AND e.ingested_at > ",
            $after,
            " AND NOT EXISTS (SELECT 1 FROM attack_ends a WHERE a.event_id = e.event_id)"
        )
    };
}

/// A stored unban `u` with the ID and the victim of ban `e`. An empty ID is none and
/// pairs nothing. It ends the attack also
/// when it was stored first, up to `MAX_ATTACK_AGE` earlier, or in a transaction
/// that did not see the ban (ADR 045). The address and the time are written so that
/// no index fits them. With old statistics PostgreSQL chose one, and then read all
/// events of an address or a source for each attack instead of those with one ID.
macro_rules! own_unban_sql {
    () => {
        "u.source = e.source AND u.external_event_id = e.external_event_id
         AND e.external_event_id <> ''
         AND u.action = 'unban' AND u.unban_pop = e.ban_admission_pop
         AND u.unban_target_ids IS NOT NULL
         AND prefixd_victim_inet(u.victim_ip) IS NOT DISTINCT FROM prefixd_victim_inet(e.victim_ip)
         AND u.ingested_at + interval '24 hours' >= e.ingested_at"
    };
}

/// The column of [`UnbanSelection::providers`]: no unban ends such a rule (ADR 029).
/// A pending withdrawal wins.
macro_rules! provider_rules_sql {
    ($now:literal) => {
        concat!(
            "ARRAY(SELECT m.mitigation_id FROM mitigations m
                   WHERE (m.victim_ip = $1 OR prefixd_victim_inet(m.victim_ip) = ANY($4::inet[]))
                     AND m.pop = $2 AND m.upstreams IS NOT NULL AND ",
            live_rule_sql!($now),
            ") AS providers"
        )
    };
}

/// The live rules `m` that an unban from source $3 on POP $2 ends for victim $1,
/// whose lookup keys are $4, or that a resolution ($5) or an outgoing unban ($6)
/// could end. See `LiveRules`.
macro_rules! live_rules_of_source_sql {
    () => {
        "FROM mitigations m
         JOIN events e ON e.event_id = m.triggering_event_id
         LEFT JOIN events l ON ($5 OR $6) AND l.event_id = m.last_event_id AND l.source = $3
         WHERE (m.victim_ip = $1 OR prefixd_victim_inet(m.victim_ip) = ANY($4::inet[]))
           AND m.pop = $2 AND e.source = $3
           AND m.status IN ('active', 'escalated')
           -- Fall back to the triggering report only for a different writer,
           -- not for an undirected report from this source.
           AND (NOT $6 OR (CASE WHEN l.event_id IS NULL
               THEN e.schema_version = 2 AND e.raw_details #>> '{_prefixd,direction}' = 'incoming'
               ELSE l.schema_version = 2 AND l.raw_details #>> '{_prefixd,direction}' = 'incoming'
               END) IS NOT TRUE)
           AND (NOT $5 OR (l.event_id IS NOT NULL
                 AND (l.vector IN ('unknown', m.vector)
                   OR (l.vector IN ('udp_flood', 'udp_amplification')
                     AND m.vector IN ('udp_flood', 'udp_amplification')))
                 AND NOT EXISTS (
                   SELECT 1 FROM events u
                   WHERE u.source = $3 AND u.external_event_id = l.external_event_id
                     AND l.external_event_id <> ''
                     AND u.action = 'unban' AND u.unban_pop = $2
                     AND u.unban_target_ids IS NOT NULL)
                 AND NOT EXISTS (
                   SELECT 1 FROM attack_ends a
                   WHERE a.event_id = l.event_id)))"
    };
}

/// Canonical Alertmanager/Grafana event ID `"{fingerprint}:{startsAt:.9}"` at
/// or before an end time. The range drives `events_source_external_ban_key`;
/// `starts_with` excludes neighbor prefixes under non-C collations; the
/// anchored 30-byte UTC timestamp regex excludes non-timestamp suffixes.
macro_rules! fingerprint_id_sql {
    ($col:expr, $prefix:literal, $lower:literal, $upper:literal) => {
        concat!(
            $col,
            " >= ",
            $lower,
            " AND ",
            $col,
            " <= ",
            $upper,
            " AND starts_with(",
            $col,
            ", ",
            $prefix,
            ") AND substring(",
            $col,
            " FROM char_length(",
            $prefix,
            ") + 1) ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{9}Z$'"
        )
    };
}

/// What an unban like `ObservedUnban` selects from its own source, and the attacks
/// that it ends: every unended one that matches, whatever its answer was.
macro_rules! unban_selection_sql {
    () => {
        concat!(
            "WITH episode_ban AS (
                 SELECT b.event_id FROM events b
                 WHERE $8::text IS NOT NULL
                   AND b.source = $3 AND b.external_event_id = $8 AND b.action = 'ban'
                 ORDER BY b.ingested_at DESC, b.event_id DESC LIMIT 1
             ), selected AS (
                 SELECT m.mitigation_id, m.created_at ",
            live_rules_of_source_sql!(),
            // An unknown stored vector stays selected, so that reading the rule
            // refuses the unban instead of leaving it out.
            "      AND m.vector <> ALL($7)
                   AND ($8::text IS NULL
                        OR m.last_event_id = (SELECT event_id FROM episode_ban)
                        OR ($11::text IS NOT NULL
                            AND m.last_event_id IN (
                                SELECT b.event_id FROM events b
                                WHERE b.source = $3 AND b.action = 'ban'
                                  AND (b.ban_admission_pop = $2 OR b.ban_admission_pop IS NULL)
                                  AND ",
            fingerprint_id_sql!("b.external_event_id", "$11", "$12", "$13"),
            ")))
             ), ending AS (
                 -- The index on the address finds them.
                 SELECT e.event_id FROM events e
                 WHERE ",
            unended_sql!("$9"),
            "      AND e.ban_admission_pop = $2 AND e.source = $3
                   AND prefixd_victim_inet(e.victim_ip) = prefixd_victim_inet($1)
                   AND CASE WHEN $8 IS NOT NULL THEN
                         e.external_event_id = $8
                         OR ($11::text IS NOT NULL
                             AND ",
            fingerprint_id_sql!("e.external_event_id", "$11", "$12", "$13"),
            ")
                       ELSE e.vector = ANY($10)
                            AND (NOT $6 OR (e.raw_details #>> '{_prefixd,direction}')
                                 IS DISTINCT FROM 'incoming') END
             )"
        )
    };
}

/// An attack `e` that counts today: of mode $15 and a source in $14, and received
/// after $16. Test `open_attack_sql` too.
macro_rules! current_attack_sql {
    () => {
        "e.ban_admission_pop = $2 AND e.attack_mode = $15 AND e.source = ANY($14)
         AND e.ingested_at > $16"
    };
}

/// `unended_sql`, and without a stored unban of the same ID. OFFSET 0 keeps that a
/// lookup for each attack: as a join it could read a whole index each time.
macro_rules! open_attack_sql {
    ($after:literal) => {
        concat!(
            unended_sql!($after),
            " AND NOT EXISTS (SELECT 1 FROM events u WHERE ",
            own_unban_sql!(),
            " OFFSET 0)"
        )
    };
}

mod renewal;

pub(super) fn check_active_quota(quota_type: &str, current: u32, max: u32) -> Result<()> {
    check_room(quota_type, current, 1, max)
}

/// Room for `rules` more router rules; a return-leg pair needs two.
pub(super) fn check_room(quota_type: &str, current: u32, rules: u32, max: u32) -> Result<()> {
    if current.saturating_add(rules) > max {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::QuotaExceeded {
                quota_type: quota_type.into(),
                current,
                max,
            },
        ));
    }
    Ok(())
}

/// One page of rules. `$after` and `$order` belong together: which rows come after the cursor, and
/// the order that says so.
macro_rules! mitigation_page_sql {
    ($after:literal, $order:literal) => {
        concat!(
            r#"
            SELECT m.mitigation_id, m.scope_hash, m.pop, m.customer_id, m.service_id, m.victim_ip,
                   m.vector, m.match_json, m.action_type, m.action_params_json, m.status,
                   m.created_at, m.updated_at, m.expires_at, m.withdrawn_at,
                   m.triggering_event_id, m.last_event_id, m.escalated_from_id, m.reason,
                   m.rejection_reason, m.acknowledged_at, m.acknowledged_by, m.signal_group_id,
                   m.origin_mode, m.unban_hold_requested_until, m.deferred_unban_operation_id,
                   m.deferred_unban_event_id, m.deferred_unban_source,
                   m.deferred_unban_actor_type, m.deferred_unban_actor, m.deferred_unban_reason,
                   m.deferred_unban_at, m.policy_decision, m.upstreams,
                   w.requested_at AS pending_requested_at,
                   w.operation_id AS pending_operation_id,
                   w.actor AS pending_actor,
                   w.reason AS pending_reason
            FROM mitigations m
            LEFT JOIN withdrawal_requests w
              ON w.mitigation_id = m.mitigation_id AND w.completed_at IS NULL
            WHERE ((NOT $13::bool AND $1::text[] IS NULL)
                   OR ($1::text[] IS NOT NULL AND m.status = ANY($1))
                   OR ($13::bool AND w.mitigation_id IS NOT NULL))
              AND ($2::text IS NULL OR m.customer_id = $2)
              AND ($3::text IS NULL OR m.victim_ip = $3
                   OR prefixd_victim_inet(m.victim_ip) = ANY($12::inet[]))
              AND ($10::text IS NULL OR m.pop = $10)
              AND ($11::text IS NULL OR strpos(lower(m.victim_ip), lower($11)) > 0
                   OR strpos(lower(m.vector), lower($11)) > 0
                   OR strpos(lower(m.customer_id), lower($11)) > 0
                   OR strpos(m.mitigation_id::text, lower($11)) > 0)
              AND ($4::timestamptz IS NULL OR "#,
            $after,
            r#")
              AND ($5::timestamptz IS NULL OR m.created_at >= $5)
              AND ($6::timestamptz IS NULL OR m.created_at < $6)
              AND ($7::bool IS NULL OR ($7 = true AND m.acknowledged_at IS NOT NULL) OR ($7 = false AND m.acknowledged_at IS NULL))
            ORDER BY "#,
            $order,
            r#"
            LIMIT $8
            "#
        )
    };
}

/// Router rules held by scrubber diversions: a return-leg pair counts as two
/// (ADR 030 R3). Creation rate and the row bound still count rows.
macro_rules! diversion_rule_weight {
    () => {
        "CASE WHEN snapshot_json::jsonb->'return_rule' IS NULL THEN 1 ELSE 2 END"
    };
}

macro_rules! diversion_rules {
    () => {
        concat!("COALESCE(SUM(", diversion_rule_weight!(), "),0)")
    };
}

/// Active FlowSpec rules as one row per router rule, owned by a mitigation or
/// an outstanding scrubber diversion. Admission and quota reads share this
/// predicate and the return-leg weighting.
macro_rules! active_flowspec_usage_sql {
    () => {
        concat!(
            "SELECT pop, customer_id, 1::bigint AS rules FROM mitigations ",
            "WHERE action_type != 'blackhole' AND status IN ('active', 'escalated') ",
            "UNION ALL ",
            "SELECT pop, customer_id, ",
            diversion_rule_weight!(),
            " AS rules FROM scrubber_diversions ",
            "WHERE status IN ('pending','active','withdrawing')"
        )
    };
}

/// Active blackholes as one row per mitigation. Admission and quota reads share
/// this predicate.
macro_rules! active_blackhole_usage_sql {
    () => {
        "SELECT pop, 1::bigint AS rules FROM mitigations \
         WHERE action_type = 'blackhole' AND status IN ('active', 'escalated')"
    };
}

macro_rules! active_flowspec_customer_count_sql {
    () => {
        concat!(
            "SELECT COALESCE(SUM(rules),0)::bigint FROM (",
            active_flowspec_usage_sql!(),
            ") active_usage WHERE customer_id = $1"
        )
    };
}

macro_rules! active_flowspec_scope_count_sql {
    () => {
        concat!(
            "SELECT COALESCE(SUM(rules),0)::bigint FROM (",
            active_flowspec_usage_sql!(),
            ") active_usage WHERE ($1 = 'global') ",
            "OR ($1 = 'customer' AND customer_id = $2) ",
            "OR ($1 = 'pop' AND pop = $3)"
        )
    };
}

macro_rules! active_flowspec_pop_count_sql {
    () => {
        concat!(
            "SELECT COALESCE(SUM(rules),0)::bigint FROM (",
            active_flowspec_usage_sql!(),
            ") active_usage WHERE pop = $1"
        )
    };
}

macro_rules! active_flowspec_global_count_sql {
    () => {
        concat!(
            "SELECT COALESCE(SUM(rules),0)::bigint FROM (",
            active_flowspec_usage_sql!(),
            ") active_usage"
        )
    };
}

macro_rules! active_blackhole_pop_count_sql {
    () => {
        concat!(
            "SELECT COALESCE(SUM(rules),0)::bigint FROM (",
            active_blackhole_usage_sql!(),
            ") active_usage WHERE pop = $1"
        )
    };
}

macro_rules! active_blackhole_global_count_sql {
    () => {
        concat!(
            "SELECT COALESCE(SUM(rules),0)::bigint FROM (",
            active_blackhole_usage_sql!(),
            ") active_usage"
        )
    };
}

macro_rules! active_quota_usage_sql {
    () => {
        concat!(
            "WITH active_flowspec AS (",
            active_flowspec_usage_sql!(),
            "), active_blackhole AS (",
            active_blackhole_usage_sql!(),
            ") SELECT ",
            "COALESCE((SELECT SUM(rules) FROM active_flowspec WHERE pop = $1),0)::bigint, ",
            "COALESCE((SELECT SUM(rules) FROM active_flowspec),0)::bigint, ",
            "COALESCE((SELECT SUM(rules) FROM active_blackhole WHERE pop = $1),0)::bigint, ",
            "COALESCE((SELECT SUM(rules) FROM active_blackhole),0)::bigint"
        )
    };
}

/// The FlowSpec quota reads in guardrail order (customer, POP, global), as
/// `pg_stat_activity` shows them. Lock-wait tests stop at each one by its text.
#[cfg(all(test, feature = "test-utils"))]
pub(crate) const ACTIVE_FLOWSPEC_QUOTA_READS: [&str; 3] = [
    active_flowspec_customer_count_sql!(),
    active_flowspec_pop_count_sql!(),
    active_flowspec_global_count_sql!(),
];

/// The `ApiTokenRow` columns, spliced with `concat!` so each query stays static.
macro_rules! api_token_columns {
    () => {
        "token_id, name, scope, source, pop, created_at, created_by, \
         expires_at, last_used_at, revoked_at, revoked_by"
    };
}

/// How long a credential read waits before checking out again after it found
/// the pool full. A connection usually frees within milliseconds.
const FULL_POOL_RETRY: Duration = Duration::from_millis(5);

/// Live or pending outstanding diversions whose return leg selects a victim
/// inside the source prefix `$2` at POP `$1` (ADR 030 R5).
const PAIR_VICTIM_IN_SOURCE: &str = "SELECT EXISTS(SELECT 1 FROM scrubber_diversions WHERE pop=$1 AND victim <<= $2::inet AND snapshot_json::jsonb->'return_rule' IS NOT NULL AND status IN ('pending','active','withdrawing'))";

/// Shared by the repository read and the PostgreSQL query-plan test.
pub(crate) const DUE_MITIGATIONS_SQL: &str = r#"
SELECT m.mitigation_id, m.scope_hash, m.pop, m.customer_id, m.service_id, m.victim_ip,
       m.vector, m.match_json, m.action_type, m.action_params_json, m.status,
       m.created_at, m.updated_at, m.expires_at, m.withdrawn_at,
       m.triggering_event_id, m.last_event_id, m.escalated_from_id, m.reason,
       m.rejection_reason, m.acknowledged_at, m.acknowledged_by, m.signal_group_id,
       m.origin_mode, m.unban_hold_requested_until, m.deferred_unban_operation_id,
       m.deferred_unban_event_id, m.deferred_unban_source,
       m.deferred_unban_actor_type, m.deferred_unban_actor, m.deferred_unban_reason,
       m.deferred_unban_at, m.policy_decision, m.upstreams
FROM mitigations m
WHERE m.status IN ('active', 'escalated')
  AND m.expires_at <= $1
  AND ($2::text IS NULL OR m.pop = $2)
  AND NOT EXISTS (
      SELECT 1 FROM withdrawal_requests w
      WHERE w.mitigation_id = m.mitigation_id AND w.completed_at IS NULL
  )
"#;

/// Window for `max_new_per_minute`: rows created at the POP, whatever their status now.
pub(super) const NEW_MITIGATION_WINDOW: jiff::SignedDuration = jiff::SignedDuration::from_secs(60);

/// Only an initial withdrawal transaction can leave recording uncertain. Its
/// COMMIT step checks the fence before dispatch, so a driver error there is a
/// lost COMMIT reply.
pub(super) fn withdrawal_commit(error: PrefixdError) -> PrefixdError {
    match error {
        PrefixdError::Database(source) => PrefixdError::WithdrawalCommitUnknown(source),
        other => other,
    }
}

/// Only the safelist add or delete COMMIT can leave its answer unknown. The
/// fence and every lock wait happen before dispatch, so a driver error there
/// is a lost COMMIT reply.
pub(super) fn safelist_commit(error: PrefixdError) -> PrefixdError {
    match error {
        PrefixdError::Database(source) => PrefixdError::SafelistCommitUnknown(source),
        other => other,
    }
}

pub(super) fn check_new_mitigation_rate(current: u32, max: u32) -> Result<()> {
    if current >= max {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::NewMitigationRateExceeded { current, max },
        ));
    }
    Ok(())
}

/// A mitigation page row with optional pending-withdrawal columns from its LEFT JOIN.
struct MitigationWithPendingRow {
    mitigation: MitigationRow,
    withdrawal_pending: Option<PendingWithdrawal>,
}

impl<'r> FromRow<'r, sqlx::postgres::PgRow> for MitigationWithPendingRow {
    fn from_row(row: &'r sqlx::postgres::PgRow) -> std::result::Result<Self, sqlx::Error> {
        let mitigation = <MitigationRow as FromRow<'r, sqlx::postgres::PgRow>>::from_row(row)?;
        let requested_at: Option<jiff_sqlx::Timestamp> = row.try_get("pending_requested_at")?;
        let operation_id: Option<Uuid> = row.try_get("pending_operation_id")?;
        let actor: Option<String> = row.try_get("pending_actor")?;
        let reason: Option<String> = row.try_get("pending_reason")?;
        let withdrawal_pending = match (requested_at, operation_id, actor, reason) {
            (Some(requested_at), Some(operation_id), Some(actor), Some(reason)) => {
                Some(PendingWithdrawal {
                    requested_at: requested_at.to_jiff(),
                    operation_id,
                    actor,
                    reason,
                })
            }
            _ => None,
        };
        Ok(Self {
            mitigation,
            withdrawal_pending,
        })
    }
}

#[derive(Debug, FromRow)]
struct AuditRow {
    audit_id: Uuid,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    timestamp: Timestamp,
    schema_version: i32,
    actor_type: String,
    actor_id: Option<String>,
    action: String,
    target_type: Option<String>,
    target_id: Option<String>,
    details_json: String,
    mitigation_ip: Option<String>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct OperationsIncidentRow {
    incident_id: Uuid,
    pop: String,
    kind: String,
    causes: Vec<String>,
    detail: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    opened_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    updated_at: Timestamp,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    resolved_at: Option<Timestamp>,
}

impl OperationsIncidentRow {
    fn into_domain(self) -> Result<OperationsIncident> {
        let kind = crate::domain::OperationsIncidentKind::parse(&self.kind).ok_or_else(|| {
            PrefixdError::Internal(format!(
                "invalid stored operations incident kind: {}",
                self.kind
            ))
        })?;
        Ok(OperationsIncident {
            incident_id: self.incident_id,
            pop: self.pop,
            kind,
            causes: self.causes,
            detail: self.detail,
            opened_at: self.opened_at,
            updated_at: self.updated_at,
            resolved_at: self.resolved_at,
        })
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct RouterSessionPeerRow {
    peer_address: String,
    confirmed_down: bool,
    down_state: Option<String>,
    description: Option<String>,
}

impl From<RouterSessionPeerRow> for crate::domain::RouterSessionPeer {
    fn from(row: RouterSessionPeerRow) -> Self {
        Self {
            peer_address: row.peer_address,
            confirmed_down: row.confirmed_down,
            down_state: row.down_state,
            description: row.description,
        }
    }
}

impl AuditEntry {
    fn from_row(row: AuditRow) -> Result<Self> {
        let actor_type = match row.actor_type.as_str() {
            "operator" => ActorType::Operator,
            "detector" => ActorType::Detector,
            "system" => ActorType::System,
            _ => {
                return Err(PrefixdError::Internal(
                    "invalid stored audit actor type".into(),
                ));
            }
        };
        Ok(Self {
            audit_id: row.audit_id,
            timestamp: row.timestamp,
            schema_version: u32::try_from(row.schema_version).map_err(|_| {
                PrefixdError::Internal("invalid stored audit schema version".into())
            })?,
            actor_type,
            actor_id: row.actor_id,
            action: row.action,
            target_type: row.target_type,
            target_id: row.target_id,
            details: serde_json::from_str(&row.details_json)?,
        })
    }
}

/// Startup assumption, not observed history: the operator upgraded without changing mode.
pub(crate) fn unknown_origin_audit(
    pop: &str,
    mode: crate::config::OperationMode,
    tagged: u64,
) -> AuditEntry {
    AuditEntry::new(
        ActorType::System,
        Some("startup".into()),
        "tag_origin_mode",
        Some("pop"),
        Some(pop.into()),
        serde_json::json!({"origin_mode": mode.as_str(), "tagged_mitigations": tagged}),
    )
}

/// An ordinary pooled connection, or a bounded read's read-only transaction.
enum ReadConnection {
    Pooled(sqlx::pool::PoolConnection<sqlx::Postgres>),
    ReadOnly(sqlx::Transaction<'static, sqlx::Postgres>, Option<Duration>),
}

impl ReadConnection {
    /// statement_timeout starts again on each statement. Only track a limit
    /// that we installed, never a server limit that was already as strict.
    fn client_limit(&self) -> Option<Duration> {
        match self {
            Self::ReadOnly(_, limit) => *limit,
            Self::Pooled(_) => None,
        }
    }

    /// PostgreSQL prices the correlated unban probe for every stored attack, and
    /// compiling that plan can consume most of the statement budget. Never alter
    /// the pool session: the setting ends with the bounded read transaction.
    async fn without_jit(&mut self) -> Result<()> {
        if matches!(self, Self::ReadOnly(..)) {
            sqlx::query("SET LOCAL jit = off")
                .execute(&mut **self)
                .await?;
        }
        Ok(())
    }

    fn statement_error(cutoff: Option<Instant>, error: sqlx::Error) -> PrefixdError {
        // An administrator can also cancel a query with 57014. A cancellation
        // before our limit could have fired is not a deadline cut.
        if cutoff.is_some_and(|at| Instant::now() >= at)
            && matches!(&error, sqlx::Error::Database(e) if e.code().as_deref() == Some("57014"))
        {
            PrefixdError::ReadStatementLimit(error)
        } else {
            error.into()
        }
    }
}

impl std::ops::Deref for ReadConnection {
    type Target = PgConnection;
    fn deref(&self) -> &PgConnection {
        match self {
            Self::Pooled(connection) => connection,
            Self::ReadOnly(transaction, _) => transaction,
        }
    }
}

impl std::ops::DerefMut for ReadConnection {
    fn deref_mut(&mut self) -> &mut PgConnection {
        match self {
            Self::Pooled(connection) => connection,
            Self::ReadOnly(transaction, _) => transaction,
        }
    }
}

#[derive(Clone)]
pub struct Repository {
    pool: PgPool,
    read_deadline: Option<Instant>,
    budget: Option<Arc<super::DbBudget>>,
    /// Shared by every view of this repository; see `credential_read`.
    credential_reads: Arc<tokio::sync::Semaphore>,
}

/// The stored reason of a paused event. It names the pause but not the operator's
/// text, which needs the operator role to read.
pub(super) fn paused_reason(control: &AutomationControl) -> String {
    format!(
        "automatic mitigations were paused at this POP (pause revision {})",
        control.revision
    )
}

/// What an unban's event stores so that a resend repeats the decision.
#[derive(Clone, Copy, Default)]
struct UnbanRecord<'a> {
    pop: &'a str,
    targets: &'a [Uuid],
    deferred: &'a [Uuid],
    /// The kept rules and one operation per deferred rule (ADR 045). `None`
    /// marks an unban decided the ADR 036 way.
    decided: Option<(&'a [Uuid], &'a [Uuid])>,
}

/// The rules that an unban decides on and the open attacks that it ends.
#[derive(sqlx::FromRow)]
struct UnbanSelection {
    /// In the order they were created, kept ones included.
    rules: Vec<Uuid>,
    ending: Vec<Uuid>,
    /// Those of `rules` that stay for another attack, then `providers`. `None` is
    /// the ADR 036 way.
    kept: Option<Vec<Uuid>>,
    /// The victim's live blackhole with transit providers, whoever made it.
    providers: Vec<Uuid>,
}

struct WithdrawalStart {
    request: WithdrawalRequest,
    inserted: bool,
}

/// Safe identifiers for a COMMIT whose reply is unknown. No ID is invented
/// when the operation has no mitigation (safelist upsert or a batch).
enum CommitContext<'a> {
    Mitigation {
        mitigation_id: Uuid,
        operation_id: Option<Uuid>,
        audit_id: Option<Uuid>,
    },
    Event(Uuid),
    Diversion {
        diversion_id: Uuid,
        action: &'a str,
    },
    Audit(Uuid),
    SignalGroup(Uuid),
    Pop(&'a str),
    Prefix(&'a str),
    Batch {
        count: usize,
    },
}

/// `sent_pps IS NOT NULL` stays fixed text: the partial index needs it. That index
/// (migration 044) holds every column named here, so no table row is read.
const SENT_REPORTS_SQL: &str =
    "SELECT victim_ip, customer_id, ingested_at, vector, source, ban_admission_pop,
            sent_bps, sent_pps
     FROM events
     WHERE sent_pps IS NOT NULL AND ingested_at >= $1 AND ingested_at < $2
     ORDER BY ingested_at DESC, event_id DESC";

macro_rules! automation_control_sql {
    ($lock:literal) => {
        concat!(
            "SELECT pop, paused, revision, paused_at, paused_by, reason
             FROM automation_controls WHERE pop = $1",
            $lock
        )
    };
}

// Lock order in PostgreSQL (ADR 039 section 1). Every transaction that takes
// more than one of these takes them in this order:
//   1. `automation_controls`, in POP order: FOR SHARE by detector admission,
//      detector extension, attack renewal, a paused event and a group that becomes corroborated;
//      FOR UPDATE by pause and resume, which take nothing after it but their
//      audit row.
//   2. the quota advisory lock for new admissions, or the POP's
//      speaker_pop_bindings row FOR SHARE for attack renewal.
//   3. `mitigations`, then `events` or `signal_groups`.
// Withdrawal, expiry, reconciliation and manual writes never take the first
// one, so a pause cannot delay them. A lock here never spans a speaker call:
// each one ends with its own transaction.
impl Repository {
    async fn read_automation_control(
        connection: &mut PgConnection,
        sql: &'static str,
        pop: &str,
    ) -> Result<Option<AutomationControl>> {
        sqlx::query_as(sql)
            .bind(pop)
            .fetch_optional(connection)
            .await
            .map_err(|error| match error {
                // Not a ban's own data: a resend can succeed after a repair.
                error @ (sqlx::Error::Decode(_) | sqlx::Error::ColumnDecode { .. }) => {
                    tracing::error!(
                        %pop,
                        error = %crate::error::database_error_text(&error),
                        "automation control row could not be decoded"
                    );
                    PrefixdError::AutomationStateUnavailable(
                        "the automation pause state could not be read; see controller logs",
                    )
                }
                error => error.into(),
            })
    }

    /// Lock one POP's row, and create it when the POP was never paused:
    /// PostgreSQL cannot lock a missing row against a concurrent pause.
    async fn lock_automation_control(
        connection: &mut PgConnection,
        sql: &'static str,
        pop: &str,
    ) -> Result<AutomationControl> {
        if let Some(control) = Self::read_automation_control(connection, sql, pop).await? {
            return Ok(control);
        }
        sqlx::query("INSERT INTO automation_controls (pop) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(pop)
            .execute(&mut *connection)
            .await?;
        Self::read_automation_control(connection, sql, pop)
            .await?
            .ok_or(PrefixdError::AutomationStateUnavailable(
                "the automation pause state could not be locked; retry",
            ))
    }

    /// Hold each gate's row FOR SHARE to COMMIT, so a pause that commits first
    /// refuses this write and a later one waits for it. Call before any other
    /// lock; see the lock order above.
    async fn hold_automation(
        connection: &mut PgConnection,
        gates: &[AutomationGate<'_>],
    ) -> Result<()> {
        for gate in gates {
            let control = Self::lock_automation_control(
                connection,
                automation_control_sql!(" FOR SHARE"),
                gate.pop,
            )
            .await?;
            gate.check(&control)?;
        }
        Ok(())
    }

    /// Manual actors are never held by a pause.
    async fn hold_automation_for(
        connection: &mut PgConnection,
        pop: &str,
        actor: &CreationActor,
    ) -> Result<()> {
        let CreationActor::Detector {
            automation_revision,
            ..
        } = actor
        else {
            return Ok(());
        };
        Self::hold_automation(
            connection,
            &[AutomationGate {
                pop,
                revision: Some(*automation_revision),
            }],
        )
        .await
    }

    /// Row locking linearizes a retry with an earlier admission's COMMIT.
    async fn lock_ban_event_on(
        connection: &mut PgConnection,
        source: &str,
        external_id: &str,
    ) -> Result<Option<AttackEvent>> {
        Ok(sqlx::query_as::<_, AttackEvent>(
            concat!(r#"
            SELECT event_id, external_event_id, source, "#, event_time_sql!(), r#" AS event_timestamp, ingested_at,
                   victim_ip, vector, protocol, bps, pps, top_dst_ports_json, top_src_ports_json, confidence,
                   action,
                   -- Only version 2 reserved _prefixd for controller metadata.
                   CASE WHEN schema_version <> 2 AND jsonb_typeof(raw_details) = 'object'
                        THEN raw_details - '_prefixd' ELSE raw_details END AS raw_details,
                   outcome, outcome_reason, outcome_mitigation_ids, port_coverage, ban_admission_pop, attack_mode,
                   customer_id, sent_bps, sent_pps
            FROM events
            WHERE source = $1 AND external_event_id = $2 AND action = 'ban'
            ORDER BY ingested_at DESC, event_id DESC
            LIMIT 1
            FOR UPDATE
            "#),
        )
        .bind(source)
        .bind(external_id)
        .fetch_optional(connection)
        .await?)
    }

    async fn group_members(
        connection: &mut PgConnection,
        group_id: Uuid,
    ) -> Result<Vec<SignalGroupEvent>> {
        let rows = sqlx::query_as::<_, SignalGroupEventRow>(
            r#"
                SELECT sge.group_id, sge.event_id, sge.source_weight, sge.is_corroborating,
                       CASE
                           WHEN sge.is_corroborating THEN sge.corroborator_source
                           ELSE e.source
                       END AS source,
                       CASE
                           WHEN sge.is_corroborating THEN sge.corroborator_confidence
                           ELSE e.confidence
                       END AS confidence,
                       CASE
                           WHEN sge.is_corroborating THEN sge.corroborator_ingested_at
                           ELSE e.ingested_at
                       END AS ingested_at
                FROM signal_group_events sge
                LEFT JOIN events e ON e.event_id = sge.event_id
                WHERE sge.group_id = $1
                ORDER BY
                    CASE
                        WHEN sge.is_corroborating THEN sge.corroborator_ingested_at
                        ELSE e.ingested_at
                    END ASC NULLS LAST
                "#,
        )
        .bind(group_id)
        .fetch_all(connection)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn save_signal_group(
        &self,
        group: &SignalGroup,
        refresh: super::GroupRefresh,
        fingerprint: Option<&[u8; 32]>,
        gates: &[AutomationGate<'_>],
        whole_group: bool,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        let tx = self
            .prepare_write(
                "update_signal_group",
                false,
                "signal group update timed out",
                async |db| {
                    let mut tx = db.write_transaction(3000, 4000).await?;
                    Self::hold_automation(&mut tx, gates).await?;
                    // Lock after automation controls. The next statement gets a fresh
                    // READ COMMITTED snapshot, including members committed during the wait.
                    let resolving = matches!(refresh, super::GroupRefresh::Members(_))
                        && group.status == crate::correlation::SignalGroupStatus::Resolved;
                    if !resolving {
                        let pops = whole_group.then(|| gates.iter().map(|gate| gate.pop).collect::<Vec<_>>());
                        let covered: Option<bool> = sqlx::query_scalar(
                            "SELECT $2::text[] IS NULL OR COALESCE(primary_dimensions->'pops', '[]'::jsonb)
                                 <@ to_jsonb($2::text[])
                             FROM signal_groups WHERE group_id = $1 AND status = 'open' FOR NO KEY UPDATE",
                        ).bind(group.group_id).bind(pops).fetch_optional(&mut *tx).await?;
                        match covered {
                            None => return Ok(tx),
                            Some(false) => return Err(PrefixdError::AutomationChanged),
                            Some(true) => (),
                        }
                    }
                    if resolving {
                        // A mitigation can finish after expiry. Its snapshot isn't authoritative
                        // for evidence refreshed since the handler read the group.
                        sqlx::query(
                            "UPDATE signal_groups SET status = 'resolved'
                             WHERE group_id = $1 AND status IN ('open', 'expired')",
                        )
                        .bind(group.group_id)
                        .execute(&mut *tx)
                        .await?;
                    } else {
                        let members = Self::group_members(&mut tx, group.group_id).await?;
                        let (confidence, count) = refresh.aggregate(&members);
                        let Some(count) = count else {
                            if !members.is_empty() {
                                sqlx::query("UPDATE signal_groups SET derived_confidence = $2
                                    WHERE group_id = $1 AND abs(derived_confidence - $2) >= 0.0005")
                                    .bind(group.group_id).bind(confidence).execute(&mut *tx).await?;
                            }
                            return Ok(tx);
                        };
                        sqlx::query(
                            r#"
                            UPDATE signal_groups SET
                                derived_confidence = $2,
                                source_count = $3,
                                status = $4,
                                -- Only a gated write can earn a pass. A stale
                                -- reader may merge dimensions but cannot replace it.
                                corroboration_met = corroboration_met OR (
                                    $5::bytea IS NOT NULL AND COALESCE(playbook_name, $7) IS NOT DISTINCT FROM $7
                                ),
                                pass_stamp = CASE WHEN $5 IS NOT NULL
                                    AND pass_stamp IS NOT DISTINCT FROM $8::bytea
                                    AND (CASE WHEN corroboration_met THEN playbook_name
                                              ELSE COALESCE(playbook_name, $7) END) IS NOT DISTINCT FROM $7
                                    THEN $5 ELSE pass_stamp END,
                                -- Dimensions only join a group. A stale write
                                -- never drops one, or a later signal could miss
                                -- its group; POPs also gate a pause (ADR 039).
                                primary_dimensions = (
                                    SELECT interfaces.base
                                    FROM (
                                        SELECT jsonb_set($6, '{pops}', (
                                            SELECT COALESCE(jsonb_agg(DISTINCT pop ORDER BY pop), '[]'::jsonb)
                                            FROM jsonb_array_elements(
                                                COALESCE(primary_dimensions->'pops', '[]'::jsonb)
                                                    || COALESCE($6->'pops', '[]'::jsonb)
                                            ) AS pop
                                        )) AS base
                                    ) AS pops
                                    CROSS JOIN LATERAL (
                                        SELECT CASE
                                            WHEN jsonb_typeof(primary_dimensions->'customer_ids') = 'array'
                                              OR (jsonb_typeof($6->'customer_ids') = 'array'
                                                  AND jsonb_array_length($6->'customer_ids') > 0)
                                            THEN jsonb_set(pops.base, '{customer_ids}', (
                                                SELECT COALESCE(jsonb_agg(DISTINCT element ORDER BY element), '[]'::jsonb)
                                                FROM jsonb_array_elements(
                                                    COALESCE(CASE WHEN jsonb_typeof(primary_dimensions->'customer_ids') = 'array'
                                                        THEN primary_dimensions->'customer_ids' END, '[]'::jsonb)
                                                    || COALESCE(CASE WHEN jsonb_typeof($6->'customer_ids') = 'array'
                                                        THEN $6->'customer_ids' END, '[]'::jsonb)
                                                ) AS joined(element)
                                            ))
                                            WHEN jsonb_typeof($6->'customer_ids') = 'array' THEN
                                                CASE WHEN primary_dimensions->'customer_ids' IS NOT NULL
                                                    THEN jsonb_set(pops.base, '{customer_ids}', primary_dimensions->'customer_ids')
                                                    ELSE pops.base - 'customer_ids'
                                                END
                                            ELSE pops.base
                                        END AS base
                                    ) AS customers
                                    CROSS JOIN LATERAL (
                                        SELECT CASE
                                            WHEN jsonb_typeof(primary_dimensions->'service_ids') = 'array'
                                              OR (jsonb_typeof($6->'service_ids') = 'array'
                                                  AND jsonb_array_length($6->'service_ids') > 0)
                                            THEN jsonb_set(customers.base, '{service_ids}', (
                                                SELECT COALESCE(jsonb_agg(DISTINCT element ORDER BY element), '[]'::jsonb)
                                                FROM jsonb_array_elements(
                                                    COALESCE(CASE WHEN jsonb_typeof(primary_dimensions->'service_ids') = 'array'
                                                        THEN primary_dimensions->'service_ids' END, '[]'::jsonb)
                                                    || COALESCE(CASE WHEN jsonb_typeof($6->'service_ids') = 'array'
                                                        THEN $6->'service_ids' END, '[]'::jsonb)
                                                ) AS joined(element)
                                            ))
                                            WHEN jsonb_typeof($6->'service_ids') = 'array' THEN
                                                CASE WHEN primary_dimensions->'service_ids' IS NOT NULL
                                                    THEN jsonb_set(customers.base, '{service_ids}', primary_dimensions->'service_ids')
                                                    ELSE customers.base - 'service_ids'
                                                END
                                            ELSE customers.base
                                        END AS base
                                    ) AS services
                                    CROSS JOIN LATERAL (
                                        SELECT CASE
                                            WHEN jsonb_typeof(primary_dimensions->'interfaces') = 'array'
                                              OR (jsonb_typeof($6->'interfaces') = 'array'
                                                  AND jsonb_array_length($6->'interfaces') > 0)
                                            THEN jsonb_set(services.base, '{interfaces}', (
                                                SELECT COALESCE(jsonb_agg(DISTINCT element ORDER BY element), '[]'::jsonb)
                                                FROM jsonb_array_elements(
                                                    COALESCE(CASE WHEN jsonb_typeof(primary_dimensions->'interfaces') = 'array'
                                                        THEN primary_dimensions->'interfaces' END, '[]'::jsonb)
                                                    || COALESCE(CASE WHEN jsonb_typeof($6->'interfaces') = 'array'
                                                        THEN $6->'interfaces' END, '[]'::jsonb)
                                                ) AS joined(element)
                                            ))
                                            WHEN jsonb_typeof($6->'interfaces') = 'array' THEN
                                                CASE WHEN primary_dimensions->'interfaces' IS NOT NULL
                                                    THEN jsonb_set(services.base, '{interfaces}', primary_dimensions->'interfaces')
                                                    ELSE services.base - 'interfaces'
                                                END
                                            ELSE services.base
                                        END AS base
                                    ) AS interfaces
                                ),
                                -- The first name stays, and an unnamed group
                                -- that passed never gains one.
                                playbook_name = CASE
                                    WHEN corroboration_met THEN playbook_name
                                    ELSE COALESCE(playbook_name, $7)
                                END
                            WHERE group_id = $1 AND status = 'open'
                            "#,
                        )
                        .bind(group.group_id)
                        .bind(confidence)
                        .bind(count)
                        .bind(group.status.as_str())
                        .bind(fingerprint.map(SignalGroup::stamp))
                        .bind(
                            serde_json::to_value(&group.primary_dimensions)
                                .unwrap_or(serde_json::json!({})),
                        )
                        .bind(group.playbook_name.as_deref())
                        .bind(group.pass_stamp.as_deref())
                        .execute(&mut *tx)
                        .await?;
                    }
                    Ok(tx)
                },
            )
            .await?;
        self.commit_prepared(
            "update_signal_group",
            CommitContext::SignalGroup(group.group_id),
            tx,
            fence,
        )
        .await
    }

    /// Prepare an operations-incident write and COMMIT it. Preparation takes
    /// a spare pool slot or fails at once, and runs under a short client
    /// deadline. It stops when `stop` turns true. COMMIT is sent only if
    /// `stop` is still false and the fence epoch still holds. COMMIT itself has
    /// no deadline and is never canceled here.
    pub(super) async fn incident_write<T>(
        &self,
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
        prepare: impl AsyncFnOnce(&mut PgConnection) -> Result<T>,
    ) -> Result<T> {
        use sqlx::Connection;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut connection = Self::incident_prepare(
            deadline,
            stop,
            super::withdrawal_backlog::spare_connection(&self.pool, Duration::from_millis(500)),
        )
        .await?;
        // A dropped BEGIN still rolls back before the pool reuses the
        // connection: sqlx counts the transaction before BEGIN's reply.
        let mut tx = Self::incident_prepare(
            deadline,
            stop,
            connection.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED"),
        )
        .await?;
        let value = Self::incident_prepare(deadline, stop, async {
            self.at_deadline(deadline)
                .limit_transaction(&mut tx, 1000, 2000)
                .await?;
            prepare(&mut tx).await
        })
        .await?;
        if stop.is_some_and(|stop| *stop.borrow()) {
            return Err(PrefixdError::ShuttingDown);
        }
        Self::commit_held(tx, fence).await?;
        Ok(value)
    }

    async fn incident_prepare<T, E: Into<PrefixdError>>(
        deadline: Instant,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
        step: impl std::future::Future<Output = std::result::Result<T, E>>,
    ) -> Result<T> {
        let stopped = async {
            match stop {
                Some(stop) if stop.clone().wait_for(|stop| *stop).await.is_ok() => {}
                _ => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            _ = stopped => Err(PrefixdError::ShuttingDown),
            result = tokio::time::timeout_at(deadline, step) => {
                result.map_err(|_| PrefixdError::DatabaseBudgetExceeded)?.map_err(Into::into)
            }
        }
    }

    /// Keep the session's isolation and active query limits for these writes.
    async fn begin_startup_or_access_write(
        &self,
    ) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
        let mut tx = self.pool.begin().await?;
        let idle = Self::idle_limit(&mut tx, 5000).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET LOCAL idle_in_transaction_session_timeout = '{idle}ms'"
        )))
        .execute(&mut *tx)
        .await?;
        Ok(tx)
    }

    /// The idle limit in milliseconds that releases locks if the client stops
    /// between commands: `milliseconds`, at least 250, and never above a
    /// stricter nonzero server value. Only `SHOW` and `SET LOCAL` may run
    /// before the caller's lock: unlike a `SELECT`, they take no snapshot, so a
    /// REPEATABLE READ session default still snapshots after the lock wait.
    async fn idle_limit(connection: &mut PgConnection, milliseconds: i32) -> Result<i32> {
        let shown: String = sqlx::raw_sql("SHOW idle_in_transaction_session_timeout")
            .fetch_one(&mut *connection)
            .await?
            .try_get(0)?;
        let server = shown_milliseconds(&shown).ok_or_else(|| {
            PrefixdError::Internal(format!(
                "unexpected idle_in_transaction_session_timeout {shown}"
            ))
        })?;
        let limit = milliseconds.max(250);
        Ok(match server {
            0 => limit,
            // Lossless: the minimum is at most `limit`.
            server => server.min(i64::from(limit)) as i32,
        })
    }

    /// A write transaction with lock and statement limits in milliseconds. A
    /// caller may drop this future at any point: sqlx counts the transaction
    /// before it waits for BEGIN's reply, so even a canceled BEGIN is rolled
    /// back before the pool hands out its connection again.
    async fn write_transaction(
        &self,
        lock: i32,
        statement: i32,
    ) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
        // A session default of REPEATABLE READ would keep the snapshot taken
        // before a lock wait.
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        self.limit_transaction(&mut tx, lock, statement).await?;
        Ok(tx)
    }

    /// COMMIT, unless the caller's turn ended: then the transaction is dropped
    /// and nothing is stored. Call it last, after every lock wait and write, and
    /// outside any deadline of the preparation: once COMMIT is sent, neither an
    /// error nor a cancellation proves what PostgreSQL kept.
    async fn commit_held(
        tx: sqlx::Transaction<'_, sqlx::Postgres>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        Ok(tx.commit().await?)
    }

    /// Serializes incident writes for one `(pop, kind)`, including the absent-row case.
    async fn lock_operations_incident(
        connection: &mut PgConnection,
        pop: &str,
        kind: crate::domain::OperationsIncidentKind,
    ) -> Result<()> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("prefixd:operations:{pop}:{}", kind.as_str()))
            .execute(connection)
            .await?;
        Ok(())
    }

    async fn apply_router_session_peer_changes(
        connection: &mut PgConnection,
        pop: &str,
        changes: &crate::domain::RouterSessionPeerChanges,
    ) -> Result<()> {
        for peer in &changes.upserts {
            sqlx::query(
                "INSERT INTO router_session_peers (
                     pop, target_id, peer_address, confirmed_down, down_state, description, updated_at
                 )
                 VALUES ($1, $2, $3, $4, $5, $6, now())
                 ON CONFLICT (pop, target_id, peer_address)
                 DO UPDATE SET
                     confirmed_down = EXCLUDED.confirmed_down,
                     down_state = EXCLUDED.down_state,
                     description = EXCLUDED.description,
                     updated_at = now()
                 WHERE router_session_peers.confirmed_down IS DISTINCT FROM EXCLUDED.confirmed_down
                    OR router_session_peers.down_state IS DISTINCT FROM EXCLUDED.down_state
                    OR router_session_peers.description IS DISTINCT FROM EXCLUDED.description",
            )
            .bind(pop)
            .bind(changes.target_id)
            .bind(&peer.peer_address)
            .bind(peer.confirmed_down)
            .bind(peer.down_state.as_deref())
            .bind(peer.description.as_deref())
            .execute(&mut *connection)
            .await?;
        }
        if !changes.deletes.is_empty() {
            sqlx::query(
                "DELETE FROM router_session_peers
                 WHERE pop = $1 AND target_id = $2 AND peer_address = ANY($3::text[])",
            )
            .bind(pop)
            .bind(changes.target_id)
            .bind(&changes.deletes)
            .execute(&mut *connection)
            .await?;
        }
        Ok(())
    }

    /// Prepare a write of observed rules. One POP's writes follow each other
    /// through COMMIT, so a later one never overtakes one whose reply was lost.
    /// It takes no lock that real work waits for.
    async fn observed_write<T>(
        &self,
        pop: &str,
        write: impl AsyncFnOnce(&mut PgConnection) -> Result<T>,
    ) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, T)> {
        self.prepare_write(
            "observed_rules",
            false,
            "observed rule write timed out",
            async |db| {
                let mut tx = db.write_transaction(2000, 3000).await?;
                sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                    .bind(format!("prefixd:observed:{pop}"))
                    .execute(&mut *tx)
                    .await?;
                let value = write(&mut tx).await?;
                Ok((tx, value))
            },
        )
        .await
    }

    fn replay_key(pop: &str, source: &str, external_id: &str) -> Result<String> {
        Ok(serde_json::to_string(&(
            "prefixd:unban",
            pop,
            source,
            external_id,
        ))?)
    }

    /// On a dedup miss there is no event lock. Take the replay lock in
    /// the pause read's round trip, only for a ban that could act. The
    /// outer join also takes it for a POP that has never been paused.
    async fn fresh_ban_control(
        connection: &mut PgConnection,
        pop: &str,
        source: &str,
        id: &str,
    ) -> Result<AutomationControl> {
        let row = sqlx::query(
            "SELECT c.*, CASE WHEN c.paused IS NOT TRUE THEN
                 pg_advisory_xact_lock(hashtextextended($1, 0)) END AS replay_lock
             FROM (VALUES ($2::text)) AS p(pop)
             LEFT JOIN automation_controls c USING (pop)",
        )
        .bind(Self::replay_key(pop, source, id)?)
        .bind(pop)
        .fetch_one(connection)
        .await?;
        if row.try_get::<Option<&str>, _>("pop")?.is_none() {
            return Ok(AutomationControl::never_paused(pop));
        }
        AutomationControl::from_row(&row).map_err(|error| {
            tracing::error!(
                %pop,
                error = %crate::error::database_error_text(&error),
                "automation control row could not be decoded"
            );
            PrefixdError::AutomationStateUnavailable(
                "the automation pause state could not be read; see controller logs",
            )
        })
    }

    async fn lock_unban_replay(
        connection: &mut PgConnection,
        pop: &str,
        source: &str,
        external_id: Option<&str>,
    ) -> Result<()> {
        if let Some(external_id) = external_id.filter(|id| !id.is_empty()) {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(Self::replay_key(pop, source, external_id)?)
                .execute(connection)
                .await?;
        }
        Ok(())
    }

    /// The caller holds `lock_unban_replay`, which waits for an unresolved COMMIT.
    async fn unban_replay_on(
        connection: &mut PgConnection,
        pop: &str,
        source: &str,
        external_id: &str,
    ) -> Result<Option<UnbanReplay>> {
        let replay: Option<UnbanReplay> = sqlx::query_as(
            r#"
            SELECT event_id, external_event_id, victim_ip, unban_target_ids AS target_ids,
                   COALESCE(unban_deferred_ids, '{}') AS deferred_ids,
                   unban_kept_ids AS kept_ids,
                   COALESCE(unban_deferred_operation_ids, '{}') AS deferred_operation_ids
            FROM events
            WHERE source = $2 AND external_event_id = $3 AND action = 'unban'
              AND unban_pop = $1 AND unban_target_ids IS NOT NULL
            ORDER BY ingested_at, event_id
            LIMIT 1
            "#,
        )
        .bind(pop)
        .bind(source)
        .bind(external_id)
        .fetch_optional(connection)
        .await?;
        // A pair of the wrong rule and operation would be a wrong answer.
        if let Some(replay) = &replay
            && replay.kept_ids.is_some()
            && replay.deferred_operation_ids.len() != replay.deferred_ids.len()
        {
            return Err(PrefixdError::Internal(format!(
                "unban {} stores {} deferral operations for {} deferred rules",
                replay.event_id,
                replay.deferred_operation_ids.len(),
                replay.deferred_ids.len()
            )));
        }
        Ok(replay)
    }

    /// One insert, so an unban's replay record exists exactly when its event does.
    async fn insert_event_on(
        connection: &mut PgConnection,
        event: &AttackEvent,
        unban: Option<UnbanRecord<'_>>,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO events (
                event_id, external_event_id, source, event_timestamp, ingested_at,
                victim_ip, vector, protocol, bps, pps, top_dst_ports_json, top_src_ports_json, confidence,
                action, raw_details, unban_pop, unban_target_ids, unban_deferred_ids, ban_admission_pop,
                schema_version, outcome, outcome_reason, attack_mode,
                unban_kept_ids, unban_deferred_operation_ids, customer_id, sent_bps, sent_pps
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, 2, $20, $21, $22, $23, $24, $25, $26, $27)
            "#,
        )
        .bind(event.event_id)
        .bind(&event.external_event_id)
        .bind(&event.source)
        .bind(event.event_timestamp.to_sqlx())
        .bind(event.ingested_at.to_sqlx())
        .bind(&event.victim_ip)
        .bind(&event.vector)
        .bind(event.protocol)
        .bind(event.bps)
        .bind(event.pps)
        .bind(&event.top_dst_ports_json)
        .bind(&event.top_src_ports_json)
        .bind(event.confidence)
        .bind(&event.action)
        .bind(&event.raw_details)
        .bind(unban.map(|unban| unban.pop))
        .bind(unban.map(|unban| unban.targets))
        .bind(unban.map(|unban| unban.deferred))
        .bind(&event.ban_admission_pop)
        .bind((event.outcome.outcome != crate::domain::EventOutcome::NotRecorded).then(|| event.outcome.outcome.as_str()))
        .bind(&event.outcome.outcome_reason)
        .bind(event.attack_mode.map(crate::config::OperationMode::as_str))
        .bind(unban.and_then(|unban| unban.decided).map(|(kept, _)| kept))
        .bind(unban.and_then(|unban| unban.decided).map(|(_, operations)| operations))
        .bind(&event.customer_id)
        .bind(event.sent_bps)
        .bind(event.sent_pps)
        .execute(connection)
        .await?;
        Ok(())
    }

    async fn insert_withdrawal_on(
        connection: &mut PgConnection,
        request: &WithdrawalRequest,
    ) -> Result<Option<WithdrawalRequest>> {
        Ok(sqlx::query_as::<_, WithdrawalRequest>(
            r#"INSERT INTO withdrawal_requests (
                operation_id, mitigation_id, pop, nlri_hash, rule_json, mitigation_updated_at,
                terminal_status, actor_type, actor, reason, requested_at, speaker_delete_required, target_id,
                rule_kind, detector_source
            ) SELECT $1, mitigation_id, pop, $4, $5, updated_at, $7, $8, $9, $10, $11, $12, $13, $14, $15
              FROM mitigations WHERE mitigation_id = $2 AND pop = $3 AND updated_at = $6
                AND status IN ('active', 'escalated')
                AND (($13::uuid IS NULL AND NOT EXISTS (SELECT 1 FROM speaker_pop_bindings WHERE pop = $3))
                  OR EXISTS (SELECT 1 FROM speaker_pop_bindings WHERE pop = $3 AND target_id = $13))
              ON CONFLICT (mitigation_id) DO NOTHING
              RETURNING *"#,
        )
        .bind(request.operation_id)
        .bind(request.mitigation_id)
        .bind(&request.pop)
        .bind(&request.nlri_hash)
        .bind(&request.rule_json)
        .bind(request.mitigation_updated_at.to_sqlx())
        .bind(&request.terminal_status)
        .bind(&request.actor_type)
        .bind(&request.actor)
        .bind(&request.reason)
        .bind(request.requested_at.to_sqlx())
        .bind(request.speaker_delete_required)
        .bind(request.target_id)
        .bind(&request.rule_kind)
        .bind(&request.detector_source)
        .fetch_optional(&mut *connection)
        .await?)
    }

    async fn begin_withdrawal_on(
        connection: &mut PgConnection,
        request: &WithdrawalRequest,
    ) -> Result<WithdrawalStart> {
        if let Some(request) = Self::insert_withdrawal_on(connection, request).await? {
            return Ok(WithdrawalStart {
                request,
                inserted: true,
            });
        }
        let request = sqlx::query_as::<_, WithdrawalRequest>(
            "SELECT * FROM withdrawal_requests WHERE mitigation_id = $1 AND completed_at IS NULL AND pop = $2 AND target_id IS NOT DISTINCT FROM $3",
        )
        .bind(request.mitigation_id)
        .bind(&request.pop)
        .bind(request.target_id)
        .fetch_optional(connection)
        .await?
        .ok_or_else(|| {
            crate::error::PrefixdError::conflict(
                ConflictCause::WithdrawalState,
                "mitigation changed before withdrawal was persisted",
            )
        })?;
        Ok(WithdrawalStart {
            request,
            inserted: false,
        })
    }

    async fn update_mitigation_on(connection: &mut PgConnection, m: &Mitigation) -> Result<()> {
        let match_json = serde_json::to_string(&m.match_criteria)?;
        let action_params_json = serde_json::to_string(&m.action_params)?;

        // The recorded policy decision is admission history: no update,
        // extension or withdrawal rewrites it.
        sqlx::query(
            r#"
            UPDATE mitigations SET
                scope_hash = $2, status = $3, updated_at = $4, expires_at = $5,
                withdrawn_at = $6, last_event_id = $7, match_json = $8,
                action_type = $9, action_params_json = $10, reason = $11, rejection_reason = $12,
                unban_hold_requested_until = $13,
                deferred_unban_operation_id = $14,
                deferred_unban_event_id = $15,
                deferred_unban_source = $16,
                deferred_unban_actor_type = $17,
                deferred_unban_actor = $18,
                deferred_unban_reason = $19,
                deferred_unban_at = $20,
                upstreams = $21
            WHERE mitigation_id = $1
            "#,
        )
        .bind(m.mitigation_id)
        .bind(&m.scope_hash)
        .bind(m.status.as_str())
        .bind(m.updated_at.to_sqlx())
        .bind(m.expires_at.to_sqlx())
        .bind(m.withdrawn_at.map(ToSqlx::to_sqlx))
        .bind(m.last_event_id)
        .bind(&match_json)
        .bind(m.action_type.as_str())
        .bind(&action_params_json)
        .bind(&m.reason)
        .bind(&m.rejection_reason)
        .bind(m.unban_hold_requested_until.map(ToSqlx::to_sqlx))
        .bind(m.deferred_by.as_ref().map(|deferred| deferred.operation_id))
        .bind(m.deferred_by.as_ref().map(|deferred| deferred.event_id))
        .bind(
            m.deferred_by
                .as_ref()
                .map(|deferred| deferred.source.as_str()),
        )
        .bind(
            m.deferred_by
                .as_ref()
                .map(|deferred| deferred.actor_type.as_str()),
        )
        .bind(
            m.deferred_by
                .as_ref()
                .map(|deferred| deferred.actor.as_str()),
        )
        .bind(
            m.deferred_by
                .as_ref()
                .map(|deferred| deferred.reason.as_str()),
        )
        .bind(
            m.deferred_by
                .as_ref()
                .map(|deferred| deferred.deferred_at.to_sqlx()),
        )
        .bind(m.upstreams.as_ref().map(sqlx::types::Json))
        .execute(connection)
        .await?;
        Ok(())
    }

    async fn record_ban_mitigation_on(
        connection: &mut PgConnection,
        event_id: Uuid,
        mitigation_id: Uuid,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE events SET outcome_mitigation_ids = array_append(outcome_mitigation_ids, $2)
             WHERE event_id = $1 AND action = 'ban' AND (outcome IS NULL OR outcome = 'failed')
               AND NOT ($2 = ANY(outcome_mitigation_ids))",
        )
        .bind(event_id)
        .bind(mitigation_id)
        .execute(connection)
        .await?;
        Ok(())
    }

    /// Create one repository per pool and clone it. Each new instance has its
    /// own budget of `max - 1` credential reads, so two would allow twice that.
    pub fn new(pool: PgPool) -> Self {
        let max = pool.options().get_max_connections() as usize;
        Self {
            pool,
            read_deadline: None,
            budget: None,
            // A serial pool has no slot to spare. Its single read queues.
            credential_reads: Arc::new(tokio::sync::Semaphore::new(max.saturating_sub(1).max(1))),
        }
    }

    fn at_deadline(&self, deadline: Instant) -> Self {
        Self {
            pool: self.pool.clone(),
            read_deadline: Some(self.read_deadline.map_or(deadline, |d| d.min(deadline))),
            budget: None,
            credential_reads: self.credential_reads.clone(),
        }
    }

    async fn read_phase<T>(
        &self,
        operation: &str,
        read: impl AsyncFnOnce(&Self) -> Result<T>,
    ) -> Result<T> {
        let Some(budget) = &self.budget else {
            return read(self).await;
        };
        let phase = budget.phase(false)?;
        let view = self.at_deadline(phase.deadline);
        phase.run(operation, "read", read(&view)).await
    }

    async fn prepare_write<T>(
        &self,
        operation: &str,
        finishing: bool,
        timeout: &str,
        prepare: impl AsyncFnOnce(&Self) -> Result<T>,
    ) -> Result<T> {
        let Some(budget) = &self.budget else {
            return tokio::time::timeout(Duration::from_secs(5), prepare(self))
                .await
                .map_err(|_| PrefixdError::Internal(timeout.into()))?;
        };
        let phase = budget.phase(finishing)?;
        let view = self.at_deadline(phase.deadline);
        phase.run(operation, "prepare", prepare(&view)).await
    }

    async fn commit_prepared(
        &self,
        operation: &str,
        context: CommitContext<'_>,
        tx: sqlx::Transaction<'_, sqlx::Postgres>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        Self::commit_held(tx, fence).await.inspect_err(|error| {
            if let PrefixdError::Database(driver) = error {
                // Preserve the server's SQLSTATE before begin_withdrawal maps
                // the error. Never put connection details in the public error.
                let sqlstate = driver.as_database_error().and_then(|e| e.code());
                match context {
                    CommitContext::Mitigation {
                        mitigation_id,
                        operation_id,
                        audit_id,
                    } => {
                        if let Some(audit_id) = audit_id {
                            tracing::error!(operation, phase = "commit", %mitigation_id, %audit_id, sqlstate = sqlstate.as_deref(), %error, "database commit outcome unknown");
                        } else {
                            tracing::error!(operation, phase = "commit", %mitigation_id, ?operation_id, sqlstate = sqlstate.as_deref(), %error, "database commit outcome unknown");
                        }
                    }
                    CommitContext::Diversion { diversion_id, action } => {
                        tracing::error!(operation, phase = "commit", %diversion_id, action, sqlstate = sqlstate.as_deref(), %error, "database commit outcome unknown");
                    }
                    CommitContext::Audit(audit_id) => {
                        tracing::error!(operation, phase = "commit", %audit_id, sqlstate = sqlstate.as_deref(), %error, "database commit outcome unknown");
                    }
                    CommitContext::Event(event_id) => {
                        tracing::error!(operation, phase = "commit", %event_id, sqlstate = sqlstate.as_deref(), %error, "database commit outcome unknown");
                    }
                    CommitContext::SignalGroup(group_id) => {
                        tracing::error!(operation, phase = "commit", %group_id, sqlstate = sqlstate.as_deref(), %error, "database commit outcome unknown");
                    }
                    CommitContext::Pop(pop) => {
                        tracing::error!(operation, phase = "commit", %pop, "database commit outcome unknown");
                    }
                    CommitContext::Prefix(prefix) => {
                        tracing::error!(operation, phase = "commit", %prefix, sqlstate = sqlstate.as_deref(), %error, "database commit outcome unknown");
                    }
                    CommitContext::Batch { count } => {
                        tracing::error!(operation, phase = "commit", count, sqlstate = sqlstate.as_deref(), %error, "database commit outcome unknown");
                    }
                }
            }
        })
    }

    /// Set the transaction's lock and statement limits in milliseconds, or less
    /// where the bounded read deadline is nearer.
    async fn limit_transaction(
        &self,
        connection: &mut PgConnection,
        lock: i32,
        statement: i32,
    ) -> Result<()> {
        let budget = match self.read_deadline {
            Some(deadline) => Self::statement_budget(deadline)?,
            None => i32::MAX,
        };
        let statement = statement.min(budget);
        let idle = Self::idle_limit(connection, statement).await?;
        // Every value is an integer computed here. SET LOCAL takes no
        // snapshot, and the simple protocol caches no statement per value.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET LOCAL idle_in_transaction_session_timeout = '{idle}ms';
             SET LOCAL lock_timeout = '{}ms';
             SET LOCAL statement_timeout = '{statement}ms'",
            lock.min(budget)
        )))
        .execute(connection)
        .await?;
        Ok(())
    }

    /// Milliseconds a statement may run before `deadline`. The server limit ends
    /// before the request deadline, so a cancelled statement has finished by the
    /// time the pool's release ping waits on it.
    fn statement_budget(deadline: Instant) -> Result<i32> {
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .saturating_sub(Duration::from_millis(500));
        let milliseconds = i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX);
        (milliseconds > 0)
            .then_some(milliseconds)
            .ok_or(PrefixdError::DatabaseBudgetExceeded)
    }

    /// Unlike a lifecycle turn, each auth write stands alone. The caller's
    /// deadline covers checkout through COMMIT; a lost reply is not success.
    pub(crate) async fn credential_write<T>(
        pool: &PgPool,
        deadline: Instant,
        write: impl AsyncFnOnce(&mut PgConnection) -> sqlx::Result<T>,
    ) -> Result<T> {
        let mut connection = tokio::time::timeout_at(deadline, pool.acquire())
            .await
            .map_err(|_| PrefixdError::DatabaseBudgetExceeded)??;
        Self::credential_write_on(&mut connection, deadline, write).await
    }

    /// An advisory auth write (an idle session refresh, a last-login or
    /// token-use stamp) takes a connection only if one stays free, like the
    /// withdrawal sampler, and never queues for a busy pool. Otherwise it is
    /// skipped with `Ok(None)` and a later request retries, so these writes
    /// cannot take the slot that admission and withdrawal need.
    async fn advisory_write<T>(
        &self,
        deadline: Instant,
        write: impl AsyncFnOnce(&mut PgConnection) -> sqlx::Result<T>,
    ) -> Result<Option<T>> {
        let Ok(mut connection) =
            super::withdrawal_backlog::spare_connection(&self.pool, Duration::from_millis(500))
                .await
        else {
            return Ok(None);
        };
        let result = Self::credential_write_on(&mut connection, deadline, write).await;
        // The release pings, so it first drains any reply still in flight. A
        // frozen server or black-holed socket would hold the caller until TCP
        // gives up. `statement_budget` leaves the last 500 ms for this; past
        // the deadline, dropping the release closes the socket and frees the
        // slot at once. Either way the connection is gone before the caller
        // drops any claim, so the next stamp never overlaps this one.
        let _ = tokio::time::timeout_at(deadline, connection.return_to_pool()).await;
        result.map(Some)
    }

    /// A client timeout alone would leave PostgreSQL running the statement
    /// while the pool waits to roll back the transaction.
    async fn credential_write_on<T>(
        connection: &mut PgConnection,
        deadline: Instant,
        write: impl AsyncFnOnce(&mut PgConnection) -> sqlx::Result<T>,
    ) -> Result<T> {
        tokio::time::timeout_at(deadline, async {
            let mut tx = connection.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
            let budget = Self::statement_budget(deadline)?;
            let idle = Self::idle_limit(&mut tx, budget).await?;
            let statement = Self::statement_budget(deadline)?;
            // pg_settings reports these timeouts in ms. Zero disables a
            // timeout; never raise a stricter nonzero server setting.
            sqlx::query(
                "SELECT pg_catalog.set_config(name,
                    CASE name WHEN 'idle_in_transaction_session_timeout' THEN $2
                              WHEN 'lock_timeout' THEN least(nullif(setting::int, 0), 1000, $1::int)::text
                              ELSE least(nullif(setting::int, 0), $1::int)::text END, true)
                 FROM pg_catalog.pg_settings
                 WHERE name IN ('lock_timeout', 'statement_timeout', 'idle_in_transaction_session_timeout')",
            )
            .bind(statement)
            .bind(idle.to_string())
            .execute(&mut *tx)
            .await?;
            let result = write(&mut tx).await?;
            tx.commit().await?;
            Ok(result)
        })
        .await
        .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
    }

    /// Credential reads wait, within their deadline, for one of `max - 1`
    /// shared permits, so at most `max - 1` of them hold or wait for a
    /// connection at once. A read with a permit then waits in the pool's queue
    /// within the same deadline. After checkout and before any SQL, a read
    /// that took the last connection returns it and checks out again, still
    /// within that deadline. It answers 503 only when the deadline ends. The
    /// check counts a connection that other work is still returning as busy.
    ///
    /// There is no check before checkout, unlike the withdrawal sampler. A
    /// pool that is full for a moment, for example with token-use stamps,
    /// would then hold back reads that a released connection serves within
    /// milliseconds. So a queued read can get a released connection ahead of
    /// a writer that queued after it. If the pool is still full, it hands the
    /// connection back without running SQL and queues again behind that
    /// writer, so at most `max - 1` reads each delay the writer by one
    /// release. A serial pool has no spare; its reads queue within the
    /// deadline.
    ///
    /// A finished read returns its connection before it releases its permit,
    /// so the next read finds it idle. A canceled read releases its permit at
    /// once, and its connection holds a slot until the server's statement
    /// limit ends the query and the rollback finishes.
    async fn credential_read<T>(
        &self,
        read: impl AsyncFnOnce(&mut PgConnection) -> sqlx::Result<T>,
    ) -> Result<T> {
        let deadline = Instant::now() + crate::bgp::GUARDED_RPC_DEADLINE;
        let deadline = self.read_deadline.map_or(deadline, |d| d.min(deadline));
        tokio::time::timeout_at(deadline, async {
            let _permit = self
                .credential_reads
                .acquire()
                .await
                .map_err(|_| PrefixdError::CredentialStoreUnavailable)?;
            #[cfg(test)]
            checkout_hook::pause().await;
            let max = self.pool.options().get_max_connections();
            let mut connection = loop {
                let mut connection = self.pool.acquire().await?;
                let in_use = self.pool.size().saturating_sub(self.pool.num_idle() as u32);
                if max <= 1 || in_use < max {
                    break connection;
                }
                // The last connection: hand it to any queued writer and run
                // no SQL. The deadline above turns a pool that stays full
                // into 503.
                connection.return_to_pool().await;
                // ponytail: sqlx has no release notification, so poll. Each
                // attempt runs no query but still costs a release ping to
                // PostgreSQL; use a notification if sqlx exposes one.
                tokio::time::sleep(FULL_POOL_RETRY).await;
            };
            let result = async {
                let mut tx = connection.begin_with("BEGIN READ ONLY").await?;
                let budget = Self::statement_budget(deadline)?;
                Self::limit_read_statement(&mut tx, budget).await?;
                Ok(read(&mut tx).await?)
            }
            .await;
            // `return_to_pool` is public but doc-hidden in sqlx-core 0.9.1.
            // `session_restoration_succeeds_on_a_healthy_two_slot_pool` pins
            // this awaited release. Dropping the transaction queued its
            // rollback; the release ping flushes it.
            connection.return_to_pool().await;
            result
        })
        .await
        .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
    }

    /// A bounded read with one REPEATABLE READ snapshot, so two statements
    /// cannot observe a commit that landed between them.
    async fn bounded_snapshot_connection(&self) -> Result<ReadConnection> {
        let Some(deadline) = self.read_deadline else {
            let transaction = self
                .pool
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .await?;
            return Ok(ReadConnection::ReadOnly(transaction, None));
        };
        Self::statement_budget(deadline)?;
        tokio::time::timeout_at(deadline, async {
            let mut transaction = self
                .pool
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .await?;
            let budget = Self::statement_budget(deadline)?;
            let limit = Self::limit_read_statement(&mut transaction, budget).await?;
            Ok(ReadConnection::ReadOnly(transaction, limit))
        })
        .await
        .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
    }

    /// A bounded-read view runs each read in its own `BEGIN READ ONLY`
    /// transaction with a transaction-local `statement_timeout`. Dropping it
    /// rolls back, ending the setting, and returns the connection to the pool.
    async fn bounded_read_connection(&self) -> Result<ReadConnection> {
        let Some(deadline) = self.read_deadline else {
            return Ok(ReadConnection::Pooled(self.pool.acquire().await?));
        };
        // Do not queue for a connection if the release reserve already consumes
        // the budget. Recompute after checkout; a pool error is a different cause.
        Self::statement_budget(deadline)?;
        // The deadline covers the pool, BEGIN and its setup. Cancelling any of
        // them rolls back, as in `write_transaction`.
        tokio::time::timeout_at(deadline, async {
            let mut transaction = self.pool.begin_with("BEGIN READ ONLY").await?;
            let budget = Self::statement_budget(deadline)?;
            let limit = Self::limit_read_statement(&mut transaction, budget).await?;
            Ok(ReadConnection::ReadOnly(transaction, limit))
        })
        .await
        .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
    }

    /// Lower the transaction's `statement_timeout` without raising a stricter limit.
    async fn limit_read_statement(
        connection: &mut PgConnection,
        milliseconds: i32,
    ) -> Result<Option<Duration>> {
        // pg_settings reports milliseconds. Keep a stricter server setting
        // (including ties) and require the setting to exist.
        let installed: bool = sqlx::query_scalar(
            r#"SELECT CASE WHEN setting::int = 0 OR setting::int > $1
                 THEN pg_catalog.set_config('statement_timeout', $1::int::text, true) IS NOT NULL
                 ELSE false END
               FROM pg_catalog.pg_settings WHERE name = 'statement_timeout'"#,
        )
        .bind(milliseconds)
        .fetch_one(&mut *connection)
        .await?;
        Ok(installed.then(|| Duration::from_millis(milliseconds as u64)))
    }

    async fn insert_mitigation_on(connection: &mut PgConnection, m: &Mitigation) -> Result<()> {
        let match_json = serde_json::to_string(&m.match_criteria)?;
        let action_params_json = serde_json::to_string(&m.action_params)?;

        sqlx::query(
            r#"
            INSERT INTO mitigations (
                mitigation_id, scope_hash, pop, customer_id, service_id, victim_ip, vector,
                match_json, action_type, action_params_json, status,
                created_at, updated_at, expires_at, withdrawn_at,
                triggering_event_id, last_event_id, escalated_from_id, reason, rejection_reason,
                signal_group_id, origin_mode, unban_hold_requested_until,
                deferred_unban_operation_id, deferred_unban_event_id, deferred_unban_source,
                deferred_unban_actor_type, deferred_unban_actor, deferred_unban_reason,
                deferred_unban_at, policy_decision, upstreams
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32)
            "#,
        )
        .bind(m.mitigation_id)
        .bind(&m.scope_hash)
        .bind(&m.pop)
        .bind(&m.customer_id)
        .bind(&m.service_id)
        .bind(&m.victim_ip)
        .bind(m.vector.as_str())
        .bind(&match_json)
        .bind(m.action_type.as_str())
        .bind(&action_params_json)
        .bind(m.status.as_str())
        .bind(m.created_at.to_sqlx())
        .bind(m.updated_at.to_sqlx())
        .bind(m.expires_at.to_sqlx())
        .bind(m.withdrawn_at.map(ToSqlx::to_sqlx))
        .bind(m.triggering_event_id)
        .bind(m.last_event_id)
        .bind(m.escalated_from_id)
        .bind(&m.reason)
        .bind(&m.rejection_reason)
        .bind(m.signal_group_id)
        .bind(m.origin_mode.map(crate::config::OperationMode::as_str))
        .bind(m.unban_hold_requested_until.map(ToSqlx::to_sqlx))
        .bind(m.deferred_by.as_ref().map(|deferred| deferred.operation_id))
        .bind(m.deferred_by.as_ref().map(|deferred| deferred.event_id))
        .bind(m.deferred_by.as_ref().map(|deferred| deferred.source.as_str()))
        .bind(m.deferred_by.as_ref().map(|deferred| deferred.actor_type.as_str()))
        .bind(m.deferred_by.as_ref().map(|deferred| deferred.actor.as_str()))
        .bind(m.deferred_by.as_ref().map(|deferred| deferred.reason.as_str()))
        .bind(m.deferred_by.as_ref().map(|deferred| deferred.deferred_at.to_sqlx()))
        .bind(m.policy_decision.as_ref().map(sqlx::types::Json))
        .bind(m.upstreams.as_ref().map(sqlx::types::Json))
        .execute(connection)
        .await?;
        Ok(())
    }

    /// Lock and check who makes a write that creates lasting access, before
    /// anything is written (ADR 035 §12). Returns whether `target` exists.
    ///
    /// Lock order, which every transaction on these rows follows: the directory
    /// identity, its grant, then every operator row in one statement in ID
    /// order. These values are read after the locks, and nothing can change
    /// them before the transaction ends. Only expiry can still come after.
    async fn lock_access_writer(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        writer: &AccessWriter,
        required: &OperatorRole,
        target: Option<Uuid>,
    ) -> Result<(bool, String)> {
        let permitted = |role: &str| {
            role.parse::<OperatorRole>()
                .is_ok_and(|role| role.has_permission(required))
        };
        let mut actor_name = None;
        if let AccessWriter::Session(ActingSession::Directory {
            identity_id,
            grant_id,
            config_hash,
        }) = writer
        {
            sqlx::query(
                "SELECT 1 FROM oidc_identities \
                 WHERE identity_id = $1 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(identity_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(session_ended)?;
            let role: Option<String> = sqlx::query_scalar(
                "SELECT role FROM oidc_grants \
                 WHERE grant_id = $1 AND identity_id = $2 AND config_hash = $3 FOR UPDATE",
            )
            .bind(grant_id)
            .bind(identity_id)
            .bind(&config_hash[..])
            .fetch_optional(&mut **tx)
            .await?;
            if !role.is_some_and(|role| permitted(&role)) {
                return Err(session_ended());
            }
            actor_name = Some(crate::domain::directory_actor(*identity_id));
        }
        let actor = match writer {
            AccessWriter::Session(ActingSession::Local {
                operator_id,
                password_hash,
            }) => Some((*operator_id, password_hash)),
            _ => None,
        };
        let ids: Vec<Uuid> = actor.iter().map(|(id, _)| *id).chain(target).collect();
        let locked: Vec<(Uuid, String, String, String)> = if ids.is_empty() {
            Vec::new()
        } else {
            sqlx::query_as(
                "SELECT operator_id, username, password_hash, role FROM operators \
                 WHERE operator_id = ANY($1) ORDER BY operator_id FOR UPDATE",
            )
            .bind(&ids)
            .fetch_all(&mut **tx)
            .await?
        };
        if let Some((actor, signed_in_with)) = actor {
            // Compared here, so the hash is not a query parameter, which
            // PostgreSQL can log.
            let current = locked.iter().find(|(id, _, hash, role)| {
                *id == actor && hash == signed_in_with.expose_secret() && permitted(role)
            });
            let Some((_, username, _, _)) = current else {
                return Err(session_ended());
            };
            actor_name = Some(username.clone());
        }
        Self::check_access_writer(tx, writer).await?;
        let actor_name = actor_name.unwrap_or_else(|| "prefixdctl".to_string());
        Ok((
            target.is_none_or(|target| locked.iter().any(|(id, ..)| *id == target)),
            actor_name,
        ))
    }

    /// Check the acting session's expiry after the latest lock wait. A write
    /// calls this again as its last statement before `COMMIT`, because an insert
    /// can wait for another transaction that uses the same name. `NOW()` would
    /// be the transaction's start time.
    async fn check_access_writer(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        writer: &AccessWriter,
    ) -> Result<()> {
        let AccessWriter::Session(ActingSession::Directory { grant_id, .. }) = writer else {
            return Ok(());
        };
        let live: Option<bool> = sqlx::query_scalar(
            "SELECT expires_at > clock_timestamp() FROM oidc_grants WHERE grant_id = $1",
        )
        .bind(grant_id)
        .fetch_optional(&mut **tx)
        .await?;
        if live == Some(true) {
            Ok(())
        } else {
            Err(session_ended())
        }
    }

    /// ON CONFLICT keeps the transaction usable for the final writer check.
    async fn insert_api_token_on(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        token: &ApiToken,
        token_hash: &[u8; 32],
        audit: &AuditEntry,
        writer: &AccessWriter,
    ) -> Result<()> {
        let inserted = sqlx::query(
            r#"
            INSERT INTO api_tokens (token_id, name, token_hash, scope, source, pop,
                created_at, created_by, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (name) DO NOTHING
            "#,
        )
        .bind(token.token_id)
        .bind(&token.name)
        .bind(&token_hash[..])
        .bind(token.scope.as_str())
        .bind(token.source.as_deref())
        .bind(token.pop.as_deref())
        .bind(token.created_at.to_sqlx())
        .bind(&token.created_by)
        .bind(token.expires_at.map(ToSqlx::to_sqlx))
        .execute(&mut **tx)
        .await?
        .rows_affected()
            > 0;
        if inserted {
            Self::insert_audit_on(tx, audit).await?;
        }
        Self::check_access_writer(tx, writer).await?;
        if !inserted {
            return Err(PrefixdError::conflict(
                ConflictCause::ResourceExists,
                format!(
                    "token name {:?} is already used; names are never reused",
                    token.name
                ),
            ));
        }
        Ok(())
    }

    async fn insert_audit_on(connection: &mut PgConnection, entry: &AuditEntry) -> Result<()> {
        let details_json = serde_json::to_string(&entry.details)?;
        sqlx::query(
            r#"
            INSERT INTO audit_log (audit_id, timestamp, schema_version, actor_type, actor_id, action, target_type, target_id, details_json)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind(entry.audit_id)
        .bind(entry.timestamp.to_sqlx())
        .bind(entry.schema_version as i32)
        .bind(format!("{:?}", entry.actor_type).to_lowercase())
        .bind(&entry.actor_id)
        .bind(&entry.action)
        .bind(&entry.target_type)
        .bind(&entry.target_id)
        .bind(&details_json)
        .execute(connection)
        .await?;
        Ok(())
    }

    /// Runs under the admission lock. Uses this controller's clock, which also stamped
    /// `created_at` on every row at its POP (one controller per POP).
    async fn check_new_mitigation_rate_on(
        connection: &mut PgConnection,
        pop: &str,
        max: u32,
    ) -> Result<()> {
        let count: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM mitigations WHERE pop = $1 AND created_at > $2) + (SELECT COUNT(*) FROM scrubber_diversions WHERE pop=$1 AND created_at>$2)",
        )
        .bind(pop)
        .bind((Timestamp::now() - NEW_MITIGATION_WINDOW).to_sqlx())
        .fetch_one(connection)
        .await?;
        check_new_mitigation_rate(u32::try_from(count).unwrap_or(u32::MAX), max)
    }

    async fn insert_safelist_on(
        connection: &mut PgConnection,
        prefix: &str,
        added_by: &str,
        reason: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO safelist (prefix, added_at, added_by, reason)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (prefix) DO UPDATE SET added_at = $2, added_by = $3, reason = $4
            "#,
        )
        .bind(prefix)
        .bind(Timestamp::now().to_sqlx())
        .bind(added_by)
        .bind(reason)
        .execute(connection)
        .await?;
        Ok(())
    }

    /// End the open attacks (ADR 045) that these safelist entries cover, in the
    /// transaction that stores the entries. The safelist has no POP, so an entry
    /// ends attacks at every POP. A prefix that is not stored ends nothing.
    pub(crate) async fn end_safelisted_attacks_on(
        tx: &mut PgConnection,
        prefixes: &[String],
    ) -> sqlx::Result<()> {
        let now = Timestamp::now();
        sqlx::query(concat!(
            "INSERT INTO attack_ends (event_id, ended_at, ended_by)
             SELECT e.event_id, $2, 'safelist' FROM events e
             WHERE ",
            unended_sql!("$3"),
            " AND EXISTS (SELECT 1 FROM safelist
                          WHERE prefix = ANY($1)
                            AND prefixd_victim_inet(e.victim_ip) && prefix::inet)"
        ))
        .bind(prefixes)
        .bind(now.to_sqlx())
        .bind((now - MAX_ATTACK_AGE).to_sqlx())
        .execute(tx)
        .await?;
        Ok(())
    }

    /// What an unban selects now, from one snapshot. The replay lock orders it
    /// after an earlier unban of the same ID; the caller locks the rules.
    async fn unban_selection_on(
        tx: &mut PgConnection,
        event: &AttackEvent,
        terms: &crate::domain::UnbanTerms<'_>,
        now: Timestamp,
    ) -> Result<UnbanSelection> {
        let unban = &terms.ends;
        let attacks = terms.attack_policy().await;
        let sql = if attacks.is_none() {
            concat!(
                unban_selection_sql!(),
                " SELECT ARRAY(SELECT mitigation_id FROM selected
                               ORDER BY created_at, mitigation_id) AS rules,
                         ARRAY(SELECT event_id FROM ending) AS ending,
                         NULL::uuid[] AS kept, ",
                provider_rules_sql!("$14")
            )
        } else {
            concat!(
                unban_selection_sql!(),
                // Storing this unban also ends the ban with its ID ($18), whatever
                // the vector of either is. See `own_unban_sql`.
                ", over AS (
                     SELECT event_id FROM ending
                     UNION SELECT e.event_id FROM events e
                     WHERE e.source = $3 AND e.external_event_id = $18
                       AND e.external_event_id <> '' AND e.action = 'ban'
                       AND e.ban_admission_pop = $2
                       AND prefixd_victim_inet(e.victim_ip)
                           IS NOT DISTINCT FROM prefixd_victim_inet($1)
                 ), held AS (
                     SELECT unnest(e.outcome_mitigation_ids) AS mitigation_id, ",
                open_attack_sql!("$16"),
                " AS open FROM events e
                     -- IS TRUE keeps this a hash lookup. As a join it could compare
                     -- each attack with each.
                     WHERE (e.event_id IN (SELECT event_id FROM over)) IS TRUE
                       AND ",
                rule_outcomes_sql!(),
                " AND ",
                current_attack_sql!(),
                "), added AS (
                     -- Rules of this source that those attacks hold and the selection
                     -- above does not reach. One with a pending withdrawal is only
                     -- retried, also when that withdrawal has ended the attack.
                     SELECT m.mitigation_id, m.created_at FROM mitigations m
                     JOIN events c ON c.event_id = m.triggering_event_id
                     WHERE m.pop = $2 AND c.source = $3
                       AND m.mitigation_id NOT IN (SELECT mitigation_id FROM selected)
                       AND (m.mitigation_id IN (SELECT mitigation_id FROM held WHERE open)
                            AND ",
                live_rule_sql!("$17"),
                "           OR m.mitigation_id IN (SELECT mitigation_id FROM held)
                            AND m.status IN ('active', 'escalated')
                            AND EXISTS (SELECT 1 FROM withdrawal_requests w
                                WHERE w.mitigation_id = m.mitigation_id
                                  AND w.completed_at IS NULL))
                 ), considered AS (
                     SELECT mitigation_id, created_at, false AS added FROM selected
                     UNION ALL SELECT mitigation_id, created_at, true FROM added
                 ), listing AS MATERIALIZED (
                     -- First the few that list one of these rules: the end of an
                     -- attack is a lookup for each.
                     SELECT e.* FROM events e
                     WHERE e.attack_mode IS NOT NULL AND ",
                current_attack_sql!(),
                "      AND e.outcome_mitigation_ids
                           && ARRAY(SELECT mitigation_id FROM considered)
                 ), others AS (
                     -- Whatever its answer was, an unknown one too.
                     SELECT unnest(e.outcome_mitigation_ids) AS mitigation_id FROM listing e
                     WHERE e.event_id NOT IN (SELECT event_id FROM over) AND ",
                open_attack_sql!("$16"),
                "
                 ), kept AS (
                     SELECT r.mitigation_id, r.created_at FROM considered r
                     JOIN mitigations m ON m.mitigation_id = r.mitigation_id
                     WHERE NOT EXISTS (
                             -- A pending withdrawal wins.
                             SELECT 1 FROM withdrawal_requests w
                             WHERE w.mitigation_id = r.mitigation_id AND w.completed_at IS NULL)
                       AND (r.mitigation_id IN (SELECT mitigation_id FROM others)
                         -- Only a stored end proves that the last writer is done, not
                         -- its age, its source or that it is gone.
                         OR (r.added AND NOT (
                             m.last_event_id IN (SELECT event_id FROM over)
                             OR EXISTS (SELECT 1 FROM attack_ends a
                                        WHERE a.event_id = m.last_event_id)
                             OR EXISTS (SELECT 1 FROM events e
                                        WHERE e.event_id = m.last_event_id AND e.action = 'ban'
                                          AND EXISTS (SELECT 1 FROM events u WHERE ",
                own_unban_sql!(),
                "))
                         )))
                 )
                 SELECT ARRAY(SELECT mitigation_id FROM considered
                              ORDER BY created_at, mitigation_id) AS rules,
                        ARRAY(SELECT event_id FROM ending) AS ending,
                        ARRAY(SELECT mitigation_id FROM kept
                              ORDER BY created_at, mitigation_id) AS kept, ",
                provider_rules_sql!("$17")
            )
        };
        let (fp_prefix, fp_lower, fp_upper) = match &unban.fingerprint_end {
            Some(fp) => (
                Some(fp.prefix()),
                Some(fp.lower_bound()),
                Some(fp.upper_bound()),
            ),
            None => (None, None, None),
        };
        let mut query = sqlx::query_as(sql)
            .bind(&unban.victim_ip)
            .bind(&unban.pop)
            .bind(&unban.source)
            .bind(crate::domain::victim_lookup_keys(&unban.victim_ip))
            .bind(false)
            .bind(unban.outgoing)
            .bind(unban.vectors(false))
            .bind(&unban.episode)
            .bind((unban.at - MAX_ATTACK_AGE).to_sqlx())
            .bind(unban.vectors(true))
            .bind(fp_prefix)
            .bind(fp_lower)
            .bind(fp_upper);
        if let Some((_, policy)) = &attacks {
            query = query
                .bind(policy.sources.iter().cloned().collect::<Vec<_>>())
                .bind(policy.mode.as_str())
                .bind((now - policy.max_age).to_sqlx())
                .bind(now.to_sqlx())
                .bind(&event.external_event_id);
        } else {
            query = query.bind(now.to_sqlx());
        }
        let mut selection: UnbanSelection = query.fetch_one(tx).await?;
        crate::domain::keep_provider_rules(&mut selection.kept, &selection.providers);
        Ok(selection)
    }
}

// Live-intent predicates in this file match `MitigationStatus::is_active()`:
// `active` and legacy `escalated`. Stored `pending` is not live intent.
/// Active detector-created non-host FlowSpec rows for one customer. Detector
/// rows reference their persisted event; manual CIDRs do not. `NULLIF` keeps
/// the cast safe whatever order the planner evaluates the predicates in.
const ACTIVE_DETECTOR_PREFIX_BY_CUSTOMER: &str = "SELECT COUNT(*) FROM mitigations m WHERE m.action_type != 'blackhole' AND m.customer_id = $1 AND m.status IN ('active', 'escalated') AND masklen(NULLIF(m.match_json::jsonb->>'dst_prefix', '')::inet) < CASE WHEN family(NULLIF(m.match_json::jsonb->>'dst_prefix', '')::inet) = 6 THEN 128 ELSE 32 END AND EXISTS (SELECT 1 FROM events e WHERE e.event_id = m.triggering_event_id)";

const ACTIVE_MITIGATIONS: &str = "SELECT * FROM mitigations WHERE ($1::text IS NULL OR pop = $1) AND status IN ('active', 'escalated')";
const PENDING_WITHDRAWALS: &str = "SELECT * FROM withdrawal_requests WHERE completed_at IS NULL AND ($1::text IS NULL OR pop = $1) ORDER BY requested_at, operation_id";
const SAFELIST_OVERLAPS: &str = "SELECT COUNT(*) FROM safelist WHERE $1::inet && prefix::inet";

#[async_trait]
impl RepositoryTrait for Repository {
    async fn list_diversions(&self, pop: &str) -> Result<Vec<crate::scrubber::Diversion>> {
        self.read_phase("list_diversions", async |db| {
        let rows: Vec<String> = sqlx::query_scalar("SELECT snapshot_json FROM scrubber_diversions WHERE pop=$1 AND status IN ('pending','active','withdrawing') ORDER BY created_at,id LIMIT 1001")
            .bind(pop).fetch_all(&mut *db.bounded_read_connection().await?).await?;
        if rows.len() > 1000 {
            return Err(PrefixdError::Internal(
                "scrubber inventory exceeds its read bound".into(),
            ));
        }
        rows.iter()
            .map(|row| {
                let intent: crate::scrubber::Diversion = serde_json::from_str(row)?;
                intent.validate()?;
                if intent.pop != pop || !intent.status.outstanding() {
                    return Err(PrefixdError::Internal(
                        "inconsistent scrubber snapshot".into(),
                    ));
                }
                Ok(intent)
            })
            .collect()
        }).await
    }
    async fn get_diversion(&self, id: Uuid) -> Result<Option<crate::scrubber::Diversion>> {
        self.read_phase("get_diversion", async |db| {
            let row: Option<String> =
                sqlx::query_scalar("SELECT snapshot_json FROM scrubber_diversions WHERE id=$1")
                    .bind(id)
                    .fetch_optional(&mut *db.bounded_read_connection().await?)
                    .await?;
            row.map(|row| {
                let intent: crate::scrubber::Diversion = serde_json::from_str(&row)?;
                intent.validate()?;
                Ok(intent)
            })
            .transpose()
        })
        .await
    }
    async fn admit_diversion(
        &self,
        intent: &crate::scrubber::Diversion,
        profile: &crate::scrubber::ScrubberProfile,
        quotas: &QuotasConfig,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<crate::scrubber::Diversion> {
        const OP: &str = "admit_diversion";
        let (tx, intent) = self.prepare_write(OP, false, "scrubber admission timed out", async |db| {
            let mut tx = db.write_transaction(5000, 5000).await?;
            sqlx::query("SELECT pg_advisory_xact_lock(1886545528, 1903522164)").execute(&mut *tx).await?;
            let conflict: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mitigations m WHERE m.pop=$1 AND $2::inet <<= (CASE WHEN m.match_json::jsonb->>'dst_prefix' = '' AND m.match_json::jsonb->'scope'->'identity'->>'family' = 'ipv4' AND m.match_json::jsonb->>'src_prefix' IS NOT NULL AND family((m.match_json::jsonb->>'src_prefix')::inet) = 4 THEN '0.0.0.0/0' WHEN m.match_json::jsonb->>'dst_prefix' = '' AND m.match_json::jsonb->'scope'->'identity'->>'family' = 'ipv6' AND m.match_json::jsonb->>'src_prefix' IS NOT NULL AND family((m.match_json::jsonb->>'src_prefix')::inet) = 6 THEN '::/0' ELSE m.match_json::jsonb->>'dst_prefix' END)::inet AND (m.status IN ('active','escalated') OR EXISTS(SELECT 1 FROM withdrawal_requests w WHERE w.mitigation_id=m.mitigation_id AND w.completed_at IS NULL))) OR EXISTS(SELECT 1 FROM scrubber_diversions WHERE pop=$1 AND victim=$2::inet AND status IN ('pending','active','withdrawing'))")
                .bind(&intent.pop).bind(intent.victim()).fetch_one(&mut *tx).await?;
            if conflict {
                return Err(PrefixdError::conflict(
                    ConflictCause::PairOverlap,
                    "victim has live or pending mitigation intent",
                ));
            }
            // Victim as source (ADR 030 R5): a pair refuses any live or pending
            // rule whose source contains the victim, and while a pair is
            // outstanding such a rule is refused.
            let source_conflict: bool = if intent.return_rule.is_some() {
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mitigations m WHERE m.pop=$1 AND m.match_json::jsonb->>'src_prefix' IS NOT NULL AND $2::inet <<= (m.match_json::jsonb->>'src_prefix')::inet AND (m.status IN ('active','escalated') OR EXISTS(SELECT 1 FROM withdrawal_requests w WHERE w.mitigation_id=m.mitigation_id AND w.completed_at IS NULL))) OR EXISTS(SELECT 1 FROM scrubber_diversions d WHERE d.pop=$1 AND d.status IN ('pending','active','withdrawing') AND d.snapshot_json::jsonb->'rule'->'nlri'->>'src_prefix' IS NOT NULL AND $2::inet <<= (d.snapshot_json::jsonb->'rule'->'nlri'->>'src_prefix')::inet)")
                    .bind(&intent.pop).bind(intent.victim()).fetch_one(&mut *tx).await?
            } else if let Some(source) = &intent.rule.nlri.src_prefix {
                sqlx::query_scalar(PAIR_VICTIM_IN_SOURCE).bind(&intent.pop).bind(source).fetch_one(&mut *tx).await?
            } else { false };
            if source_conflict {
                return Err(PrefixdError::conflict(
                    ConflictCause::PairOverlap,
                    "victim is the source of live or pending mitigation intent",
                ));
            }
            let rules = u32::try_from(intent.legs().count()).unwrap_or(u32::MAX);
            let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scrubber_diversions WHERE pop=$1 AND status IN ('pending','active','withdrawing')").bind(&intent.pop).fetch_one(&mut *tx).await?;
            check_active_quota("scrubber_inventory", u32::try_from(total).unwrap_or(u32::MAX),1000)?;
            let active: i64 = sqlx::query_scalar(concat!("SELECT ", diversion_rules!(), " FROM scrubber_diversions WHERE pop=$1 AND profile_id=$2 AND status IN ('pending','active','withdrawing')"))
                .bind(&intent.pop).bind(&profile.id).fetch_one(&mut *tx).await?;
            check_room("scrubber_profile", u32::try_from(active).unwrap_or(u32::MAX), rules, profile.max_active)?;
            let new: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scrubber_diversions WHERE pop=$1 AND profile_id=$2 AND created_at>$3")
                .bind(&intent.pop).bind(&profile.id).bind((Timestamp::now()-NEW_MITIGATION_WINDOW).to_sqlx()).fetch_one(&mut *tx).await?;
            check_new_mitigation_rate(u32::try_from(new).unwrap_or(u32::MAX), profile.max_new_per_minute)?;
            for (scope, limit) in [("customer",quotas.max_active_per_customer),("pop",quotas.max_active_per_pop),("global",quotas.max_active_global)] {
                let count: i64 = sqlx::query_scalar(active_flowspec_scope_count_sql!())
                    .bind(scope).bind(&intent.customer_id).bind(&intent.pop).fetch_one(&mut *tx).await?;
                check_room(scope, u32::try_from(count).unwrap_or(u32::MAX), rules, limit)?;
            }
            Self::check_new_mitigation_rate_on(&mut tx, &intent.pop,quotas.max_new_per_minute).await?;
            // A rollback leaves a gap in the sequence, never a reused revision.
            let revision: i64 = sqlx::query_scalar("SELECT nextval('scrubber_admission_revision')").fetch_one(&mut *tx).await?;
            let mut intent = intent.clone(); intent.rule.revision = revision.try_into().map_err(|_| PrefixdError::Internal("scrubber revision exhausted".into()))?;
            // Both legs carry the row's single admission revision (ADR 030 R3).
            if let Some(leg) = &mut intent.return_rule { leg.revision = intent.rule.revision; }
            intent.validate()?;
            sqlx::query("INSERT INTO scrubber_diversions(id,pop,victim,customer_id,profile_id,profile_revision,admission_revision,status,created_at,snapshot_json) VALUES($1,$2,$3::inet,$4,$5,$6,$7,$8,$9,$10)")
                .bind(intent.id).bind(&intent.pop).bind(intent.victim()).bind(&intent.customer_id).bind(&intent.profile.id).bind(&intent.profile.revision).bind(revision).bind(intent.status.as_str()).bind(intent.created_at.to_sqlx()).bind(serde_json::to_string(&intent)?).execute(&mut *tx).await?;
            Self::insert_audit_on(&mut tx,&intent.audit("scrubber_admit")).await?;
            Ok::<_,PrefixdError>((tx,intent))
        }).await?;
        self.commit_prepared(
            OP,
            CommitContext::Diversion {
                diversion_id: intent.id,
                action: "scrubber_admit",
            },
            tx,
            fence,
        )
        .await?;
        Ok(intent)
    }
    async fn save_diversion(
        &self,
        intent: &crate::scrubber::Diversion,
        action: &str,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        // Interactive turns stop charging database time before COMMIT. The
        // scheduled pass also has a four-second outer deadline, so it can
        // lose a COMMIT reply. The next pass rereads the rows before draining.
        // Window and withdrawal intent authorize a later RPC. Only recording
        // its result or latching a failure may use the finishing reserve.
        let finishing = matches!(
            action,
            "scrubber_withdrawn"
                | "scrubber_observed_local"
                | "scrubber_generation"
                | "scrubber_export_observed"
                | "scrubber_latched"
                | "scrubber_withdraw_unconfirmed"
        );
        let tx = self.prepare_write("save_diversion", finishing, "scrubber save timed out", async |db| {
            let mut tx = db.write_transaction(5000, 5000).await?;
            // Mirrors Diversion::may_replace: lifecycle only moves forward, and the
            // first withdrawal reason and requester are immutable.
            let result = sqlx::query("UPDATE scrubber_diversions SET status=$2,snapshot_json=$3 WHERE id=$1 AND pop=$4 AND admission_revision=$5 AND (snapshot_json::jsonb - ARRAY['status','withdrawal_reason','withdrawal_actor','windows','generation','last_error','export_observation','return_export_observation']) = ($3::jsonb - ARRAY['status','withdrawal_reason','withdrawal_actor','windows','generation','last_error','export_observation','return_export_observation']) AND (status=$2 OR (status='pending' AND $2 IN ('active','withdrawing')) OR (status='active' AND $2='withdrawing') OR (status='withdrawing' AND $2='withdrawn')) AND COALESCE(snapshot_json::jsonb->'withdrawal_reason','null'::jsonb) IN ('null'::jsonb, $3::jsonb->'withdrawal_reason') AND COALESCE(snapshot_json::jsonb->'withdrawal_actor','null'::jsonb) IN ('null'::jsonb, $3::jsonb->'withdrawal_actor')")
                .bind(intent.id).bind(intent.status.as_str()).bind(serde_json::to_string(intent)?).bind(&intent.pop).bind(i64::try_from(intent.rule.revision).unwrap_or(-1)).execute(&mut *tx).await?;
            if result.rows_affected() != 1 {
                return Err(PrefixdError::conflict(
                    ConflictCause::ScrubberState,
                    "scrubber intent changed",
                ));
            }
            Self::insert_audit_on(&mut tx, &intent.audit(action)).await?;
            Ok::<_, PrefixdError>(tx)
        })
        .await?;
        let committed = self
            .commit_prepared(
                "save_diversion",
                CommitContext::Diversion {
                    diversion_id: intent.id,
                    action,
                },
                tx,
                fence,
            )
            .await;
        // A withdrawal's first save is the only diversion save whose unknown
        // outcome is reported separately from a pre-commit refusal.
        if action == "scrubber_withdraw_requested" {
            committed.map_err(withdrawal_commit)
        } else {
            committed
        }
    }

    async fn insert_scrubber_audit(
        &self,
        entry: &AuditEntry,
        fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<()> {
        const OP: &str = "insert_scrubber_audit";
        let tx = self
            .prepare_write(OP, true, "scrubber audit timed out", async |db| {
                let mut tx = db.write_transaction(5000, 5000).await?;
                Self::insert_audit_on(&mut tx, entry).await?;
                Ok(tx)
            })
            .await?;
        self.commit_prepared(OP, CommitContext::Audit(entry.audit_id), tx, Some(fence))
            .await
    }
    fn for_lifecycle(self: Arc<Self>, budget: super::DbBudget) -> Result<Arc<dyn RepositoryTrait>> {
        if self.read_deadline.is_some() || self.budget.is_some() {
            return Err(PrefixdError::Config("repository already scoped".into()));
        }
        Ok(Arc::new(Self {
            pool: self.pool.clone(),
            read_deadline: None,
            budget: Some(Arc::new(budget)),
            credential_reads: self.credential_reads.clone(),
        }))
    }

    fn for_bounded_reads(self: Arc<Self>, deadline: Instant) -> Result<Arc<dyn RepositoryTrait>> {
        if self.budget.is_some() {
            return Err(PrefixdError::Config("repository already scoped".into()));
        }
        Ok(Arc::new(self.at_deadline(deadline)))
    }

    async fn register_speaker_target(
        &self,
        pop: &str,
        target: &crate::domain::SpeakerTarget,
        adopt_legacy: bool,
    ) -> Result<crate::domain::VerifiedSpeakerBinding> {
        use crate::domain::{VerifiedSpeakerBinding, binding_mismatch};
        if pop.is_empty() {
            return Err(crate::error::PrefixdError::Config(
                "speaker POP must not be empty".into(),
            ));
        }
        let mut tx = self.begin_startup_or_access_write().await?;
        // Also serializes the absent-row case and competing POPs for one target.
        // This is startup ownership registration, not an interprocess runtime lease.
        sqlx::query("LOCK TABLE speaker_pop_bindings IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO speaker_targets (target_id, backend, endpoint, routing_namespace) VALUES ($1, $2, $3, $4) ON CONFLICT (backend, endpoint, routing_namespace) DO NOTHING")
            .bind(Uuid::new_v4()).bind(target.backend).bind(&target.endpoint).bind(target.namespace)
            .execute(&mut *tx).await?;
        let target_id: Uuid = sqlx::query_scalar("SELECT target_id FROM speaker_targets WHERE backend = $1 AND endpoint = $2 AND routing_namespace = $3")
            .bind(target.backend).bind(&target.endpoint).bind(target.namespace)
            .fetch_one(&mut *tx).await?;
        let assigned: Option<Uuid> =
            sqlx::query_scalar("SELECT target_id FROM speaker_pop_bindings WHERE pop = $1")
                .bind(pop)
                .fetch_optional(&mut *tx)
                .await?;
        let foreign: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM speaker_pop_bindings WHERE target_id = $1 AND pop <> $2)",
        )
        .bind(target_id)
        .bind(pop)
        .fetch_one(&mut *tx)
        .await?;
        if assigned.is_some_and(|assigned| assigned != target_id) || foreign {
            return Err(binding_mismatch());
        }
        let legacy: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mitigations WHERE pop = $1) OR EXISTS (SELECT 1 FROM withdrawal_requests WHERE pop = $1) OR EXISTS (SELECT 1 FROM flowspec_announcements WHERE pop = $1)")
            .bind(pop).fetch_one(&mut *tx).await?;
        let unbound_requests: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM withdrawal_requests WHERE pop = $1 AND target_id IS NULL)")
            .bind(pop).fetch_one(&mut *tx).await?;
        let mismatched_requests: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM withdrawal_requests WHERE pop = $1 AND completed_at IS NULL AND target_id IS NOT NULL AND target_id <> $2)")
            .bind(pop).bind(target_id).fetch_one(&mut *tx).await?;
        if mismatched_requests {
            return Err(binding_mismatch());
        }
        if !adopt_legacy && ((assigned.is_none() && legacy) || unbound_requests) {
            return Err(crate::error::PrefixdError::conflict(
                ConflictCause::SpeakerTarget,
                "legacy speaker state requires explicit original-target adoption with --adopt-legacy-speaker",
            ));
        }
        if assigned.is_none() {
            sqlx::query("INSERT INTO speaker_pop_bindings (pop, target_id) VALUES ($1, $2)")
                .bind(pop)
                .bind(target_id)
                .execute(&mut *tx)
                .await?;
        }
        let attached = if adopt_legacy {
            sqlx::query("UPDATE withdrawal_requests SET target_id = $2 WHERE pop = $1 AND target_id IS NULL")
                .bind(pop).bind(target_id).execute(&mut *tx).await?.rows_affected()
        } else {
            0
        };
        if adopt_legacy && ((assigned.is_none() && legacy) || attached > 0) {
            let entry = AuditEntry::new(
                ActorType::System,
                Some("adopt-legacy-speaker".into()),
                "adopt_speaker_target",
                Some("speaker_target"),
                Some(target_id.to_string()),
                serde_json::json!({"pop": pop, "attached_withdrawals": attached}),
            );
            sqlx::query("INSERT INTO audit_log (audit_id, timestamp, actor_type, actor_id, action, target_type, target_id, details_json) VALUES ($1, $2, 'system', $3, $4, $5, $6, $7)")
                .bind(entry.audit_id).bind(entry.timestamp.to_sqlx()).bind(entry.actor_id).bind(entry.action)
                .bind(entry.target_type).bind(entry.target_id).bind(serde_json::to_string(&entry.details)?)
                .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(VerifiedSpeakerBinding::new(
            pop.into(),
            target_id,
            target.clone(),
        ))
    }

    async fn registered_speaker_target_id(
        &self,
        target: &crate::domain::SpeakerTarget,
    ) -> Result<Option<Uuid>> {
        Ok(sqlx::query_scalar("SELECT target_id FROM speaker_targets WHERE backend = $1 AND endpoint = $2 AND routing_namespace = $3")
            .bind(target.backend).bind(&target.endpoint).bind(target.namespace)
            .fetch_optional(&self.pool).await?)
    }

    async fn tag_unknown_origin(
        &self,
        pop: &str,
        mode: crate::config::OperationMode,
    ) -> Result<u64> {
        let mut tx = self.begin_startup_or_access_write().await?;
        let tagged = sqlx::query("UPDATE mitigations SET origin_mode = $2 WHERE pop = $1 AND origin_mode IS NULL AND status IN ('active', 'escalated')")
            .bind(pop).bind(mode.as_str()).execute(&mut *tx).await?.rows_affected();
        if tagged > 0 {
            let entry = unknown_origin_audit(pop, mode, tagged);
            sqlx::query("INSERT INTO audit_log (audit_id, timestamp, actor_type, actor_id, action, target_type, target_id, details_json) VALUES ($1, $2, 'system', $3, $4, $5, $6, $7)")
                .bind(entry.audit_id).bind(entry.timestamp.to_sqlx()).bind(entry.actor_id).bind(entry.action)
                .bind(entry.target_type).bind(entry.target_id).bind(serde_json::to_string(&entry.details)?)
                .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(tagged)
    }

    async fn insert_event(&self, event: &AttackEvent) -> Result<()> {
        Self::insert_event_on(&mut *self.pool.acquire().await?, event, None).await
    }

    async fn insert_event_fenced(
        &self,
        event: &AttackEvent,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        let tx = self
            .prepare_write(
                "insert_event",
                false,
                "event insert timed out",
                async |db| {
                    let mut tx = db.write_transaction(5000, 5000).await?;
                    Self::insert_event_on(&mut tx, event, None).await?;
                    Ok(tx)
                },
            )
            .await?;
        self.commit_prepared(
            "insert_event",
            CommitContext::Event(event.event_id),
            tx,
            fence,
        )
        .await
    }

    #[cfg(any(test, feature = "test-utils"))]
    async fn insert_legacy_unban_for_test(
        &self,
        event: &AttackEvent,
        pop: &str,
        targets: &[Uuid],
    ) -> Result<()> {
        Self::insert_event_on(
            &mut *self.pool.acquire().await?,
            event,
            Some(UnbanRecord {
                pop,
                targets,
                ..Default::default()
            }),
        )
        .await
    }

    async fn begin_unban_plan(
        &self,
        event: &AttackEvent,
        terms: &crate::domain::UnbanTerms<'_>,
        guard: Option<&crate::domain::UnbanCommitGuard<'_>>,
    ) -> Result<crate::domain::UnbanPlanOutcome> {
        let db = self.at_deadline(terms.deadline);
        let pop = terms.ends.pop.as_str();
        let (mut tx, now, selection) = loop {
            let mut tx = db.write_transaction(5000, 5000).await?;
            // As in `ReadConnection::without_jit`; it ends with the transaction.
            sqlx::query("SET LOCAL jit = off").execute(&mut *tx).await?;
            Self::lock_unban_replay(
                &mut tx,
                pop,
                &event.source,
                event.external_event_id.as_deref(),
            )
            .await?;
            // Another controller can have recorded this event after the caller's
            // lookup. The advisory lock makes this read decisive.
            if let Some(external_id) = event
                .external_event_id
                .as_deref()
                .filter(|id| !id.is_empty())
                && let Some(original) =
                    Self::unban_replay_on(&mut tx, pop, &event.source, external_id).await?
            {
                // A controller that lost the fence leaves the answer to its successor.
                if let Some(guard) = guard {
                    guard.ensure_held()?;
                }
                return Ok(crate::domain::UnbanPlanOutcome::AlreadyRecorded(original));
            }
            let now = terms.clock.now();
            let selection = Self::unban_selection_on(&mut tx, event, terms, now).await?;
            if selection.rules.is_empty() {
                break (tx, now, selection);
            }
            // One lock order for every rule, whatever its disposition. The wait
            // for the replay lock already spent some of the time.
            db.limit_transaction(&mut tx, 5000, 5000).await?;
            let mut locked = selection.rules;
            locked.sort_unstable();
            sqlx::query(
                "SELECT mitigation_id FROM mitigations WHERE mitigation_id = ANY($1)
                 ORDER BY mitigation_id FOR UPDATE",
            )
            .bind(&locked)
            .execute(&mut *tx)
            .await?;
            // Every writer of a rule holds its row lock to COMMIT, so this sees
            // what each of them left.
            let now = terms.clock.now();
            let selection = Self::unban_selection_on(&mut tx, event, terms, now).await?;
            let grew = |id: &Uuid| locked.binary_search(id).is_err();
            if !selection.rules.iter().any(grew) {
                break (tx, now, selection);
            }
            // Locking the new rule now could take the locks out of order.
            tx.rollback().await?;
        };
        let binding: Option<Uuid> =
            sqlx::query_scalar("SELECT target_id FROM speaker_pop_bindings WHERE pop = $1")
                .bind(pop)
                .fetch_optional(&mut *tx)
                .await?;
        let mut active = if selection.rules.is_empty() {
            Vec::new()
        } else {
            sqlx::query_as::<_, MitigationRow>(ACTIVE_MITIGATIONS)
                .bind(pop)
                .fetch_all(&mut *tx)
                .await?
                .into_iter()
                .map(Mitigation::from_row)
                .collect::<Result<Vec<_>>>()?
        };
        // A kept rule is not a target: nothing about it is prepared or written.
        let kept = selection.kept.as_deref().unwrap_or_default();
        let rules = (selection.rules.iter())
            .filter(|id| !kept.contains(id))
            .map(|id| {
                let rule = active.iter().find(|rule| rule.mitigation_id == *id);
                rule.ok_or(PrefixdError::MitigationNotFound(*id))
            })
            .collect::<Result<Vec<_>>>()?;
        let crate::domain::UnbanDecision {
            targets,
            withdrawals,
            deferrals,
            refusal,
        } = terms.decide(event.event_id, rules, &active, now)?;
        if withdrawals
            .iter()
            .any(|request| request.target_id != binding)
        {
            return Err(crate::domain::binding_mismatch());
        }
        // The row locks above keep this read stable: an operator withdrawal
        // inserts its immutable request while holding the same lock, so after
        // the lock wait this sees every request that won.
        let mut pending = std::collections::HashMap::new();
        if !deferrals.is_empty() {
            let deferral_ids: Vec<Uuid> = deferrals
                .iter()
                .map(|deferral| deferral.mitigation_id)
                .collect();
            let rows = sqlx::query_as::<_, WithdrawalRequest>(
                "SELECT * FROM withdrawal_requests WHERE mitigation_id = ANY($1) AND pop = $2 AND completed_at IS NULL",
            )
            .bind(&deferral_ids)
            .bind(pop)
            .fetch_all(&mut *tx)
            .await?;
            for row in rows {
                if row.target_id != binding {
                    return Err(crate::domain::binding_mismatch());
                }
                pending.insert(row.mitigation_id, row);
            }
        }
        let mut requests = Vec::with_capacity(targets.len());
        for request in &withdrawals {
            let start = Self::begin_withdrawal_on(&mut tx, request).await?;
            requests.push(start.request);
        }
        let mut deferred_ids = Vec::with_capacity(deferrals.len());
        let mut deferred_operations = Vec::with_capacity(deferrals.len());
        let mut updated_rows = Vec::with_capacity(deferrals.len());
        for deferral in &deferrals {
            // Immutable withdrawal intent wins. Deferring the row would move
            // its expiry and break the pending request's optimistic match, so
            // this unban only retries the intent that already exists.
            if let Some(existing) = pending.remove(&deferral.mitigation_id) {
                requests.push(existing);
                continue;
            }
            deferred_ids.push(deferral.mitigation_id);
            deferred_operations.push(deferral.deferred.operation_id);
            if deferral.already_deferred {
                continue;
            }
            let updated = sqlx::query_as::<_, MitigationRow>(
                r#"UPDATE mitigations SET
                    expires_at = LEAST(expires_at, $2),
                    updated_at = $3,
                    deferred_unban_operation_id = $4,
                    deferred_unban_event_id = $5,
                    deferred_unban_source = $6,
                    deferred_unban_actor_type = $7,
                    deferred_unban_actor = $8,
                    deferred_unban_reason = $9,
                    deferred_unban_at = $10
                WHERE mitigation_id = $1
                  AND status IN ('active', 'escalated')
                  AND deferred_unban_operation_id IS NULL
                RETURNING *"#,
            )
            .bind(deferral.mitigation_id)
            .bind(deferral.hold_until.to_sqlx())
            .bind(now.to_sqlx())
            .bind(deferral.deferred.operation_id)
            .bind(deferral.deferred.event_id)
            .bind(&deferral.deferred.source)
            .bind(&deferral.deferred.actor_type)
            .bind(&deferral.deferred.actor)
            .bind(&deferral.deferred.reason)
            .bind(deferral.deferred.deferred_at.to_sqlx())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| {
                PrefixdError::conflict(ConflictCause::UnbanState, "detector unban target changed")
            })?;
            let updated = Mitigation::from_row(updated)?;
            let mut entry = crate::observability::AuditEntry::unban_deferred(
                &updated,
                &deferral.deferred,
                deferral.hold_until,
            );
            entry.timestamp = now;
            Self::insert_audit_on(&mut tx, &entry).await?;
            for row in &mut active {
                if row.mitigation_id == updated.mitigation_id {
                    row.clone_from(&updated);
                }
            }
            updated_rows.push(updated);
        }
        let record = UnbanRecord {
            pop,
            targets: &targets,
            deferred: &deferred_ids,
            decided: (selection.kept.as_deref()).map(|kept| (kept, &deferred_operations[..])),
        };
        Self::insert_event_on(&mut tx, event, Some(record)).await?;
        // The attacks that the decision saw, not those that match by now.
        sqlx::query(
            "INSERT INTO attack_ends (event_id, ended_at, ended_by)
             SELECT id, $2, 'unban' FROM unnest($1::uuid[]) AS id",
        )
        .bind(&selection.ending)
        .bind(now.to_sqlx())
        .execute(&mut *tx)
        .await?;
        // A controller that lost the fence since the caller's turn began, or one
        // that is late, must not persist intent, an audit entry or a replay record.
        if let Some(guard) = guard {
            guard.enter_commit(active, terms.deadline)?;
        }
        tx.commit().await?;
        Ok(crate::domain::UnbanPlanOutcome::Committed(
            crate::domain::UnbanCommit {
                requests,
                targets,
                deferred_ids,
                kept_ids: selection.kept.unwrap_or_default(),
                updated: updated_rows,
                refusal,
            },
        ))
    }

    async fn find_unban_replay(
        &self,
        pop: &str,
        source: &str,
        external_id: &str,
    ) -> Result<Option<UnbanReplay>> {
        // A dropped COMMIT can still land. Wait for that entire unban before
        // deciding that its replay record is absent.
        let mut tx = self.write_transaction(5000, 5000).await?;
        Self::lock_unban_replay(&mut tx, pop, source, Some(external_id)).await?;
        let replay = Self::unban_replay_on(&mut tx, pop, source, external_id).await?;
        tx.commit().await?;
        Ok(replay)
    }

    async fn find_ban_event_by_external_id(
        &self,
        source: &str,
        external_id: &str,
    ) -> Result<Option<AttackEvent>> {
        // Nothing is written, so dropping the transaction releases the lock: no COMMIT.
        let lookup = async |db: &Self| -> Result<Option<AttackEvent>> {
            let mut tx = db.write_transaction(3000, 4000).await?;
            Self::lock_ban_event_on(&mut tx, source, external_id).await
        };
        if self.budget.is_some() {
            return self
                .prepare_write(
                    "find_ban_event_by_external_id",
                    false,
                    "ban lookup timed out",
                    lookup,
                )
                .await;
        }
        tokio::time::timeout(Duration::from_secs(5), lookup(self))
            .await
            .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
    }

    async fn begin_ban_admission(
        &self,
        pop: &str,
        input: &AttackEvent,
    ) -> Result<super::BanAdmission> {
        use super::DetectorEnd;
        // The operation label of the lookup it extends. Nothing is written, so
        // dropping the transaction releases the event lock: no COMMIT.
        self.prepare_write(
            "find_ban_event_by_external_id",
            false,
            "ban lookup timed out",
            async |db| {
                let mut tx = db.write_transaction(3000, 4000).await?;
                let previous = match input.external_event_id.as_deref() {
                    Some(id) => Self::lock_ban_event_on(&mut tx, &input.source, id).await?,
                    None => None,
                };
                // A later statement, so it sees a pause that committed while the
                // event lock waited. It takes no row lock: the event is already
                // locked, and the lock order is control row first. The writes of
                // this ban check the revision again under that lock.
                let outgoing = previous.is_none().then(|| input.outgoing_only()).flatten();
                let control = match input.external_event_id.as_deref() {
                    Some(id) if !id.is_empty() && previous.is_none() && outgoing.is_none() => {
                        Self::fresh_ban_control(&mut tx, pop, &input.source, id).await?
                    }
                    _ => Self::read_automation_control(&mut tx, automation_control_sql!(""), pop)
                        .await?
                        .unwrap_or_else(|| AutomationControl::never_paused(pop)),
                };
                let mut admission = super::BanAdmission {
                    control,
                    previous,
                    outgoing,
                    end: None,
                };
                if let Some(event) = admission.candidate(input) {
                    // A miss locked no event: reuse this transaction. For a
                    // retry release the event before waiting for replay.
                    if admission.previous.is_some() {
                        drop(tx);
                        tx = db.write_transaction(3000, 4000).await?;
                        Self::lock_unban_replay(
                            &mut tx,
                            pop,
                            &event.source,
                            event.external_event_id.as_deref(),
                        )
                        .await?;
                    }
                    // A fresh statement after the lock sees a late COMMIT.
                    let unban = sqlx::query_scalar::<_, Uuid>(concat!(
                        "SELECT u.event_id FROM events u CROSS JOIN
                         (VALUES ($1::text, $2::text, $3::text, $4::text, $5::timestamptz))
                         AS e(source, external_event_id, ban_admission_pop, victim_ip, ingested_at)
                         WHERE ",
                        own_unban_sql!(),
                        " LIMIT 1"
                    ))
                    .bind(&event.source)
                    .bind(&event.external_event_id)
                    .bind(pop)
                    .bind(&event.victim_ip)
                    .bind(event.ingested_at.to_sqlx())
                    .fetch_optional(&mut *tx)
                    .await?;
                    // A different or absent unban ID can only have ended a
                    // stored attack. Never make a fresh ban wait on attack_ends.
                    admission.end = if let Some(id) = unban {
                        Some(DetectorEnd::Paired(id))
                    } else if admission.previous.is_some() {
                        let ended: bool = sqlx::query_scalar(
                            "SELECT EXISTS (SELECT 1 FROM attack_ends
                             WHERE event_id = $1 AND ended_by = 'unban')",
                        )
                        .bind(event.event_id)
                        .fetch_one(&mut *tx)
                        .await?;
                        ended.then_some(DetectorEnd::Recorded)
                    } else {
                        None
                    };
                }
                Ok(admission)
            },
        )
        .await
    }

    async fn store_ended_ban(
        &self,
        event: &AttackEvent,
        stored: bool,
        audit: &AuditEntry,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        let tx = self
            .prepare_write(
                "store_ended_ban",
                false,
                "late ban storage timed out",
                async |db| {
                    let mut tx = db.write_transaction(3000, 4000).await?;
                    if stored {
                        let finished = sqlx::query(
                            "UPDATE events SET outcome = $3, outcome_reason = $4,
                                 port_coverage = NULL, attack_mode = NULL, attack_rules_refused = NULL
                             WHERE event_id = $1 AND ban_admission_pop = $2 AND action = 'ban'
                               AND (outcome IS NULL OR outcome = 'failed')
                               AND outcome_mitigation_ids = '{}'",
                        )
                        .bind(event.event_id)
                        .bind(&event.ban_admission_pop)
                        .bind(event.outcome.outcome.as_str())
                        .bind(&event.outcome.outcome_reason)
                        .execute(&mut *tx)
                        .await?;
                        if finished.rows_affected() != 1 {
                            return Err(PrefixdError::BanAdmissionChanged);
                        }
                    } else {
                        Self::insert_event_on(&mut tx, event, None).await?;
                    }
                    Self::insert_audit_on(&mut tx, audit).await?;
                    Ok(tx)
                },
            )
            .await?;
        self.commit_prepared(
            "store_ended_ban",
            CommitContext::Event(event.event_id),
            tx,
            fence,
        )
        .await
    }

    async fn store_paused_ban(
        &self,
        event: &AttackEvent,
        stored: bool,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        let pop = event
            .ban_admission_pop
            .as_deref()
            .ok_or_else(|| PrefixdError::Internal("a paused ban needs its admission POP".into()))?;
        let tx = self
            .prepare_write(
                "store_paused_ban",
                false,
                "paused event storage timed out",
                async |db| {
                    let mut tx = db.write_transaction(5000, 5000).await?;
                    let control = Self::lock_automation_control(
                        &mut tx,
                        automation_control_sql!(" FOR SHARE"),
                        pop,
                    )
                    .await?;
                    if !control.paused {
                        return Err(PrefixdError::AutomationChanged);
                    }
                    if !stored {
                        Self::insert_event_on(&mut tx, event, None).await?;
                    }
                    let finished = sqlx::query(
                        "UPDATE events SET outcome = 'paused', outcome_reason = $3, port_coverage = NULL,
                             attack_mode = NULL
                         WHERE event_id = $1 AND action = 'ban' AND ban_admission_pop = $2
                           AND (outcome IS NULL OR outcome = 'failed')
                           AND outcome_mitigation_ids = '{}'",
                    )
                    .bind(event.event_id)
                    .bind(pop)
                    .bind(paused_reason(&control))
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                    if finished != 1 {
                        return Err(PrefixdError::BanAdmissionChanged);
                    }
                    sqlx::query(
                        "INSERT INTO automation_paused_events (pop, revision, event_id)
                         VALUES ($1, $2, $3)",
                    )
                    .bind(pop)
                    .bind(control.revision)
                    .bind(event.event_id)
                    .execute(&mut *tx)
                    .await?;
                    Ok(tx)
                },
            )
            .await?;
        self.commit_prepared(
            "store_paused_ban",
            CommitContext::Event(event.event_id),
            tx,
            fence,
        )
        .await
    }

    async fn automation_control(&self, pop: &str) -> Result<AutomationControl> {
        self.read_phase("automation_control", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            Ok(
                Self::read_automation_control(&mut connection, automation_control_sql!(""), pop)
                    .await?
                    .unwrap_or_else(|| AutomationControl::never_paused(pop)),
            )
        })
        .await
    }

    async fn set_automation(
        &self,
        pop: &str,
        paused: bool,
        actor: &str,
        reason: Option<&str>,
        expected_revision: Option<i64>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<(AutomationControl, bool)> {
        let (tx, before, after) = self
            .prepare_write(
                "set_automation",
                false,
                "automation change timed out",
                async |db| {
                    let mut tx = db.write_transaction(5000, 5000).await?;
                    let before = Self::lock_automation_control(
                        &mut tx,
                        automation_control_sql!(" FOR UPDATE"),
                        pop,
                    )
                    .await?;
                    before.check_expected_revision(expected_revision)?;
                    if before.paused == paused {
                        return Ok((tx, before, None));
                    }
                    // clock_timestamp: now() is from before the lock wait.
                    let after: AutomationControl = sqlx::query_as(
                        "UPDATE automation_controls SET paused = $2, revision = revision + 1,
                             paused_at = CASE WHEN $2 THEN clock_timestamp() END,
                             paused_by = CASE WHEN $2 THEN $3 END,
                             reason = CASE WHEN $2 THEN $4 END,
                             updated_at = clock_timestamp()
                         WHERE pop = $1
                         RETURNING pop, paused, revision, paused_at, paused_by, reason",
                    )
                    .bind(pop)
                    .bind(paused)
                    .bind(actor)
                    .bind(reason)
                    .fetch_one(&mut *tx)
                    .await?;
                    let entry = AuditEntry::automation_changed(&before, &after, actor, reason);
                    Self::insert_audit_on(&mut tx, &entry).await?;
                    Ok((tx, before, Some(after)))
                },
            )
            .await?;
        let Some(after) = after else {
            // Read under the row lock, so it is committed. Nothing to write.
            if let Some((fence, epoch)) = fence {
                fence.ensure_epoch(epoch)?;
            }
            return Ok((before, false));
        };
        self.commit_prepared("set_automation", CommitContext::Pop(pop), tx, fence)
            .await?;
        Ok((after, true))
    }

    async fn paused_events(
        &self,
        pop: &str,
        revision: i64,
        limit: u32,
    ) -> Result<(u64, Vec<PausedEvent>)> {
        self.read_phase("paused_events", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let total: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM automation_paused_events WHERE pop = $1 AND revision = $2",
            )
            .bind(pop)
            .bind(revision)
            .fetch_one(&mut *connection)
            .await?;
            let events = sqlx::query_as(
                "SELECT e.event_id, e.external_event_id, e.source, e.victim_ip, e.vector, e.ingested_at
                 FROM automation_paused_events p JOIN events e USING (event_id)
                 WHERE p.pop = $1 AND p.revision = $2
                 ORDER BY e.ingested_at DESC, e.event_id DESC LIMIT $3",
            )
            .bind(pop)
            .bind(revision)
            .bind(i64::from(limit))
            .fetch_all(&mut *connection)
            .await?;
            Ok((u64::try_from(total).unwrap_or(0), events))
        })
        .await
    }

    async fn list_events_filtered(
        &self,
        filters: &super::EventListParams,
    ) -> Result<Vec<AttackEvent>> {
        let params = &filters.pagination;
        // The rule condition stands outside an `IS NULL OR` branch, so a generic
        // plan can prove the partial index predicate and use it. OFFSET 0 applies
        // it first: with a source, PostgreSQL could walk the index on source and
        // time instead and read every newer event before an old rule's reports.
        let from = if filters.mitigation_id.is_some() {
            "(SELECT * FROM events
                WHERE action = 'ban' AND cardinality(outcome_mitigation_ids) > 0
                  AND outcome_mitigation_ids @> ARRAY[$12::uuid] OFFSET 0) events"
        } else {
            "events"
        };
        // The only interpolated text is one of the two fixed fragments above;
        // every value is bound below.
        let sql = format!(
            concat!(
                r#"
            SELECT event_id, external_event_id, source, "#,
                event_time_sql!(),
                r#" AS event_timestamp, ingested_at,
                   victim_ip, vector, protocol, bps, pps, top_dst_ports_json, top_src_ports_json, confidence,
                   action, raw_details, outcome, outcome_reason, outcome_mitigation_ids, port_coverage,
                   COALESCE(ban_admission_pop, unban_pop) AS ban_admission_pop,
                   COALESCE(unban_kept_ids, '{{}}') AS kept_mitigation_ids
            FROM {}
            WHERE ($2::timestamptz IS NULL OR (ingested_at, event_id) < ($2, $5))
              AND ($3::timestamptz IS NULL OR ingested_at >= $3)
              AND ($4::timestamptz IS NULL OR ingested_at < $4)
              AND ($6::text IS NULL OR source = $6)
              AND ($7::text IS NULL OR vector = $7)
              AND ($8::text IS NULL OR strpos(lower(victim_ip), lower($8)) > 0
                   OR strpos(event_id::text, lower($8)) > 0)
              AND ($9::text[] IS NULL OR CASE WHEN outcome = ANY($10) THEN outcome
                   ELSE 'not_recorded' END = ANY($9))
              AND ($11::uuid[] IS NULL OR event_id = ANY($11))
            ORDER BY ingested_at DESC, event_id DESC LIMIT $1
            "#
            ),
            from
        );
        let mut query = sqlx::query_as::<_, AttackEvent>(sqlx::AssertSqlSafe(sql.as_str()));
        query = query
            .bind(params.limit as i64)
            .bind(params.cursor.map(|c| c.timestamp.to_sqlx()))
            .bind(params.start.map(ToSqlx::to_sqlx))
            .bind(params.end.map(ToSqlx::to_sqlx))
            .bind(params.cursor.map(|c| c.id))
            .bind(filters.source.as_deref())
            .bind(filters.vector.as_deref())
            .bind(filters.query.as_deref())
            .bind(filters.outcomes.as_ref().map(|outcomes| {
                outcomes
                    .iter()
                    .map(|outcome| outcome.as_str())
                    .collect::<Vec<_>>()
            }))
            // NULL and values this version does not know read as not_recorded.
            .bind(
                crate::domain::EventOutcome::ALL
                    .map(crate::domain::EventOutcome::as_str)
                    .to_vec(),
            )
            .bind(filters.ids.as_deref());
        if let Some(mitigation_id) = filters.mitigation_id {
            query = query.bind(mitigation_id);
        }
        let events = query.fetch_all(&self.pool).await?;
        Ok(events)
    }

    async fn reported_rates(
        &self,
        first: Timestamp,
        now: Timestamp,
        step: jiff::SignedDuration,
    ) -> Result<Vec<crate::domain::StepRates>> {
        let mut connection = self.bounded_read_connection().await?;
        Ok(sqlx::query_as(
            "SELECT source, victim_ip, vector, date_bin($3, ingested_at, $1) AS step,
                    max(bps) FILTER (WHERE action = 'ban') AS bps,
                    max(pps) FILTER (WHERE action = 'ban') AS pps,
                    max(ingested_at) FILTER (WHERE action = 'ban') AS reported_at,
                    max(ingested_at) FILTER (WHERE action = 'unban') AS unban_at
             FROM events
             WHERE ingested_at >= $1 AND ingested_at < $2
               AND (action = 'unban' OR (action = 'ban' AND coalesce(bps, pps) IS NOT NULL))
             GROUP BY 1, 2, 3, 4",
        )
        .bind(first.to_sqlx())
        .bind(now.to_sqlx())
        .bind(step.unsigned_abs())
        .fetch_all(&mut *connection)
        .await?)
    }

    async fn record_event_outcome(
        &self,
        event_id: Uuid,
        record: &crate::domain::EventOutcomeRecord,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        // Preparation uses the turn's finishing reserve; COMMIT is never cut off.
        let tx = self
            .prepare_write(
                "record_event_outcome",
                true,
                "event outcome recording timed out",
                async |db| {
                    let mut tx = db.write_transaction(3000, 4000).await?;
                    // A failed ban may recover; no final outcome or committed ID is erased.
                    sqlx::query(
                        "UPDATE events SET outcome = $2, outcome_reason = $3, port_coverage = $5,
                             attack_rules_refused = CASE WHEN attack_mode IS NOT NULL
                                 AND $2 <> 'failed' THEN $6 END,
                             outcome_mitigation_ids = outcome_mitigation_ids || ARRAY(
                                 SELECT id FROM unnest($4::uuid[]) AS id
                                 WHERE NOT (id = ANY(outcome_mitigation_ids)))
                         WHERE event_id = $1 AND (outcome IS NULL OR (action = 'ban' AND outcome = 'failed'))",
                    )
                    .bind(event_id)
                    .bind(record.outcome.as_str())
                    .bind(&record.outcome_reason)
                    .bind(&record.outcome_mitigation_ids)
                    .bind(record.port_coverage.as_deref().map(sqlx::types::Json))
                    .bind(i32::from(record.rules_refused))
                    .execute(&mut *tx)
                    .await?;
                    Ok(tx)
                },
            )
            .await?;
        self.commit_prepared(
            "record_event_outcome",
            CommitContext::Event(event_id),
            tx,
            fence,
        )
        .await
    }

    async fn renewal_bans(
        &self,
        settings: &crate::config::Settings,
        _now: Timestamp,
        windows: &crate::domain::RenewalWindows,
        selected: Option<&[Uuid]>,
    ) -> Result<(Timestamp, Vec<AttackEvent>)> {
        self.read_renewal_bans(settings, windows, selected).await
    }

    async fn renewal_inputs(
        &self,
        settings: &crate::config::Settings,
        now: Timestamp,
        ids: &[Uuid],
    ) -> Result<(Vec<AttackEvent>, Vec<Mitigation>)> {
        let mut db = self.bounded_read_connection().await?;
        let bans = Self::linked_bans(&mut db, settings, now, ids, None).await?;
        // Older owners can spell the same IPv6 network differently and
        // have different scope hashes. Use the renewal pass's POP inventory.
        let rows = sqlx::query_as::<_, MitigationRow>(ACTIVE_MITIGATIONS)
            .bind(&settings.pop)
            .fetch_all(&mut *db)
            .await?;
        Ok((
            bans,
            rows.into_iter()
                .map(Mitigation::from_row)
                .collect::<Result<_>>()?,
        ))
    }

    async fn renew_rules(
        &self,
        batch: &crate::domain::RenewalBatch<'_>,
    ) -> Result<Vec<Mitigation>> {
        self.write_renewals(batch).await
    }

    async fn attacks(
        &self,
        pop: &str,
        scope: AttackScope<'_>,
        now: Timestamp,
    ) -> Result<Vec<crate::domain::AttackRow>> {
        macro_rules! attacks {
            ($end:literal, $join:expr, $filter:expr) => {
                concat!(
                    "SELECT e.event_id, e.source, e.victim_ip, e.vector, e.ingested_at, e.outcome,
                            e.outcome_reason, e.attack_mode,
                            COALESCE(e.attack_rules_refused, 0) AS rules_refused, ",
                    $end,
                    ",      cardinality(e.outcome_mitigation_ids)::bigint AS rules_linked,
                            live.rules_live, live.live_until, live.rules
                     FROM events e ",
                    $join,
                    " CROSS JOIN LATERAL (
                         SELECT count(*) AS rules_live, min(m.expires_at) AS live_until,
                                array_agg(ROW(m.mitigation_id, m.action_type, m.expires_at)
                                          ORDER BY m.expires_at, m.mitigation_id) AS rules
                         FROM mitigations m
                         WHERE m.mitigation_id = ANY(e.outcome_mitigation_ids)
                           AND ",
                    live_rule_sql!("$2"),
                    ") live
                     WHERE e.ban_admission_pop = $1 AND ",
                    $filter,
                    " ORDER BY e.ingested_at, e.event_id"
                )
            };
        }
        self.read_phase("attacks", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            connection.without_jit().await?;
            let query = match scope {
                AttackScope::OpenAfter(time) => sqlx::query_as(attacks!(
                    "NULL::timestamptz AS ended_at, NULL AS ended_by",
                    "",
                    open_attack_sql!("$3")
                ))
                .bind(pop)
                .bind(now.to_sqlx())
                .bind(time.to_sqlx()),
                AttackScope::OpenOf(time, sources) => sqlx::query_as(attacks!(
                    "NULL::timestamptz AS ended_at, NULL AS ended_by",
                    "",
                    concat!(open_attack_sql!("$3"), " AND e.source = ANY($4)")
                ))
                .bind(pop)
                .bind(now.to_sqlx())
                .bind(time.to_sqlx())
                .bind(sources),
                AttackScope::Events(ids) => sqlx::query_as(attacks!(
                    "ended.at AS ended_at, ended.cause AS ended_by",
                    concat!(
                        "LEFT JOIN LATERAL (SELECT at, cause FROM (
                             SELECT a.ended_at AS at, a.ended_by AS cause FROM attack_ends a
                             WHERE a.event_id = e.event_id
                             UNION ALL
                             SELECT u.ingested_at, 'unban' FROM events u WHERE ",
                        own_unban_sql!(),
                        ") ends ORDER BY at, cause LIMIT 1) ended ON true"
                    ),
                    "e.attack_mode IS NOT NULL AND e.event_id = ANY($3)"
                ))
                .bind(pop)
                .bind(now.to_sqlx())
                .bind(ids),
            };
            Ok(query.fetch_all(&mut *connection).await?)
        })
        .await
    }

    async fn end_attacks(
        &self,
        ends: &[crate::domain::AttackEnding],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        // Not a ban's or an unban's connection: this one takes a spare slot or
        // fails at once. What is stored before a later batch fails stays.
        for ends in ends.chunks(ATTACK_END_BATCH as usize) {
            self.incident_write(fence, None, async |tx| {
                sqlx::query(
                    "INSERT INTO attack_ends (event_id, ended_by, ended_at)
                     SELECT * FROM unnest($1::uuid[], $2::text[], $3::timestamptz[])",
                )
                .bind(ends.iter().map(|(id, _, _)| *id).collect::<Vec<_>>())
                .bind(
                    ends.iter()
                        .map(|(_, end, _)| end.as_str())
                        .collect::<Vec<_>>(),
                )
                .bind(
                    ends.iter()
                        .map(|(_, _, at)| at.to_sqlx())
                        .collect::<Vec<_>>(),
                )
                .execute(tx)
                .await?;
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    async fn end_aged_attacks(
        &self,
        pop: &str,
        max_age: jiff::SignedDuration,
        now: Timestamp,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        self.incident_write(fence, None, async |tx| {
            sqlx::query(concat!(
                "INSERT INTO attack_ends (event_id, ended_at, ended_by)
                 SELECT e.event_id, e.ingested_at + $2::interval, 'max_age' FROM events e
                 WHERE ",
                open_attack_sql!("$4"),
                " AND e.ban_admission_pop = $1 AND e.ingested_at <= $3 LIMIT $5"
            ))
            .bind(pop)
            .bind(max_age.unsigned_abs())
            .bind((now - max_age).to_sqlx())
            .bind((now - MAX_ATTACK_AGE).to_sqlx())
            .bind(ATTACK_END_BATCH)
            .execute(tx)
            .await?;
            Ok(())
        })
        .await
    }

    async fn lost_rules(
        &self,
        pop: &str,
        policy: &crate::domain::AttackPolicy,
        since: Timestamp,
        now: Timestamp,
        limit: u32,
    ) -> Result<(u64, Vec<crate::domain::LostRule>)> {
        #[derive(sqlx::FromRow)]
        struct Row {
            attack_event_id: Uuid,
            attack_source: String,
            attack_vector: String,
            #[sqlx(try_from = "jiff_sqlx::Timestamp")]
            opened_at: Timestamp,
            #[sqlx(try_from = "jiff_sqlx::Timestamp")]
            rule_ended_at: Timestamp,
            total: i64,
            #[sqlx(flatten)]
            rule: MitigationRow,
        }
        self.read_phase("lost_rules", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            connection.without_jit().await?;
            let rows: Vec<Row> = sqlx::query_as(concat!(
                "SELECT e.event_id AS attack_event_id, e.source AS attack_source,
                        e.vector AS attack_vector, e.ingested_at AS opened_at,
                        ended.at AS rule_ended_at, count(*) OVER () AS total, m.*
                 FROM events e
                 JOIN mitigations m ON m.mitigation_id = ANY(e.outcome_mitigation_ids)
                 LEFT JOIN withdrawal_requests w ON w.mitigation_id = m.mitigation_id
                 -- A rule past its deadline counts as ended, swept or not.
                 CROSS JOIN LATERAL (SELECT LEAST(m.expires_at,
                     COALESCE(w.requested_at, m.withdrawn_at, m.expires_at)) AS at) ended
                 WHERE ",
                open_attack_sql!("$3"),
                " AND e.attack_mode = $2 AND e.ban_admission_pop = $1 AND e.source = ANY($7)
                   AND ",
                rule_outcomes_sql!(),
                "  AND ended.at >= $4 AND NOT ",
                live_rule_sql!("$5"),
                " ORDER BY ended.at DESC, m.mitigation_id, e.event_id LIMIT $6"
            ))
            .bind(pop)
            .bind(policy.mode.as_str())
            .bind((now - policy.max_age).to_sqlx())
            .bind(since.to_sqlx())
            .bind(now.to_sqlx())
            .bind(i64::from(limit))
            .bind(policy.sources.iter().collect::<Vec<_>>())
            .fetch_all(&mut *connection)
            .await?;
            let total = rows.first().map_or(0, |row| row.total);
            let rules = rows
                .into_iter()
                .map(|row| {
                    Ok(crate::domain::LostRule {
                        event_id: row.attack_event_id,
                        source: row.attack_source,
                        vector: row.attack_vector,
                        opened_at: row.opened_at,
                        rule_ended_at: row.rule_ended_at,
                        rule: Mitigation::from_row(row.rule)?,
                    })
                })
                .collect::<Result<_>>()?;
            Ok((u64::try_from(total).unwrap_or(0), rules))
        })
        .await
    }

    async fn insert_speaker_audit(
        &self,
        entry: &AuditEntry,
        mitigation_id: Uuid,
        fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<()> {
        if self.budget.is_none() {
            return self.insert_audit(entry).await;
        }
        const OP: &str = "insert_speaker_audit";
        let tx = self
            .prepare_write(OP, true, "speaker audit timed out", async |db| {
                let mut tx = db.write_transaction(5000, 5000).await?;
                Self::insert_audit_on(&mut tx, entry).await?;
                Ok(tx)
            })
            .await?;
        self.commit_prepared(
            OP,
            CommitContext::Mitigation {
                mitigation_id,
                operation_id: None,
                audit_id: Some(entry.audit_id),
            },
            tx,
            Some(fence),
        )
        .await
    }

    async fn insert_audit(&self, entry: &AuditEntry) -> Result<()> {
        if self.budget.is_none() {
            return Self::insert_audit_on(&mut *self.pool.acquire().await?, entry).await;
        }
        let tx = self
            .prepare_write(
                "insert_audit",
                false,
                "audit insert timed out",
                async |db| {
                    let mut tx = db.write_transaction(5000, 5000).await?;
                    Self::insert_audit_on(&mut tx, entry).await?;
                    Ok(tx)
                },
            )
            .await?;
        Self::commit_held(tx, None).await
    }

    async fn observation_snapshot(
        &self,
        scope: crate::domain::ObservationScope<'_>,
    ) -> Result<crate::domain::ObservationSnapshot> {
        let count = |rows: i64| u32::try_from(rows).unwrap_or(u32::MAX);
        let read = async {
            let mut tx = self
                .pool
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .await?;
            self.limit_transaction(&mut tx, 1000, 3000).await?;
            let pop = scope.pop;
            // The first statement takes the snapshot.
            let read_at = Timestamp::now();
            let pending = sqlx::query_as::<_, WithdrawalRequest>(PENDING_WITHDRAWALS)
                .bind(pop)
                .fetch_all(&mut *tx)
                .await?;
            let active = sqlx::query_as::<_, MitigationRow>(ACTIVE_MITIGATIONS)
                .bind(pop)
                .fetch_all(&mut *tx)
                .await?;
            let safelisted: i64 = sqlx::query_scalar(SAFELIST_OVERLAPS)
                .bind(scope.victim_ip)
                .fetch_one(&mut *tx)
                .await?;
            let in_pop: i64 = sqlx::query_scalar(active_flowspec_pop_count_sql!())
                .bind(pop)
                .fetch_one(&mut *tx)
                .await?;
            let global: i64 = sqlx::query_scalar(active_flowspec_global_count_sql!())
                .fetch_one(&mut *tx)
                .await?;
            let (mut customer, mut prefix) = (None, None);
            if let Some(id) = scope.customer_id {
                let rules: i64 = sqlx::query_scalar(active_flowspec_customer_count_sql!())
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?;
                customer = Some(count(rules));
                let rules: i64 = sqlx::query_scalar(ACTIVE_DETECTOR_PREFIX_BY_CUSTOMER)
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?;
                prefix = Some(count(rules));
            }
            let recent: i64 = sqlx::query_scalar(
                "SELECT (SELECT COUNT(*) FROM mitigations
                         WHERE pop = $1 AND created_at > $2 AND triggering_event_id <> $3)
                      + (SELECT COUNT(*) FROM scrubber_diversions WHERE pop = $1 AND created_at > $2)",
            )
            .bind(pop)
            .bind((read_at - NEW_MITIGATION_WINDOW).to_sqlx())
            .bind(scope.event_id)
            .fetch_one(&mut *tx)
            .await?;
            Ok(crate::domain::ObservationSnapshot {
                read_at,
                pending,
                active: active
                    .into_iter()
                    .map(Mitigation::from_row)
                    .collect::<Result<_>>()?,
                safelisted: safelisted > 0,
                customer,
                pop: count(in_pop),
                global: count(global),
                prefix,
                recent: count(recent),
            })
        };
        tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
    }

    async fn insert_observed_rules(
        &self,
        rows: &[crate::domain::ObservedRule],
        kept: Option<i64>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<i64> {
        let Some(first) = rows.first() else {
            return Err(PrefixdError::Internal("no observed rules to store".into()));
        };
        let pop = first.pop.as_str();
        let (tx, kept) = self
            .observed_write(pop, async |tx| {
                let (mut kept, stored) = match kept {
                    Some(kept) => (kept, false),
                    // After a lost COMMIT reply the rows can be there already.
                    None => {
                        sqlx::query_as(
                            "SELECT (SELECT count(*) FROM observed_rules WHERE pop = $1),
                                EXISTS (SELECT 1 FROM observed_rules WHERE observation_id = $2)",
                        )
                        .bind(pop)
                        .bind(first.observation_id)
                        .fetch_one(&mut *tx)
                        .await?
                    }
                };
                if stored {
                    return Ok(kept);
                }
                let room = crate::domain::MAX_OBSERVED_RULES - rows.len() as i64;
                while kept > room {
                    let removed = sqlx::query(
                        "DELETE FROM observed_rules WHERE pop = $1 AND sequence IN (
                             SELECT sequence FROM observed_rules WHERE pop = $1
                             ORDER BY sequence LIMIT $2)",
                    )
                    .bind(pop)
                    .bind((kept - room).min(crate::domain::OBSERVED_BATCH))
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                    if removed == 0 {
                        // Somebody else removed them all. The old count would cost
                        // the next inserts their own rows.
                        kept = 0;
                        break;
                    }
                    kept -= removed as i64;
                }
                sqlx::query(
                    "INSERT INTO observed_rules OVERRIDING USER VALUE
                     SELECT * FROM jsonb_populate_recordset(NULL::observed_rules, $1)",
                )
                .bind(sqlx::types::Json(rows))
                .execute(&mut *tx)
                .await?;
                Ok(kept + rows.len() as i64)
            })
            .await?;
        Self::commit_held(tx, fence).await?;
        Ok(kept)
    }

    async fn mark_observed_unban(
        &self,
        unban: &crate::domain::ObservedUnban,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        let (fp_prefix, fp_lower, fp_upper) = match &unban.fingerprint_end {
            Some(fp) => (
                Some(fp.prefix()),
                Some(fp.lower_bound()),
                Some(fp.upper_bound()),
            ),
            None => (None, None, None),
        };
        let (tx, ()) = self
            .observed_write(&unban.pop, async |tx| {
                sqlx::query(concat!(
                    "UPDATE observed_rules SET unban_reported_at = $4
                     WHERE pop = $1 AND source = $2 AND victim_ip = $3
                       AND result = 'would_apply' AND unban_reported_at IS NULL
                       AND effective_expires_at > $4
                       AND vector = ANY($5)
                       AND ($6::text IS NULL OR external_event_id = $6
                            OR ($8::text IS NOT NULL AND ",
                    fingerprint_id_sql!("external_event_id", "$8", "$9", "$10"),
                    "))
                       AND (NOT $7 OR COALESCE(direction <> 'incoming', NOT EXISTS (
                           SELECT 1 FROM events e WHERE e.event_id = observed_rules.event_id
                             AND e.schema_version = 2
                             AND e.raw_details #>> '{_prefixd,direction}' = 'incoming')))",
                ))
                .bind(&unban.pop)
                .bind(&unban.source)
                .bind(&unban.victim_ip)
                .bind(unban.at.to_sqlx())
                .bind(unban.vectors(true))
                .bind(&unban.episode)
                .bind(unban.outgoing)
                .bind(fp_prefix)
                .bind(fp_lower)
                .bind(fp_upper)
                .execute(&mut *tx)
                .await?;
                Ok(())
            })
            .await?;
        Self::commit_held(tx, fence).await
    }

    async fn prune_observed_rules(
        &self,
        pop: &str,
        cutoff: Timestamp,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<u64> {
        let (tx, removed) = self
            .observed_write(pop, async |tx| {
                Ok(sqlx::query(
                    "DELETE FROM observed_rules WHERE pop = $1 AND sequence IN (
                         SELECT sequence FROM observed_rules
                         WHERE pop = $1 AND observed_at < $3
                         ORDER BY observed_at LIMIT $2)",
                )
                .bind(pop)
                .bind(crate::domain::OBSERVED_BATCH)
                .bind(cutoff.to_sqlx())
                .execute(&mut *tx)
                .await?
                .rows_affected())
            })
            .await?;
        Self::commit_held(tx, fence).await?;
        Ok(removed)
    }

    async fn observed_totals(
        &self,
        pop: &str,
        start: jiff::Timestamp,
        end: jiff::Timestamp,
        playbook: Option<&str>,
        now: jiff::Timestamp,
        observing: &std::collections::BTreeMap<String, String>,
    ) -> Result<crate::domain::ObservedTotals> {
        let mut connection = self.bounded_read_connection().await?;
        let totals: sqlx::types::Json<_> = sqlx::query_scalar(include_str!("observed_totals.sql"))
            .bind(pop)
            .bind(start.to_sqlx())
            .bind(end.to_sqlx())
            .bind(playbook)
            .bind(now.to_sqlx())
            .bind(sqlx::types::Json(observing))
            .fetch_one(&mut *connection)
            .await?;
        Ok(totals.0)
    }

    async fn attack_senders(
        &self,
        start: jiff::Timestamp,
        end: jiff::Timestamp,
    ) -> Result<crate::domain::AttackSenders> {
        let mut connection = self.bounded_read_connection().await?;
        let reports = sqlx::query_as(SENT_REPORTS_SQL)
            .bind(start.to_sqlx())
            .bind(end.to_sqlx())
            .fetch(&mut *connection);
        Ok(crate::domain::attack_senders(reports).await?)
    }

    async fn list_observed_rules(
        &self,
        filters: &super::ObservedListParams,
    ) -> Result<super::ObservedPage> {
        let mut connection = self.bounded_read_connection().await?;
        // One statement, so both parts come from one snapshot.
        type Page<T> = (Option<jiff_sqlx::Timestamp>, sqlx::types::Json<T>);
        let (oldest_kept, rows): Page<_> = sqlx::query_as(
            r#"
            SELECT (SELECT observed_at FROM observed_rules WHERE pop = $1
                    ORDER BY sequence LIMIT 1),
                   COALESCE(jsonb_agg(page ORDER BY sequence DESC), '[]')
            FROM (SELECT * FROM observed_rules
                  WHERE pop = $1
                    AND ($3::bigint IS NULL OR sequence < $3)
                    AND ($4::timestamptz IS NULL OR observed_at >= $4)
                    AND ($5::timestamptz IS NULL OR observed_at < $5)
                    AND ($6::text IS NULL OR playbook = $6)
                    AND ($7::uuid IS NULL OR event_id = $7)
                    AND ($8::text IS NULL OR result = $8)
                  ORDER BY sequence DESC LIMIT $2) AS page
            "#,
        )
        .bind(&filters.pop)
        .bind(filters.limit as i64)
        .bind(filters.before)
        .bind(filters.start.map(ToSqlx::to_sqlx))
        .bind(filters.end.map(ToSqlx::to_sqlx))
        .bind(&filters.playbook)
        .bind(filters.event_id)
        .bind(filters.result.map(crate::domain::ObservedResult::as_str))
        .fetch_one(&mut *connection)
        .await?;
        Ok(super::ObservedPage {
            rows: rows.0,
            oldest_kept: oldest_kept.map(jiff_sqlx::Timestamp::to_jiff),
        })
    }

    async fn audit_actions(&self) -> Result<Vec<String>> {
        let db = self.at_deadline(Instant::now() + Duration::from_secs(5));
        Ok(
            sqlx::query_scalar("SELECT DISTINCT action COLLATE \"C\" FROM audit_log ORDER BY 1")
                .fetch_all(&mut *db.bounded_read_connection().await?)
                .await?,
        )
    }

    async fn list_audit_filtered(
        &self,
        filters: &super::AuditListParams,
    ) -> Result<Vec<super::AuditListEntry>> {
        let params = &filters.pagination;
        let db = self.at_deadline(Instant::now() + Duration::from_secs(5));
        // Add only the conditions that are set, so the planner can use the
        // matching index instead of scanning for an `($n IS NULL OR ...)` plan.
        let mut query = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            r#"
            SELECT audit_id, timestamp, schema_version, actor_type, actor_id, action, target_type, target_id, details_json,
                   CASE WHEN target_type = 'mitigation' AND pg_input_is_valid(target_id, 'uuid')
                        THEN (SELECT victim_ip FROM mitigations WHERE mitigation_id = audit_log.target_id::uuid)
                   END AS mitigation_ip
            FROM audit_log
            "#,
        );
        let mut has_condition = false;
        let mut condition = |query: &mut sqlx::QueryBuilder<sqlx::Postgres>, sql: &str| {
            query.push(if has_condition { " AND " } else { " WHERE " });
            has_condition = true;
            query.push(sql);
        };
        if let Some(cursor) = params.cursor {
            condition(&mut query, "(timestamp, audit_id) < (");
            query.push_bind(cursor.timestamp.to_sqlx());
            query.push(", ");
            query.push_bind(cursor.id);
            query.push(")");
        }
        if let Some(start) = params.start {
            condition(&mut query, "timestamp >= ");
            query.push_bind(start.to_sqlx());
        }
        if let Some(end) = params.end {
            condition(&mut query, "timestamp < ");
            query.push_bind(end.to_sqlx());
        }
        if let Some(target_type) = filters.target_type.as_deref() {
            condition(&mut query, "target_type = ");
            query.push_bind(target_type);
        }
        if let Some(target_id) = filters.target_id.as_deref() {
            condition(&mut query, "target_id = ");
            query.push_bind(target_id);
        }
        if !filters.targets.is_empty() {
            condition(&mut query, "(target_type, target_id) IN (");
            for (index, (target_type, target_id)) in filters.targets.iter().enumerate() {
                if index > 0 {
                    query.push(", ");
                }
                query.push("(");
                query.push_bind(target_type);
                query.push(", ");
                query.push_bind(target_id);
                query.push(")");
            }
            query.push(")");
        }
        if let Some(action) = filters.action.as_deref() {
            condition(&mut query, "action = ");
            query.push_bind(action);
        }
        if let Some(actor_type) = filters.actor_type.as_deref() {
            condition(&mut query, "actor_type = ");
            query.push_bind(actor_type);
        }
        if let Some(actor_id) = filters.actor_id.as_deref() {
            condition(&mut query, "actor_id = ");
            query.push_bind(actor_id);
        }
        if let Some(operation_id) = filters.operation_id.as_deref() {
            condition(&mut query, "details_json::json ->> 'operation_id' = ");
            query.push_bind(operation_id);
        }
        if let Some(victim_ip) = filters.victim_ip.as_deref() {
            let keys = crate::domain::victim_lookup_keys(victim_ip);
            condition(
                &mut query,
                "(prefixd_victim_inet(details_json::json ->> 'victim_ip') = ANY(",
            );
            query.push_bind(keys.clone());
            query.push(
                r#"::inet[])
                OR CASE WHEN target_type = 'mitigation' AND pg_input_is_valid(target_id, 'uuid')
                        THEN target_id::uuid END IN
                    (SELECT mitigation_id FROM mitigations WHERE prefixd_victim_inet(victim_ip) = ANY("#,
            );
            query.push_bind(keys);
            query.push("::inet[])))");
        }
        if let Some(search) = filters.query.as_deref() {
            let needle = search.to_ascii_lowercase();
            condition(&mut query, "(");
            query.push("strpos(audit_id::text, ");
            query.push_bind(needle.as_str());
            query.push(") > 0 OR strpos(lower(action COLLATE \"C\"), ");
            query.push_bind(needle.as_str());
            query.push(") > 0 OR strpos(actor_type, ");
            query.push_bind(needle.as_str());
            query.push(") > 0 OR strpos(lower(actor_id COLLATE \"C\"), ");
            query.push_bind(needle.as_str());
            query.push(") > 0 OR strpos(lower(target_type COLLATE \"C\"), ");
            query.push_bind(needle.as_str());
            query.push(") > 0 OR strpos(lower(target_id COLLATE \"C\"), ");
            query.push_bind(needle.as_str());
            query.push(") > 0)");
        }
        query.push(" ORDER BY timestamp DESC, audit_id DESC LIMIT ");
        query.push_bind(params.limit as i64);
        let rows = query
            .build_query_as::<AuditRow>()
            .fetch_all(&mut *db.bounded_read_connection().await?)
            .await?;

        rows.into_iter()
            .map(|mut row| {
                let mitigation_ip = row.mitigation_ip.take();
                let entry = AuditEntry::from_row(row)?;
                let victim_ip = entry.details["victim_ip"]
                    .as_str()
                    .map(str::to_owned)
                    .or(mitigation_ip);
                Ok(super::AuditListEntry { entry, victim_ip })
            })
            .collect()
    }

    async fn active_mitigations_for_pop(&self, pop: &str) -> Result<Vec<Mitigation>> {
        self.active_mitigation_inventory(Some(pop)).await
    }

    async fn active_mitigation_inventory(&self, pop: Option<&str>) -> Result<Vec<Mitigation>> {
        self.read_phase("active_mitigation_inventory", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let cutoff = connection
                .client_limit()
                .map(|limit| Instant::now() + limit);
            let rows = sqlx::query_as::<_, MitigationRow>(ACTIVE_MITIGATIONS)
                .bind(pop)
                .fetch_all(&mut *connection)
                .await
                .map_err(|error| ReadConnection::statement_error(cutoff, error))?;
            rows.into_iter().map(Mitigation::from_row).collect()
        })
        .await
    }

    async fn begin_withdrawal(
        &self,
        request: &WithdrawalRequest,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<WithdrawalRequest> {
        // Bound preparation, but never cancel an in-flight COMMIT. Until then a
        // dropped transaction records no withdrawal and the rule stays active.
        let (tx, start) = self
            .prepare_write(
                "begin_withdrawal",
                false,
                "withdrawal request timed out",
                async |db| {
                    let mut tx = db.write_transaction(5000, 5000).await?;
                    // Operator and scheduler withdrawals obey the same lock protocol as
                    // detector unbans and extensions, including when COMMIT outlives a caller.
                    sqlx::query(
                        "SELECT mitigation_id FROM mitigations WHERE mitigation_id = $1 FOR UPDATE",
                    )
                    .bind(request.mitigation_id)
                    .execute(&mut *tx)
                    .await?;
                    let start = Self::begin_withdrawal_on(&mut tx, request).await?;
                    if start.inserted && request.actor_type == ActorType::Operator.as_str() {
                        sqlx::query(concat!(
                            "INSERT INTO attack_ends (event_id, ended_at, ended_by)
                             SELECT e.event_id, $3, 'withdrawal' FROM events e
                             WHERE ",
                            unended_sql!("$4"),
                            " AND e.ban_admission_pop = $1
                               AND $2 = ANY(e.outcome_mitigation_ids)
                               AND NOT EXISTS (SELECT 1 FROM mitigations m
                                   WHERE m.mitigation_id = ANY(e.outcome_mitigation_ids)
                                     AND m.mitigation_id <> $2 AND ",
                            live_rule_sql!("$3"),
                            ")"
                        ))
                        .bind(&request.pop)
                        .bind(request.mitigation_id)
                        .bind(request.requested_at.to_sqlx())
                        .bind((request.requested_at - MAX_ATTACK_AGE).to_sqlx())
                        .execute(&mut *tx)
                        .await?;
                    }
                    Ok::<_, PrefixdError>((tx, start))
                },
            )
            .await?;
        // Deferred unbans reuse the operation ID. Only INSERT RETURNING
        // distinguishes a new write from an already committed request.
        let stored = start.request;
        if !start.inserted {
            return Ok(stored);
        }
        self.commit_prepared(
            "begin_withdrawal",
            CommitContext::Mitigation {
                mitigation_id: stored.mitigation_id,
                operation_id: Some(stored.operation_id),
                audit_id: None,
            },
            tx,
            fence,
        )
        .await
        .map_err(withdrawal_commit)?;
        Ok(stored)
    }

    async fn begin_safelisted_withdrawals(
        &self,
        requests: &[WithdrawalRequest],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<WithdrawalBatchOutcome> {
        if requests.is_empty() {
            return Ok(WithdrawalBatchOutcome::default());
        }
        let (tx, stored, conflicts) = self
            .prepare_write(
                "begin_safelisted_withdrawals",
                false,
                "safelist withdrawal recording timed out",
                async |db| {
                    let mut tx = db.write_transaction(5000, 5000).await?;
                    let ids: Vec<Uuid> = requests
                        .iter()
                        .map(|request| request.mitigation_id)
                        .collect();
                    sqlx::query(
                        "SELECT mitigation_id FROM mitigations WHERE mitigation_id = ANY($1)
                         ORDER BY mitigation_id FOR UPDATE",
                    )
                    .bind(&ids)
                    .execute(&mut *tx)
                    .await?;
                    let pending: std::collections::HashSet<Uuid> = sqlx::query_scalar(
                        "SELECT mitigation_id FROM withdrawal_requests
                         WHERE mitigation_id = ANY($1) AND completed_at IS NULL",
                    )
                    .bind(&ids)
                    .fetch_all(&mut *tx)
                    .await?
                    .into_iter()
                    .collect();
                    let mut stored = Vec::new();
                    let mut conflicts = Vec::new();
                    for request in requests {
                        let message = if pending.contains(&request.mitigation_id) {
                            "mitigation already has a pending withdrawal"
                        } else if let Some(saved) =
                            Self::insert_withdrawal_on(&mut tx, request).await?
                        {
                            stored.push(saved);
                            continue;
                        } else {
                            "mitigation or speaker target changed before withdrawal was persisted"
                        };
                        conflicts.push(WithdrawalConflict {
                            mitigation_id: request.mitigation_id,
                            message: message.into(),
                        });
                    }
                    Ok::<_, PrefixdError>((tx, stored, conflicts))
                },
            )
            .await?;
        self.commit_prepared(
            "begin_safelisted_withdrawals",
            CommitContext::Batch {
                count: stored.len(),
            },
            tx,
            fence,
        )
        .await?;
        Ok(WithdrawalBatchOutcome { stored, conflicts })
    }

    async fn completed_flowspec(
        &self,
        target: Uuid,
        pop: &str,
        hashes: &[String],
    ) -> Result<Vec<super::CompletedFlowSpec>> {
        let mut connection = self.bounded_read_connection().await?;
        Ok(sqlx::query_as::<_, super::CompletedFlowSpec>(
            r#"WITH recent AS MATERIALIZED (
                SELECT * FROM (
                    SELECT operation_id, mitigation_id, nlri_hash, rule_json, terminal_status,
                           row_number() OVER (PARTITION BY nlri_hash ORDER BY completed_at DESC, operation_id DESC) AS position
                    FROM withdrawal_requests
                    WHERE target_id = $1 AND pop = $2 AND nlri_hash = ANY($3)
                      AND completed_at IS NOT NULL AND rule_kind = 'flowspec' AND speaker_delete_required
                ) ranked WHERE position <= 9
            )
            SELECT recent.*, m.pop, m.status, m.origin_mode FROM recent
            JOIN mitigations m USING (mitigation_id)
            ORDER BY nlri_hash, position"#,
        )
        .bind(target)
        .bind(pop)
        .bind(hashes)
        .fetch_all(&mut *connection)
        .await?)
    }

    async fn pending_withdrawals(&self, pop: Option<&str>) -> Result<Vec<WithdrawalRequest>> {
        self.read_phase("pending_withdrawals", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            Ok(sqlx::query_as::<_, WithdrawalRequest>(PENDING_WITHDRAWALS)
                .bind(pop)
                .fetch_all(&mut *connection)
                .await?)
        })
        .await
    }

    async fn pending_withdrawal(
        &self,
        operation_id: Uuid,
        pop: &str,
    ) -> Result<Option<WithdrawalRequest>> {
        self.read_phase("pending_withdrawal", async |db| {
        let mut connection = db.bounded_read_connection().await?;
        Ok(sqlx::query_as::<_, WithdrawalRequest>(
            "SELECT * FROM withdrawal_requests WHERE operation_id = $1 AND pop = $2 AND completed_at IS NULL",
        )
        .bind(operation_id)
        .bind(pop)
        .fetch_optional(&mut *connection)
        .await?)
        }).await
    }

    async fn record_operations_degraded(
        &self,
        pop: &str,
        kind: crate::domain::OperationsIncidentKind,
        causes: &[String],
        expected: Option<(Uuid, &[String])>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<OperationsIncidentTransition> {
        let raw: Vec<&str> = causes.iter().map(String::as_str).collect();
        let causes = crate::domain::normalize_operations_causes_for_kind(kind, &raw)
            .ok_or_else(|| PrefixdError::Config("invalid operations incident cause".into()))?;
        let kind_str = kind.as_str();
        let (row, opened, updated, stale) = self
            .incident_write(fence, stop, async |tx| {
                Self::lock_operations_incident(tx, pop, kind).await?;
                let existing = sqlx::query_as::<_, OperationsIncidentRow>(
                    "SELECT incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at
                     FROM operations_incidents
                     WHERE pop = $1 AND kind = $2 AND resolved_at IS NULL FOR UPDATE",
                )
                .bind(pop)
                .bind(kind_str)
                .fetch_optional(&mut *tx)
                .await?;
                Ok(match existing {
                    // A late COMMIT from a previous owner, or one of our own
                    // with an unknown outcome: never overwrite causes the
                    // caller has not adopted.
                    Some(row)
                        if !crate::domain::operations_episode_matches(
                            &row.clone().into_domain()?,
                            expected,
                        ) =>
                    {
                        (row, false, false, true)
                    }
                    Some(row) if row.causes != causes => {
                        let row = sqlx::query_as::<_, OperationsIncidentRow>(
                            "UPDATE operations_incidents SET causes = $2, updated_at = now()
                             WHERE incident_id = $1
                             RETURNING incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at",
                        )
                        .bind(row.incident_id)
                        .bind(&causes)
                        .fetch_one(&mut *tx)
                        .await?;
                        (row, false, true, false)
                    }
                    Some(row) => (row, false, false, false),
                    // The episode the caller expected already closed, for
                    // example by a previous owner's late resolve. Only a
                    // caller that knows of no episode may open one.
                    None => match expected {
                        Some((closed, _)) => {
                            let row = sqlx::query_as::<_, OperationsIncidentRow>(
                                "SELECT incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at
                                 FROM operations_incidents
                                 WHERE incident_id = $1 AND pop = $2 AND kind = $3",
                            )
                            .bind(closed)
                            .bind(pop)
                            .bind(kind_str)
                            .fetch_optional(&mut *tx)
                            .await?
                            .ok_or_else(|| {
                                PrefixdError::conflict(
                                    crate::error::ConflictCause::OperationsIncident,
                                    "operations incident episode not found",
                                )
                            })?;
                            (row, false, false, true)
                        }
                        None => {
                            let row = sqlx::query_as::<_, OperationsIncidentRow>(
                                "INSERT INTO operations_incidents (pop, kind, causes)
                                 VALUES ($1, $2, $3)
                                 RETURNING incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at",
                            )
                            .bind(pop)
                            .bind(kind_str)
                            .bind(&causes)
                            .fetch_one(&mut *tx)
                            .await?;
                            (row, true, false, false)
                        }
                    },
                })
            })
            .await?;
        Ok(OperationsIncidentTransition {
            incident: row.into_domain()?,
            opened,
            updated,
            detail_updated: false,
            stale,
        })
    }

    async fn resolve_operations_incident(
        &self,
        pop: &str,
        kind: crate::domain::OperationsIncidentKind,
        incident_id: Uuid,
        causes: &[String],
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<Option<OperationsIncident>> {
        let kind_str = kind.as_str();
        let row = self
            .incident_write(fence, stop, async |tx| {
                Self::lock_operations_incident(tx, pop, kind).await?;
                // Only the episode, class, and exact causes the caller has
                // recovery evidence for.
                Ok(sqlx::query_as::<_, OperationsIncidentRow>(
                    "UPDATE operations_incidents SET resolved_at = now(), updated_at = now()
                     WHERE pop = $1 AND kind = $2 AND resolved_at IS NULL AND incident_id = $3
                       AND causes @> $4::text[] AND causes <@ $4::text[]
                     RETURNING incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at",
                )
                .bind(pop)
                .bind(kind_str)
                .bind(incident_id)
                .bind(causes)
                .fetch_optional(&mut *tx)
                .await?)
            })
            .await?;
        row.map(OperationsIncidentRow::into_domain).transpose()
    }

    async fn open_operations_incidents(&self, pop: &str) -> Result<Vec<OperationsIncident>> {
        self.read_phase("open_operations_incidents", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let rows = sqlx::query_as::<_, OperationsIncidentRow>(
                "SELECT incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at
                 FROM operations_incidents
                 WHERE pop = $1 AND resolved_at IS NULL
                 ORDER BY CASE kind WHEN 'controller' THEN 0 ELSE 1 END, opened_at, incident_id",
            )
            .bind(pop)
            .fetch_all(&mut *connection)
            .await?;
            rows.into_iter()
                .map(OperationsIncidentRow::into_domain)
                .collect()
        })
        .await
    }

    async fn operations_state(
        &self,
        pop: &str,
        target_id: Option<Uuid>,
    ) -> Result<(
        Vec<OperationsIncident>,
        Option<Vec<crate::domain::RouterSessionPeer>>,
    )> {
        self.read_phase("operations_state", async |db| {
            let mut connection = db.bounded_snapshot_connection().await?;
            let incidents = sqlx::query_as::<_, OperationsIncidentRow>(
                "SELECT incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at
                 FROM operations_incidents
                 WHERE pop = $1 AND resolved_at IS NULL
                 ORDER BY CASE kind WHEN 'controller' THEN 0 ELSE 1 END, opened_at, incident_id",
            )
            .bind(pop)
            .fetch_all(&mut *connection)
            .await?;
            #[cfg(test)]
            snapshot_read_hook::pause().await;
            let peers = match target_id {
                Some(target_id) => {
                    let rows = sqlx::query_as::<_, RouterSessionPeerRow>(
                        "SELECT peer_address, confirmed_down, down_state, description
                         FROM router_session_peers
                         WHERE pop = $1 AND target_id = $2
                         ORDER BY peer_address",
                    )
                    .bind(pop)
                    .bind(target_id)
                    .fetch_all(&mut *connection)
                    .await?;
                    Some(rows.into_iter().map(Into::into).collect())
                }
                None => None,
            };
            let open = incidents
                .into_iter()
                .map(OperationsIncidentRow::into_domain)
                .collect::<Result<Vec<_>>>()?;
            Ok((open, peers))
        })
        .await
    }

    async fn commit_controller_operations(
        &self,
        pop: &str,
        commit: &crate::domain::ControllerOperationsCommit<'_>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<crate::domain::ControllerOperationsCommitResult> {
        use crate::domain::{
            ControllerIncidentWrite, ControllerOperationsCommitResult, OperationsIncidentKind,
        };
        let normalized_causes = match &commit.incident {
            ControllerIncidentWrite::Upsert { causes, .. } => {
                let raw: Vec<&str> = causes.iter().map(String::as_str).collect();
                Some(
                    crate::domain::normalize_operations_causes_for_kind(
                        OperationsIncidentKind::Controller,
                        &raw,
                    )
                    .ok_or_else(|| {
                        PrefixdError::Config("invalid operations incident cause".into())
                    })?,
                )
            }
            _ => None,
        };
        let peer_changes = commit.peer_changes.filter(|changes| !changes.is_empty());
        self.incident_write(fence, stop, async |tx| {
            Self::lock_operations_incident(tx, pop, OperationsIncidentKind::Controller).await?;
            match &commit.incident {
                ControllerIncidentWrite::None => {
                    if let Some(changes) = peer_changes {
                        Self::apply_router_session_peer_changes(tx, pop, changes).await?;
                    }
                    Ok(ControllerOperationsCommitResult::PeersOnly)
                }
                ControllerIncidentWrite::Upsert {
                    detail, expected, ..
                } => {
                    let causes = normalized_causes.as_ref().expect("validated above");
                    let existing = sqlx::query_as::<_, OperationsIncidentRow>(
                        "SELECT incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at
                         FROM operations_incidents
                         WHERE pop = $1 AND kind = 'controller' AND resolved_at IS NULL FOR UPDATE",
                    )
                    .bind(pop)
                    .fetch_optional(&mut *tx)
                    .await?;
                    let (row, opened, updated, detail_updated, stale) = match existing {
                        Some(row)
                            if !crate::domain::operations_episode_matches(
                                &row.clone().into_domain()?,
                                *expected,
                            ) =>
                        {
                            // Stale episode: apply neither peer changes nor incident updates.
                            (row, false, false, false, true)
                        }
                        Some(row) => {
                            if let Some(changes) = peer_changes {
                                Self::apply_router_session_peer_changes(tx, pop, changes).await?;
                            }
                            let causes_changed = row.causes != *causes;
                            let detail_changed = row.detail.as_deref() != *detail;
                            if causes_changed || detail_changed {
                                let row = sqlx::query_as::<_, OperationsIncidentRow>(
                                    "UPDATE operations_incidents
                                     SET causes = $2, detail = $3, updated_at = now()
                                     WHERE incident_id = $1
                                     RETURNING incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at",
                                )
                                .bind(row.incident_id)
                                .bind(causes)
                                .bind(*detail)
                                .fetch_one(&mut *tx)
                                .await?;
                                (
                                    row,
                                    false,
                                    causes_changed,
                                    !causes_changed && detail_changed,
                                    false,
                                )
                            } else {
                                (row, false, false, false, false)
                            }
                        }
                        None => match expected {
                            Some((closed, _)) => {
                                let row = sqlx::query_as::<_, OperationsIncidentRow>(
                                    "SELECT incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at
                                     FROM operations_incidents
                                     WHERE incident_id = $1 AND pop = $2 AND kind = 'controller'",
                                )
                                .bind(closed)
                                .bind(pop)
                                .fetch_optional(&mut *tx)
                                .await?
                                .ok_or_else(|| {
                                    PrefixdError::conflict(
                                        crate::error::ConflictCause::OperationsIncident,
                                        "operations incident episode not found",
                                    )
                                })?;
                                (row, false, false, false, true)
                            }
                            None => {
                                if let Some(changes) = peer_changes {
                                    Self::apply_router_session_peer_changes(tx, pop, changes)
                                        .await?;
                                }
                                let row = sqlx::query_as::<_, OperationsIncidentRow>(
                                    "INSERT INTO operations_incidents (pop, kind, causes, detail)
                                     VALUES ($1, 'controller', $2, $3)
                                     RETURNING incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at",
                                )
                                .bind(pop)
                                .bind(causes)
                                .bind(*detail)
                                .fetch_one(&mut *tx)
                                .await?;
                                (row, true, false, false, false)
                            }
                        },
                    };
                    Ok(ControllerOperationsCommitResult::Upsert(
                        OperationsIncidentTransition {
                            incident: row.into_domain()?,
                            opened,
                            updated,
                            detail_updated,
                            stale,
                        },
                    ))
                }
                ControllerIncidentWrite::Resolve {
                    incident_id,
                    causes,
                    detail,
                } => {
                    let row = sqlx::query_as::<_, OperationsIncidentRow>(
                        "UPDATE operations_incidents
                         SET resolved_at = now(), updated_at = now(), detail = COALESCE($4, detail)
                         WHERE pop = $1 AND kind = 'controller' AND resolved_at IS NULL
                           AND incident_id = $2
                           AND causes @> $3::text[] AND causes <@ $3::text[]
                         RETURNING incident_id, pop, kind, causes, detail, opened_at, updated_at, resolved_at",
                    )
                    .bind(pop)
                    .bind(incident_id)
                    .bind(causes)
                    .bind(*detail)
                    .fetch_optional(&mut *tx)
                    .await?;
                    if row.is_some()
                        && let Some(changes) = peer_changes
                    {
                        Self::apply_router_session_peer_changes(tx, pop, changes).await?;
                    }
                    Ok(ControllerOperationsCommitResult::Resolved(
                        row.map(OperationsIncidentRow::into_domain).transpose()?,
                    ))
                }
            }
        })
        .await
    }

    async fn delete_resolved_operations_incidents(
        &self,
        pop: &str,
        cutoff: Timestamp,
        limit: i64,
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<u64> {
        self.incident_write(fence, stop, async |tx| {
            Ok(sqlx::query(
                "DELETE FROM operations_incidents WHERE incident_id IN (
                    SELECT incident_id FROM operations_incidents
                    WHERE pop = $1 AND resolved_at IS NOT NULL AND resolved_at < $2
                    ORDER BY resolved_at, incident_id LIMIT $3
                 )",
            )
            .bind(pop)
            .bind(cutoff.to_sqlx())
            .bind(limit.max(0))
            .execute(&mut *tx)
            .await?
            .rows_affected())
        })
        .await
    }

    async fn withdrawal_backlog(
        &self,
        pop: &str,
        target_id: Option<Uuid>,
    ) -> Result<WithdrawalBacklog> {
        super::withdrawal_backlog::query(&self.pool, pop, target_id).await
    }

    async fn finish_withdrawal(
        &self,
        request: &WithdrawalRequest,
        unreached: &[crate::domain::UnreachedRouter],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<Option<Mitigation>> {
        // Bound preparation, but never cancel an in-flight COMMIT. Until then a
        // dropped transaction keeps the request pending.
        let prepared = self.prepare_write("finish_withdrawal", true, "withdrawal completion timed out", async |db| {
            let mut transaction = db.write_transaction(5000, 5000).await?;
            let pending = sqlx::query_as::<_, WithdrawalRequest>(
                "SELECT * FROM withdrawal_requests WHERE operation_id = $1 AND mitigation_id = $2 AND completed_at IS NULL AND pop = $3 AND target_id IS NOT DISTINCT FROM $4 FOR UPDATE",
            )
            .bind(request.operation_id)
            .bind(request.mitigation_id)
            .bind(&request.pop)
            .bind(request.target_id)
            .fetch_optional(&mut *transaction)
            .await?;
            let Some(pending) = pending else {
                return Ok(None);
            };
            let now = Timestamp::now();
            let row = sqlx::query_as::<_, MitigationRow>(
                r#"UPDATE mitigations SET status = $3, withdrawn_at = $4, updated_at = $4,
                    reason = CASE WHEN $3 = 'expired' THEN reason ELSE $5 END,
                    upstreams = CASE WHEN $7::jsonb = '[]'::jsonb THEN upstreams
                        ELSE jsonb_set(upstreams, '{withdrawn_not_established}', $7::jsonb) END
                   WHERE mitigation_id = $1 AND updated_at = $2 AND pop = $6
                     AND status IN ('active', 'escalated') RETURNING *"#,
            )
            .bind(pending.mitigation_id)
            .bind(pending.mitigation_updated_at.to_sqlx())
            .bind(&pending.terminal_status)
            .bind(now.to_sqlx())
            .bind(&pending.reason)
            .bind(&pending.pop)
            .bind(sqlx::types::Json(unreached))
            .fetch_optional(&mut *transaction)
            .await?;
            let Some(row) = row else { return Ok(None) };
            let mitigation = Mitigation::from_row(row)?;
            sqlx::query("UPDATE withdrawal_requests SET completed_at = $2 WHERE operation_id = $1")
                .bind(pending.operation_id)
                .bind(now.to_sqlx())
                .execute(&mut *transaction)
                .await?;
            let entry = pending.audit_entry(&mitigation);
            sqlx::query("INSERT INTO audit_log (audit_id, timestamp, actor_type, actor_id, action, target_type, target_id, details_json) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)")
                .bind(entry.audit_id)
                .bind(entry.timestamp.to_sqlx())
                .bind(&pending.actor_type)
                .bind(&entry.actor_id)
                .bind(&entry.action)
                .bind(&entry.target_type)
                .bind(&entry.target_id)
                .bind(serde_json::to_string(&entry.details)?)
                .execute(&mut *transaction)
                .await?;
            Ok::<_, PrefixdError>(Some((transaction, mitigation)))
        }).await?;
        let Some((transaction, mitigation)) = prepared else {
            return Ok(None);
        };
        self.commit_prepared(
            "finish_withdrawal",
            CommitContext::Mitigation {
                mitigation_id: request.mitigation_id,
                operation_id: Some(request.operation_id),
                audit_id: None,
            },
            transaction,
            fence,
        )
        .await?;
        Ok(Some(mitigation))
    }

    async fn insert_mitigation(&self, m: &Mitigation) -> Result<()> {
        Self::insert_mitigation_on(&mut *self.pool.acquire().await?, m).await
    }

    async fn check_new_mitigation_rate(&self, pop: &str, max: u32) -> Result<()> {
        self.read_phase("check_new_mitigation_rate", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            Self::check_new_mitigation_rate_on(&mut connection, pop, max).await
        })
        .await
    }

    async fn admit_mitigation(
        &self,
        m: &Mitigation,
        quotas: &QuotasConfig,
        blackhole: &BlackholeConfig,
        actor: &CreationActor,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        if !m.is_active() {
            return Err(PrefixdError::Internal(format!(
                "admission requires live intent; mitigation status is {}",
                m.status
            )));
        }
        // Bound pool acquisition, lock wait, quota checks and insert. The server bounds also
        // limit residual work while SQLx drives rollback after cancellation. COMMIT stays
        // outside the deadline: once sent, cancelling it cannot prove the row was not kept.
        let tx = self
            .prepare_write(
                "admit_mitigation",
                false,
                "mitigation admission timed out",
                async |db| {
            let mut tx = db.write_transaction(5000, 5000).await?;
            Self::hold_automation_for(&mut tx, &m.pop, actor).await?;
            // Fixed two-key namespace: prefixd / quota admission. This serializes only
            // new admissions; lifecycle updates and withdrawals do not take this lock.
            sqlx::query("SELECT pg_advisory_xact_lock(1886545528, 1903522164)")
                .execute(&mut *tx).await?;
            if m.action_type != ActionType::Blackhole {
                let destination = if m.match_criteria.dst_prefix.is_empty() {
                    let scope = m.match_criteria.scope.as_ref().ok_or_else(|| PrefixdError::InvalidRequest("source-only admission requires VPN scope".into()))?;
                    let max = quotas.source_only_limit.ok_or_else(|| PrefixdError::InvalidRequest("source-only admission requires its scope quota".into()))?;
                    crate::domain::FlowSpecNlri::from(&m.match_criteria).validate().map_err(|error| PrefixdError::InvalidRequest(error.to_string()))?;
                    let identity = serde_json::to_string(&scope.identity)?;
                    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mitigations WHERE pop=$1 AND status IN ('active','escalated') AND match_json::jsonb->>'dst_prefix' = '' AND match_json::jsonb->'scope'->'identity' = $2::jsonb")
                        .bind(&m.pop).bind(identity).fetch_one(&mut *tx).await?;
                    check_active_quota("source_only", u32::try_from(count).unwrap_or(u32::MAX), max)?;
                    match scope.identity.family { crate::domain::VpnFlowSpecFamily::Ipv4 => "0.0.0.0/0", crate::domain::VpnFlowSpecFamily::Ipv6 => "::/0" }
                } else { &m.match_criteria.dst_prefix };
                let conflict: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM scrubber_diversions WHERE pop=$1 AND victim <<= $2::inet AND status IN ('pending','active','withdrawing'))")
                    .bind(&m.pop).bind(destination).fetch_one(&mut *tx).await?;
                if conflict {
                    return Err(PrefixdError::conflict(
                        ConflictCause::PairOverlap,
                        "victim has live or pending scrubber diversion",
                    ));
                }
                // A pair's return leg selects its victim as source (ADR 030 R5).
                if let Some(source) = &m.match_criteria.src_prefix {
                    let conflict: bool = sqlx::query_scalar(PAIR_VICTIM_IN_SOURCE)
                        .bind(&m.pop).bind(source).fetch_one(&mut *tx).await?;
                    if conflict {
                        return Err(PrefixdError::conflict(
                            ConflictCause::PairOverlap,
                            "source contains the victim of a live or pending scrubber return leg",
                        ));
                    }
                }
                if let Some(customer_id) = &m.customer_id {
                    let count: i64 = sqlx::query_scalar(active_flowspec_customer_count_sql!())
                        .bind(customer_id).fetch_one(&mut *tx).await?;
                    check_active_quota("customer", u32::try_from(count).unwrap_or(u32::MAX), quotas.max_active_per_customer)?;
                    // The detector prefix budget never caps manual CIDRs.
                    if matches!(actor, CreationActor::Detector { .. })
                        && crate::domain::is_prefix_destination(&m.match_criteria.dst_prefix)
                    {
                        let prefix_count: i64 = sqlx::query_scalar(
                            ACTIVE_DETECTOR_PREFIX_BY_CUSTOMER,
                        )
                        .bind(customer_id).fetch_one(&mut *tx).await?;
                        check_active_quota("prefix_customer", u32::try_from(prefix_count).unwrap_or(u32::MAX), quotas.max_active_prefix_per_customer)?;
                    }
                }
                let count: i64 = sqlx::query_scalar(active_flowspec_pop_count_sql!())
                    .bind(&m.pop).fetch_one(&mut *tx).await?;
                check_active_quota("pop", u32::try_from(count).unwrap_or(u32::MAX), quotas.max_active_per_pop)?;
                let count: i64 = sqlx::query_scalar(active_flowspec_global_count_sql!())
                    .fetch_one(&mut *tx).await?;
                check_active_quota("global", u32::try_from(count).unwrap_or(u32::MAX), quotas.max_active_global)?;
            }
            if m.action_type == ActionType::Blackhole {
                let conflict: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM scrubber_diversions WHERE pop=$1 AND victim <<= $2::inet AND status IN ('pending','active','withdrawing'))")
                    .bind(&m.pop).bind(&m.match_criteria.dst_prefix).fetch_one(&mut *tx).await?;
                if conflict {
                    return Err(PrefixdError::conflict(
                        ConflictCause::PairOverlap,
                        "victim has live or pending scrubber diversion",
                    ));
                }
                let count: i64 = sqlx::query_scalar(active_blackhole_pop_count_sql!())
                    .bind(&m.pop).fetch_one(&mut *tx).await?;
                check_active_quota("blackhole_pop", u32::try_from(count).unwrap_or(u32::MAX), blackhole.max_active_per_pop)?;
                let count: i64 = sqlx::query_scalar(active_blackhole_global_count_sql!())
                    .fetch_one(&mut *tx).await?;
                check_active_quota("blackhole_global", u32::try_from(count).unwrap_or(u32::MAX), blackhole.max_active_global)?;
            }
            Self::check_new_mitigation_rate_on(&mut tx, &m.pop, quotas.max_new_per_minute).await?;
            // Same transaction as the row: never an entry without a row, or a row without one.
            Self::insert_audit_on(&mut tx, &AuditEntry::mitigation_created(m, actor)).await?;
            Self::insert_mitigation_on(&mut tx, m).await?;
            Self::record_ban_mitigation_on(&mut tx, m.last_event_id, m.mitigation_id).await?;
            Ok::<_, PrefixdError>(tx)
                },
            )
            .await
            .map_err(|error| {
                if self.budget.is_none() && matches!(error, PrefixdError::Internal(_)) {
                    tracing::error!(
                        mitigation_id = %m.mitigation_id,
                        "mitigation admission timed out"
                    );
                }
                error
            })?;
        self.commit_prepared(
            "admit_mitigation",
            CommitContext::Mitigation {
                mitigation_id: m.mitigation_id,
                operation_id: None,
                audit_id: None,
            },
            tx,
            fence,
        )
        .await
        .map_err(|error| match (error, actor) {
            // As in `withdrawal_commit`, a driver error of this step is a lost reply.
            (PrefixdError::Database(source), CreationActor::Operator(_)) => {
                PrefixdError::CreationCommitUnknown(source)
            }
            (error, _) => error,
        })
    }

    async fn update_mitigation(&self, m: &Mitigation) -> Result<()> {
        Self::update_mitigation_on(&mut *self.pool.acquire().await?, m).await
    }

    async fn extend_mitigation_for_event(
        &self,
        expected: &Mitigation,
        m: &Mitigation,
        waiting_event: Option<Uuid>,
        actor: &CreationActor,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        // Bound preparation, but never cancel an in-flight COMMIT.
        let tx = self
            .prepare_write(
                "extend_mitigation_for_event",
                false,
                "mitigation extension timed out",
                async |db| {
                    let mut tx = db.write_transaction(5000, 5000).await?;
                    Self::hold_automation_for(&mut tx, &expected.pop, actor).await?;
                    let row = sqlx::query_as::<_, MitigationRow>(
                        "SELECT * FROM mitigations WHERE mitigation_id = $1 FOR UPDATE",
                    )
                    .bind(expected.mitigation_id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or(PrefixdError::MitigationNotFound(expected.mitigation_id))?;
                    let current = Mitigation::from_row(row)?;
                    if &current != expected || !current.is_active() {
                        return Err(PrefixdError::BanAdmissionChanged);
                    }
                    // A dropped unban future can leave COMMIT running after the process
                    // mutex releases. Its transaction locks this row before inserting its
                    // intent; a new statement sees that intent after our lock wait ends.
                    let withdrawing: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM withdrawal_requests WHERE mitigation_id = $1 AND completed_at IS NULL)",
                    )
                    .bind(current.mitigation_id)
                    .fetch_one(&mut *tx)
                    .await?;
                    if withdrawing {
                        return Err(PrefixdError::BanAdmissionChanged);
                    }
                    Self::update_mitigation_on(&mut tx, m).await?;
                    let event_id = waiting_event.unwrap_or(m.last_event_id);
                    Self::record_ban_mitigation_on(&mut tx, event_id, m.mitigation_id).await?;
                    // Last, after every lock wait. now() is from before them.
                    let target = &current.match_criteria.dst_prefix;
                    let (due, safelisted): (bool, bool) = sqlx::query_as(
                        "SELECT $1::timestamptz <= clock_timestamp(),
                             EXISTS (SELECT 1 FROM safelist WHERE $2::inet && prefix::inet)",
                    )
                    .bind(current.expires_at.to_sqlx())
                    .bind(target)
                    .fetch_one(&mut *tx)
                    .await?;
                    if waiting_event.is_some()
                        && (due || safelisted || current.deferred_by.is_some())
                    {
                        return Err(PrefixdError::BanAdmissionChanged);
                    }
                    if safelisted {
                        return Err(crate::domain::extension_safelisted(target));
                    }
                    // A detector ban that clears a deferral audits it in the same
                    // transaction (ADR 036 §3).
                    if let Some(deferred) = &current.deferred_by {
                        let (actor_type, actor_id) = match actor {
                            CreationActor::Operator(id) => (ActorType::Operator, id.clone()),
                            CreationActor::Detector {
                                actor_type,
                                actor_id,
                                ..
                            } => (*actor_type, actor_id.clone()),
                        };
                        let entry = crate::observability::AuditEntry::unban_deferral_cleared(
                            m, deferred, actor_type, &actor_id, "ban",
                        );
                        Self::insert_audit_on(&mut tx, &entry).await?;
                    }
                    Ok::<_, PrefixdError>(tx)
                },
            )
            .await
            .map_err(|error| {
                if self.budget.is_none() && matches!(error, PrefixdError::Internal(_)) {
                    tracing::error!(
                        mitigation_id = %expected.mitigation_id,
                        "mitigation extension timed out"
                    );
                }
                error
            })?;
        self.commit_prepared(
            "extend_mitigation_for_event",
            CommitContext::Mitigation {
                mitigation_id: expected.mitigation_id,
                operation_id: None,
                audit_id: None,
            },
            tx,
            fence,
        )
        .await
        .map_err(|error| match error {
            // The fence was checked before COMMIT was sent.
            PrefixdError::Database(_) => {
                PrefixdError::ExtensionCommitUnknown(expected.mitigation_id)
            }
            error => error,
        })
    }

    async fn change_upstreams(
        &self,
        change: &crate::domain::UpstreamChange<'_>,
        guard: &crate::domain::UnbanCommitGuard<'_>,
    ) -> Result<Option<Mitigation>> {
        use crate::domain::upstream_conflict;

        let expected = change.expected;
        let id = expected.mitigation_id;
        let mut tx = self.write_transaction(3000, 4000).await?;
        sqlx::query("LOCK TABLE speaker_pop_bindings IN SHARE MODE")
            .execute(&mut *tx)
            .await?;
        let target: Option<Uuid> =
            sqlx::query_scalar("SELECT target_id FROM speaker_pop_bindings WHERE pop = $1")
                .bind(&expected.pop)
                .fetch_optional(&mut *tx)
                .await?;
        if target != change.target_id {
            return Err(crate::domain::binding_mismatch());
        }
        let row = sqlx::query_as::<_, MitigationRow>(
            "/* upstream change */ SELECT * FROM mitigations WHERE mitigation_id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(upstream_conflict)?;
        let mut row = Mitigation::from_row(row)?;
        // Use the same clock as creation, the speaker add and expiry. Sample after the lock.
        let now = change.clock.now();
        // Each call sees withdrawals, safelist entries and an end that passed during a wait.
        let check = async |tx: &mut PgConnection| -> Result<()> {
            let (pending, safelisted): (bool, bool) = sqlx::query_as(
                "SELECT EXISTS (SELECT FROM withdrawal_requests WHERE mitigation_id = $1 AND completed_at IS NULL),
                    EXISTS (SELECT FROM safelist WHERE $2::inet && prefix::inet)",
            ).bind(id).bind(&expected.victim_ip).fetch_one(tx).await?;
            if pending || change.clock.now() >= expected.expires_at {
                return Err(upstream_conflict());
            }
            if safelisted {
                return Err(crate::domain::extension_safelisted(&expected.victim_ip));
            }
            Ok(())
        };
        check(&mut tx).await?;
        if !change.apply(&mut row, now)? {
            guard.ensure_held()?;
            return Ok(None);
        }
        let saved = sqlx::query_as::<_, MitigationRow>(
            r#"UPDATE mitigations SET updated_at = $4, expires_at = $5,
                   action_params_json = $6, upstreams = $7,
                   deferred_unban_operation_id = NULL, deferred_unban_event_id = NULL,
                   deferred_unban_source = NULL, deferred_unban_actor_type = NULL,
                   deferred_unban_actor = NULL, deferred_unban_reason = NULL, deferred_unban_at = NULL
               WHERE mitigation_id = $1 AND updated_at = $2 AND expires_at = $3
                 AND pop = $8 AND status IN ('active','escalated') AND origin_mode = 'enforced'
                 AND action_type = 'blackhole' AND withdrawn_at IS NULL AND expires_at > $10
                 AND NOT EXISTS (SELECT FROM withdrawal_requests WHERE mitigation_id = $1 AND completed_at IS NULL)
                 AND NOT EXISTS (SELECT FROM safelist WHERE $9::inet && prefix::inet)
               RETURNING *"#,
        ).bind(id).bind(expected.updated_at.to_sqlx()).bind(expected.expires_at.to_sqlx())
            .bind(row.updated_at.to_sqlx()).bind(row.expires_at.to_sqlx())
            .bind(serde_json::to_string(&row.action_params)?)
            .bind(row.upstreams.as_ref().map(sqlx::types::Json))
            .bind(&expected.pop).bind(&expected.victim_ip).bind(now.to_sqlx())
            .fetch_optional(&mut *tx).await?.ok_or_else(upstream_conflict)?;
        let saved = Mitigation::from_row(saved)?;
        for entry in change.audits(&saved) {
            Self::insert_audit_on(&mut tx, &entry).await?;
        }
        let active = if saved.expires_at < expected.expires_at {
            sqlx::query_as::<_, MitigationRow>(ACTIVE_MITIGATIONS)
                .bind(&expected.pop)
                .fetch_all(&mut *tx)
                .await?
                .into_iter()
                .map(Mitigation::from_row)
                .collect::<Result<Vec<_>>>()?
        } else {
            Vec::new()
        };
        check(&mut tx).await?;
        if change.clock.now() >= saved.expires_at {
            return Err(upstream_conflict());
        }
        guard.enter_commit(active, change.deadline)?;
        tx.commit()
            .await
            .map_err(PrefixdError::CreationCommitUnknown)?;
        Ok(Some(saved))
    }

    async fn extend_flowspec_lifetime(
        &self,
        request: &crate::domain::LifetimeExtension,
        fence: &crate::fence::ControllerFence,
    ) -> Result<crate::domain::LifetimeExtensionOutcome> {
        use crate::domain::LifetimeExtensionOutcome;

        // Bound preparation, but never cancel an in-flight COMMIT.
        let (tx, outcome) = self.prepare_write("extend_flowspec_lifetime", false, "lifetime update timed out; refresh mitigation and audit before retrying", async |db| {
            let mut tx = db.write_transaction(3000, 4000).await?;
            // Protect both a registered row and the absent-row mock case from
            // registration/transfer while this bounded update is in progress.
            sqlx::query("LOCK TABLE speaker_pop_bindings IN SHARE MODE")
                .execute(&mut *tx).await?;
            let target: Option<Uuid> = sqlx::query_scalar(
                "SELECT target_id FROM speaker_pop_bindings WHERE pop = $1",
            ).bind(&request.expected.pop).fetch_optional(&mut *tx).await?;
            if target != request.target_id {
                return Err(crate::domain::binding_mismatch());
            }
            let row = sqlx::query_as::<_, MitigationRow>(
                "SELECT * FROM mitigations WHERE mitigation_id = $1 FOR UPDATE",
            ).bind(request.expected.mitigation_id).fetch_optional(&mut *tx).await?
                .ok_or(PrefixdError::MitigationNotFound(request.expected.mitigation_id))?;
            let current = Mitigation::from_row(row)?;
            // now() is the transaction-start clock and would revive a rule that
            // expired while SELECT FOR UPDATE waited. Read the clock afterwards.
            let now: jiff_sqlx::Timestamp = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx).await?;
            let now = now.to_jiff();
            request.validate_current(&current, now)?;
            let protection_prefix = if current.match_criteria.dst_prefix.is_empty() {
                current.match_criteria.src_prefix.as_deref().ok_or_else(|| PrefixdError::InvalidRequest("source-only rule has no source prefix".into()))?
            } else { &current.match_criteria.dst_prefix }.to_owned();
            let (withdrawing, safelisted): (bool, bool) = sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM withdrawal_requests WHERE mitigation_id = $1 AND completed_at IS NULL), EXISTS (SELECT 1 FROM safelist WHERE $2::inet && prefix::inet)",
            ).bind(current.mitigation_id).bind(&protection_prefix)
                .fetch_one(&mut *tx).await?;
            if withdrawing {
                return Err(PrefixdError::conflict(
                    ConflictCause::PendingWithdrawal,
                    "mitigation has a pending withdrawal",
                ));
            }
            // Same 422 refusal as preparation for a safelist that landed meanwhile.
            if safelisted {
                return Err(crate::domain::extension_safelisted(&protection_prefix));
            }
            request.ensure_fence(fence)?;
            // Decide from the exact sample used for the write. A backward wall-
            // clock step between reads must never shorten the existing horizon.
            let row = sqlx::query_as::<_, MitigationRow>(
                r#"WITH timing AS MATERIALIZED (SELECT clock_timestamp() AS checked_at)
                UPDATE mitigations m SET
                    expires_at = timing.checked_at + make_interval(secs => $4::double precision),
                    updated_at = timing.checked_at,
                    deferred_unban_operation_id = NULL,
                    deferred_unban_event_id = NULL,
                    deferred_unban_source = NULL,
                    deferred_unban_actor_type = NULL,
                    deferred_unban_actor = NULL,
                    deferred_unban_reason = NULL,
                    deferred_unban_at = NULL
                FROM timing
                WHERE mitigation_id = $1 AND updated_at = $2 AND expires_at = $3
                  AND pop = $5 AND status IN ('active', 'escalated')
                  AND action_type IN ('discard', 'police') AND origin_mode = 'enforced'
                  AND withdrawn_at IS NULL AND expires_at > timing.checked_at
                  AND expires_at < timing.checked_at + make_interval(secs => $4::double precision)
                  AND NOT EXISTS (SELECT 1 FROM withdrawal_requests WHERE mitigation_id = $1 AND completed_at IS NULL)
                  AND NOT EXISTS (SELECT 1 FROM safelist WHERE $6::inet && prefix::inet)
                RETURNING m.*"#,
            ).bind(current.mitigation_id).bind(current.updated_at.to_sqlx()).bind(current.expires_at.to_sqlx())
                .bind(f64::from(request.ttl_seconds)).bind(&current.pop)
                .bind(&protection_prefix)
                .fetch_optional(&mut *tx).await?;
            let extended = row.is_some();
            let updated = if let Some(row) = row {
                let updated = Mitigation::from_row(row)?;
                crate::guardrails::validate_total_lifetime(
                    updated.expires_at - updated.created_at,
                    request.max_lifetime_seconds,
                )?;
                Self::insert_audit_on(&mut tx, &request.audit(&updated)).await?;
                // The operator extension is the other write that clears a
                // deferral (ADR 036 §3); it leaves `unban_hold_requested_until` alone.
                if let Some(deferred) = &current.deferred_by {
                    let entry = crate::observability::AuditEntry::unban_deferral_cleared(
                        &updated,
                        deferred,
                        crate::observability::ActorType::Operator,
                        &request.actor,
                        "operator_extend",
                    );
                    Self::insert_audit_on(&mut tx, &entry).await?;
                }
                updated
            } else {
                current
            };
            // Audit insertion may itself await. Refuse and roll back if the
            // original live authorization elapsed or deletion/safety changed.
            let (eligible, safelisted): (bool, bool) = sqlx::query_as(
                "SELECT $1::timestamptz > clock_timestamp() AND NOT EXISTS (SELECT 1 FROM withdrawal_requests WHERE mitigation_id = $2 AND completed_at IS NULL), EXISTS (SELECT 1 FROM safelist WHERE $3::inet && prefix::inet)",
            ).bind(request.expected.expires_at.to_sqlx()).bind(updated.mitigation_id)
                .bind(&protection_prefix).fetch_one(&mut *tx).await?;
            if !eligible {
                return Err(PrefixdError::conflict(
                    ConflictCause::LifetimeState,
                    "mitigation expired or began withdrawal during lifetime update",
                ));
            }
            if safelisted {
                return Err(crate::domain::extension_safelisted(&protection_prefix));
            }
            request.ensure_fence(fence)?;
            let outcome = LifetimeExtensionOutcome {
                previous_expires_at: request.expected.expires_at,
                mitigation: updated,
                extended,
            };
            Ok::<_, PrefixdError>((tx, outcome))
        }).await?;
        self.commit_prepared(
            "extend_flowspec_lifetime",
            CommitContext::Mitigation {
                mitigation_id: request.expected.mitigation_id,
                operation_id: None,
                audit_id: None,
            },
            tx,
            Some((fence, request.fence_epoch)),
        )
        .await?;
        Ok(outcome)
    }

    async fn get_mitigation(&self, id: Uuid) -> Result<Option<Mitigation>> {
        self.read_phase("get_mitigation", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let row = sqlx::query_as::<_, MitigationRow>(
                r#"
            SELECT mitigation_id, scope_hash, pop, customer_id, service_id, victim_ip, vector,
                   match_json, action_type, action_params_json, status,
                   created_at, updated_at, expires_at, withdrawn_at,
                   triggering_event_id, last_event_id, escalated_from_id, reason, rejection_reason,
                   acknowledged_at, acknowledged_by, signal_group_id, origin_mode,
                   unban_hold_requested_until, deferred_unban_operation_id, deferred_unban_event_id,
                   deferred_unban_source, deferred_unban_actor_type, deferred_unban_actor,
                   deferred_unban_reason, deferred_unban_at, policy_decision, upstreams
            FROM mitigations WHERE mitigation_id = $1
            "#,
            )
            .bind(id)
            .fetch_optional(&mut *connection)
            .await?;
            match row {
                Some(r) => Ok(Some(Mitigation::from_row(r)?)),
                None => Ok(None),
            }
        })
        .await
    }

    async fn automatic_withdrawals(&self, ids: &[Uuid]) -> Result<Vec<Uuid>> {
        self.read_phase("automatic_withdrawals", async |db| {
            // The immutable request takes precedence. For pre-ledger rows require
            // at least one matching audit and no conflicting actor, without a
            // report's pagination or time window.
            Ok(sqlx::query_scalar(
                r#"SELECT i.id FROM unnest($1::uuid[]) AS i(id)
                   LEFT JOIN withdrawal_requests w ON w.mitigation_id = i.id
                   WHERE CASE WHEN w.operation_id IS NOT NULL THEN
                       w.completed_at IS NOT NULL AND w.terminal_status = 'withdrawn'
                       AND (w.actor_type IN ('system', 'detector') OR w.detector_source IS NOT NULL)
                   ELSE (
                       SELECT bool_and(a.actor_type IN ('system', 'detector'))
                       FROM audit_log a WHERE a.target_type = 'mitigation'
                       AND a.target_id = i.id::text AND a.action = 'withdraw'
                   ) END"#,
            )
            .bind(ids)
            .fetch_all(&mut *db.bounded_read_connection().await?)
            .await?)
        })
        .await
    }

    async fn get_mitigation_with_pending(&self, id: Uuid) -> Result<Option<MitigationListRow>> {
        self.read_phase("get_mitigation_with_pending", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let row = sqlx::query_as::<_, MitigationWithPendingRow>(
                r#"
            SELECT m.mitigation_id, m.scope_hash, m.pop, m.customer_id, m.service_id, m.victim_ip,
                   m.vector, m.match_json, m.action_type, m.action_params_json, m.status,
                   m.created_at, m.updated_at, m.expires_at, m.withdrawn_at,
                   m.triggering_event_id, m.last_event_id, m.escalated_from_id, m.reason,
                   m.rejection_reason, m.acknowledged_at, m.acknowledged_by, m.signal_group_id,
                   m.origin_mode, m.unban_hold_requested_until, m.deferred_unban_operation_id,
                   m.deferred_unban_event_id, m.deferred_unban_source,
                   m.deferred_unban_actor_type, m.deferred_unban_actor, m.deferred_unban_reason,
                   m.deferred_unban_at, m.policy_decision, m.upstreams,
                   w.requested_at AS pending_requested_at,
                   w.operation_id AS pending_operation_id,
                   w.actor AS pending_actor,
                   w.reason AS pending_reason
            FROM mitigations m
            LEFT JOIN withdrawal_requests w
              ON w.mitigation_id = m.mitigation_id AND w.completed_at IS NULL
            WHERE m.mitigation_id = $1
            "#,
            )
            .bind(id)
            .fetch_optional(&mut *connection)
            .await?;
            match row {
                Some(row) => Mitigation::from_row(row.mitigation)
                    .map(|mitigation| {
                        Some(MitigationListRow {
                            mitigation,
                            withdrawal_pending: row.withdrawal_pending,
                        })
                    })
                    .inspect_err(|error| {
                        ROW_PARSE_ERRORS.with_label_values(&["mitigations"]).inc();
                        tracing::error!(%error, "rejecting corrupted mitigation");
                    }),
                None => Ok(None),
            }
        })
        .await
    }

    async fn find_active_by_scope(
        &self,
        scope_hash: &str,
        pop: &str,
    ) -> Result<Option<Mitigation>> {
        let row = sqlx::query_as::<_, MitigationRow>(
            r#"
            SELECT mitigation_id, scope_hash, pop, customer_id, service_id, victim_ip, vector,
                   match_json, action_type, action_params_json, status,
                   created_at, updated_at, expires_at, withdrawn_at,
                   triggering_event_id, last_event_id, escalated_from_id, reason, rejection_reason,
                   acknowledged_at, acknowledged_by, signal_group_id, origin_mode,
                   unban_hold_requested_until, deferred_unban_operation_id, deferred_unban_event_id,
                   deferred_unban_source, deferred_unban_actor_type, deferred_unban_actor,
                   deferred_unban_reason, deferred_unban_at, policy_decision, upstreams
            FROM mitigations
            WHERE scope_hash = $1 AND pop = $2 AND status IN ('active', 'escalated')
            "#,
        )
        .bind(scope_hash)
        .bind(pop)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => Ok(Some(Mitigation::from_row(r)?)),
            None => Ok(None),
        }
    }

    async fn list_live_by_victim_and_source(
        &self,
        victim_ip: &str,
        pop: &str,
        source: &str,
        selection: super::LiveRules,
    ) -> Result<Vec<Mitigation>> {
        self.read_phase("list_live_by_victim_and_source", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let rows = sqlx::query_as::<_, MitigationRow>(
                concat!(
                    "SELECT m.mitigation_id, m.scope_hash, m.pop, m.customer_id, m.service_id,
                            m.victim_ip, m.vector, m.match_json, m.action_type, m.action_params_json,
                            m.status, m.created_at, m.updated_at, m.expires_at, m.withdrawn_at,
                            m.triggering_event_id, m.last_event_id, m.escalated_from_id, m.reason,
                            m.rejection_reason, m.acknowledged_at, m.acknowledged_by, m.signal_group_id,
                            m.origin_mode, m.unban_hold_requested_until, m.deferred_unban_operation_id,
                            m.deferred_unban_event_id, m.deferred_unban_source,
                            m.deferred_unban_actor_type, m.deferred_unban_actor,
                            m.deferred_unban_reason, m.deferred_unban_at, m.policy_decision, m.upstreams ",
                    live_rules_of_source_sql!(),
                    " ORDER BY m.created_at, m.mitigation_id"
                ),
            )
            .bind(victim_ip)
            .bind(pop)
            .bind(source)
            .bind(crate::domain::victim_lookup_keys(victim_ip))
            .bind(selection == super::LiveRules::Resolvable)
            .bind(selection == super::LiveRules::OutgoingUnban)
            .fetch_all(&mut *connection)
            .await?;
            rows.into_iter().map(Mitigation::from_row).collect()
        })
        .await
    }

    async fn list_mitigations_with_pending(
        &self,
        status_filter: Option<&[MitigationStatus]>,
        customer_id: Option<&str>,
        victim_ip: Option<&str>,
        acknowledged: Option<bool>,
        params: &MitigationListParams,
    ) -> Result<Vec<MitigationListRow>> {
        let status_strings: Option<Vec<String>> =
            status_filter.map(|statuses| statuses.iter().map(|s| s.as_str().to_string()).collect());

        let rows = sqlx::query_as::<_, MitigationWithPendingRow>(match params.sort {
            MitigationSort::CreatedAt => mitigation_page_sql!(
                "(m.created_at, m.mitigation_id) < ($4, $9::uuid)",
                "m.created_at DESC, m.mitigation_id DESC"
            ),
            MitigationSort::ExpiresAt => mitigation_page_sql!(
                "(m.expires_at, m.mitigation_id) > ($4, $9::uuid)",
                "m.expires_at, m.mitigation_id"
            ),
        })
        .bind(status_strings.as_deref()) // $1
        .bind(customer_id) // $2
        .bind(victim_ip) // $3
        .bind(params.cursor.map(|cursor| cursor.timestamp.to_sqlx())) // $4
        .bind(params.start.map(ToSqlx::to_sqlx)) // $5
        .bind(params.end.map(ToSqlx::to_sqlx)) // $6
        .bind(acknowledged) // $7
        .bind(params.limit as i64) // $8
        .bind(params.cursor.map(|cursor| cursor.id)) // $9
        .bind(params.pop.as_deref()) // $10
        .bind(params.query.as_deref()) // $11
        .bind(
            victim_ip
                .map(crate::domain::victim_lookup_keys)
                .unwrap_or_default(),
        ) // $12
        .bind(params.withdrawing) // $13
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|row| {
                Mitigation::from_row(row.mitigation)
                    .map(|mitigation| MitigationListRow {
                        mitigation,
                        withdrawal_pending: row.withdrawal_pending,
                    })
                    .inspect_err(|error| {
                        ROW_PARSE_ERRORS.with_label_values(&["mitigations"]).inc();
                        tracing::error!(%error, "rejecting corrupted mitigation page");
                    })
            })
            .collect()
    }

    async fn acknowledge_mitigations(&self, ids: &[Uuid], operator_id: &str) -> Result<Vec<Uuid>> {
        let now = Timestamp::now();
        // Every writer of several rules locks them by ID first.
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            r#"
            WITH locked AS MATERIALIZED (
                SELECT mitigation_id FROM mitigations
                WHERE mitigation_id = ANY($3)
                  AND acknowledged_at IS NULL
                  AND status != 'rejected'
                ORDER BY mitigation_id FOR UPDATE
            )
            UPDATE mitigations m
            SET acknowledged_at = $1, acknowledged_by = $2
            FROM locked WHERE m.mitigation_id = locked.mitigation_id
            RETURNING m.mitigation_id
            "#,
        )
        .bind(now.to_sqlx())
        .bind(operator_id)
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(|(id,)| id).collect())
    }

    async fn count_active_by_customer(&self, customer_id: &str) -> Result<u32> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM mitigations WHERE customer_id = $1 AND status IN ('active', 'escalated')",
        )
        .bind(customer_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.0 as u32)
    }

    async fn count_active_by_pop(&self, pop: &str) -> Result<u32> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM mitigations WHERE pop = $1 AND status IN ('active', 'escalated')",
        )
        .bind(pop)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.0 as u32)
    }

    async fn count_active_global(&self) -> Result<u32> {
        let mut connection = self.bounded_read_connection().await?;
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM mitigations WHERE status IN ('active', 'escalated')",
        )
        .fetch_one(&mut *connection)
        .await?;
        Ok(row.0 as u32)
    }

    async fn read_health(
        &self,
        pop: &str,
    ) -> Result<(Result<Option<i32>>, Result<super::ActiveMitigationCounts>)> {
        self.read_phase("read_health", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            // The version comes first so a failed count still reports it. Its
            // savepoint keeps the transaction usable for the count if it fails.
            let limit = connection.client_limit();
            let mut savepoint = sqlx::Connection::begin(&mut *connection).await?;
            let cutoff = limit.map(|limit| Instant::now() + limit);
            let schema = sqlx::query_scalar::<_, Option<i32>>("SELECT MAX(version) FROM schema_migrations")
                .fetch_one(&mut *savepoint)
                .await.map_err(|error| ReadConnection::statement_error(cutoff, error));
            if schema.is_ok() {
                savepoint.commit().await?;
            } else {
                savepoint.rollback().await?;
            }
            let counts: Result<super::ActiveMitigationCounts> = async {
                if let ReadConnection::ReadOnly(tx, limit) = &mut connection
                    && let Some(deadline) = db.read_deadline {
                    // Spend only what is left: a slow version read must not
                    // push the count past the request deadline.
                    let budget = Self::statement_budget(deadline)?;
                    // If the setting didn't change, retain its original source.
                    if let Some(shorter) = Self::limit_read_statement(tx, budget).await? {
                        *limit = Some(shorter);
                    }
                }
                let cutoff = connection.client_limit().map(|limit| Instant::now() + limit);
                let (total, non_dry_run): (i64, i64) = sqlx::query_as(
                    "SELECT COUNT(*), COUNT(*) FILTER (WHERE pop = $1 AND origin_mode IS DISTINCT FROM 'dry-run') \
                     FROM mitigations WHERE status IN ('active', 'escalated')",
                )
                .bind(pop)
                .fetch_one(&mut *connection)
                .await.map_err(|error| ReadConnection::statement_error(cutoff, error))?;
                Ok(super::ActiveMitigationCounts {
                    total: u32::try_from(total).unwrap_or(u32::MAX),
                    non_dry_run: u32::try_from(non_dry_run).unwrap_or(u32::MAX),
                })
            }
            .await;
            Ok((schema, counts))
        })
        .await
    }

    async fn count_active_flowspec_by_customer(&self, customer_id: &str) -> Result<u32> {
        self.read_phase("count_active_flowspec_by_customer", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let row: (i64,) = sqlx::query_as(active_flowspec_customer_count_sql!())
                .bind(customer_id)
                .fetch_one(&mut *connection)
                .await?;
            Ok(row.0 as u32)
        })
        .await
    }

    async fn count_active_flowspec_by_pop(&self, pop: &str) -> Result<u32> {
        self.read_phase("count_active_flowspec_by_pop", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let row: (i64,) = sqlx::query_as(active_flowspec_pop_count_sql!())
                .bind(pop)
                .fetch_one(&mut *connection)
                .await?;
            Ok(row.0 as u32)
        })
        .await
    }

    async fn count_active_flowspec_global(&self) -> Result<u32> {
        self.read_phase("count_active_flowspec_global", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let row: (i64,) = sqlx::query_as(active_flowspec_global_count_sql!())
                .fetch_one(&mut *connection)
                .await?;
            Ok(row.0 as u32)
        })
        .await
    }

    async fn active_quota_usage(&self, pop: &str) -> Result<QuotaUsage> {
        self.read_phase("active_quota_usage", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let (flowspec_pop, flowspec_global, blackhole_pop, blackhole_global): (
                i64,
                i64,
                i64,
                i64,
            ) = sqlx::query_as(active_quota_usage_sql!())
                .bind(pop)
                .fetch_one(&mut *connection)
                .await?;
            Ok(QuotaUsage {
                flowspec_pop: u32::try_from(flowspec_pop).unwrap_or(u32::MAX),
                flowspec_global: u32::try_from(flowspec_global).unwrap_or(u32::MAX),
                blackhole_pop: u32::try_from(blackhole_pop).unwrap_or(u32::MAX),
                blackhole_global: u32::try_from(blackhole_global).unwrap_or(u32::MAX),
            })
        })
        .await
    }

    async fn count_active_detector_prefix_by_customer(&self, customer_id: &str) -> Result<u32> {
        self.read_phase("count_active_detector_prefix_by_customer", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let row: (i64,) = sqlx::query_as(ACTIVE_DETECTOR_PREFIX_BY_CUSTOMER)
                .bind(customer_id)
                .fetch_one(&mut *connection)
                .await?;
            Ok(row.0 as u32)
        })
        .await
    }

    async fn find_expired_mitigations(&self) -> Result<Vec<Mitigation>> {
        self.expired_mitigation_inventory(None, Timestamp::now())
            .await
    }

    async fn due_mitigations(&self, pop: Option<&str>, now: Timestamp) -> Result<Vec<Mitigation>> {
        self.read_phase("due_mitigations", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let rows = sqlx::query_as::<_, MitigationRow>(DUE_MITIGATIONS_SQL)
                .bind(now.to_sqlx())
                .bind(pop)
                .fetch_all(&mut *connection)
                .await?;
            rows.into_iter().map(Mitigation::from_row).collect()
        })
        .await
    }

    async fn ending_upstream_blackholes(
        &self,
        pop: &str,
        until: Timestamp,
    ) -> Result<Vec<Mitigation>> {
        self.read_phase("ending_upstream_blackholes", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            sqlx::query_as::<_, MitigationRow>(sqlx::AssertSqlSafe(format!(
                "{DUE_MITIGATIONS_SQL} AND m.upstreams IS NOT NULL"
            )))
            .bind(until.to_sqlx())
            .bind(pop)
            .fetch_all(&mut *connection)
            .await?
            .into_iter()
            .map(Mitigation::from_row)
            .collect()
        })
        .await
    }

    async fn expired_mitigation_inventory(
        &self,
        pop: Option<&str>,
        now: Timestamp,
    ) -> Result<Vec<Mitigation>> {
        self.read_phase("expired_mitigation_inventory", async |db| {
            let rows = sqlx::query_as::<_, MitigationRow>(
                r#"
            SELECT mitigation_id, scope_hash, pop, customer_id, service_id, victim_ip, vector,
                   match_json, action_type, action_params_json, status,
                   created_at, updated_at, expires_at, withdrawn_at,
                   triggering_event_id, last_event_id, escalated_from_id, reason, rejection_reason,
                   acknowledged_at, acknowledged_by, signal_group_id, origin_mode,
                   unban_hold_requested_until, deferred_unban_operation_id, deferred_unban_event_id,
                   deferred_unban_source, deferred_unban_actor_type, deferred_unban_actor,
                   deferred_unban_reason, deferred_unban_at, policy_decision, upstreams
            FROM mitigations
            WHERE status IN ('active', 'escalated') AND expires_at <= $1
              AND ($2::text IS NULL OR pop = $2)
            "#,
            )
            .bind(now.to_sqlx())
            .bind(pop)
            .fetch_all(&mut *db.bounded_read_connection().await?)
            .await?;
            rows.into_iter().map(Mitigation::from_row).collect()
        })
        .await
    }

    async fn insert_safelist(
        &self,
        prefix: &str,
        added_by: &str,
        reason: Option<&str>,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        Self::insert_safelist_on(&mut tx, prefix, added_by, reason).await?;
        Self::end_safelisted_attacks_on(&mut tx, &[prefix.to_owned()]).await?;
        Ok(tx.commit().await?)
    }

    async fn insert_safelist_fenced(
        &self,
        prefix: &str,
        added_by: &str,
        reason: Option<&str>,
        fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<()> {
        let tx = self
            .prepare_write(
                "insert_safelist",
                false,
                "safelist add timed out",
                async |db| {
                    let mut tx = db.write_transaction(5000, 5000).await?;
                    Self::insert_safelist_on(&mut tx, prefix, added_by, reason).await?;
                    let audit = AuditEntry::safelist_added(prefix, added_by, reason);
                    Self::insert_audit_on(&mut tx, &audit).await?;
                    Self::end_safelisted_attacks_on(&mut tx, &[prefix.to_owned()]).await?;
                    Ok::<_, PrefixdError>(tx)
                },
            )
            .await?;
        self.commit_prepared(
            "insert_safelist",
            CommitContext::Prefix(prefix),
            tx,
            Some(fence),
        )
        .await
        .map_err(safelist_commit)
    }

    async fn remove_safelist_fenced(
        &self,
        prefix: &str,
        operator_id: &str,
        fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<bool> {
        let (tx, removed) = self
            .prepare_write(
                "remove_safelist",
                false,
                "safelist remove timed out",
                async |db| {
                    let mut tx = db.write_transaction(5000, 5000).await?;
                    let result = sqlx::query("DELETE FROM safelist WHERE prefix = $1")
                        .bind(prefix)
                        .execute(&mut *tx)
                        .await?;
                    let removed = result.rows_affected() > 0;
                    if removed {
                        let audit = AuditEntry::safelist_removed(prefix, operator_id, None);
                        Self::insert_audit_on(&mut tx, &audit).await?;
                    }
                    Ok::<_, PrefixdError>((tx, removed))
                },
            )
            .await?;
        self.commit_prepared(
            "remove_safelist",
            CommitContext::Prefix(prefix),
            tx,
            Some(fence),
        )
        .await
        .map_err(safelist_commit)?;
        Ok(removed)
    }

    async fn list_safelist(&self) -> Result<Vec<SafelistEntry>> {
        self.read_phase("list_safelist", async |db| {
            let rows = sqlx::query_as::<_, SafelistEntry>(
                "SELECT prefix, added_at, added_by, reason, expires_at FROM safelist",
            )
            .fetch_all(&mut *db.bounded_read_connection().await?)
            .await?;
            Ok(rows)
        })
        .await
    }

    async fn is_safelisted(&self, target: &str) -> Result<bool> {
        self.read_phase("is_safelisted", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            // Overlap is symmetric: a broad candidate must not cover a protected
            // host or subnet. Bare addresses retain their /32 or /128 semantics.
            let row: (i64,) = sqlx::query_as(SAFELIST_OVERLAPS)
                .bind(target)
                .fetch_one(&mut *connection)
                .await?;

            Ok(row.0 > 0)
        })
        .await
    }

    async fn list_pops(&self) -> Result<Vec<PopInfo>> {
        let rows = sqlx::query_as::<_, (String, i64, i64)>(
            r#"
            SELECT pop,
                   SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END)::bigint as active,
                   COUNT(*)::bigint as total
            FROM mitigations
            GROUP BY pop
            ORDER BY pop
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|(pop, active, total)| PopInfo {
                pop,
                active_mitigations: active as u32,
                total_mitigations: total as u32,
            })
            .collect())
    }

    async fn get_stats(&self) -> Result<GlobalStats> {
        let (total_active, total_mitigations): (i64, i64) = sqlx::query_as(
            r#"
            SELECT
                COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0)::bigint,
                COUNT(*)::bigint
            FROM mitigations
            "#,
        )
        .fetch_one(&self.pool)
        .await?;

        let total_events: (i64,) = sqlx::query_as("SELECT COUNT(*)::bigint FROM events")
            .fetch_one(&self.pool)
            .await?;

        let pop_rows = sqlx::query_as::<_, (String, i64, i64)>(
            r#"
            SELECT pop,
                   SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END)::bigint as active,
                   COUNT(*)::bigint as total
            FROM mitigations
            GROUP BY pop
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let pops = pop_rows
            .into_iter()
            .map(|(pop, active, total)| PopStats {
                pop,
                active: active as u32,
                total: total as u32,
            })
            .collect();

        Ok(GlobalStats {
            total_active: total_active as u32,
            total_mitigations: total_mitigations as u32,
            total_events: total_events.0 as u32,
            pops,
        })
    }

    // Timeseries
    async fn timeseries_mitigations(
        &self,
        range_hours: u32,
        bucket_minutes: u32,
    ) -> Result<Vec<TimeseriesBucket>> {
        let range_interval = format!("{} hours", range_hours);
        let bucket_interval = format!("{} minutes", bucket_minutes);
        let rows = sqlx::query_as::<_, TimeseriesBucket>(
            r#"
            SELECT gs AS bucket, COALESCE(c.count, 0) AS count
            FROM generate_series(
                date_bin($2::interval, NOW() - $1::interval, '1970-01-01 00:00:00+00'::timestamptz),
                date_bin($2::interval, NOW(), '1970-01-01 00:00:00+00'::timestamptz),
                $2::interval
            ) gs
            LEFT JOIN (
                SELECT date_bin($2::interval, created_at, '1970-01-01 00:00:00+00'::timestamptz) AS bucket, COUNT(*)::bigint AS count
                FROM mitigations
                WHERE created_at >= NOW() - $1::interval
                GROUP BY 1
            ) c ON c.bucket = gs
            ORDER BY gs
            "#,
        )
        .bind(&range_interval)
        .bind(&bucket_interval)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    async fn timeseries_events(
        &self,
        range_hours: u32,
        bucket_minutes: u32,
    ) -> Result<Vec<TimeseriesBucket>> {
        let range_interval = format!("{} hours", range_hours);
        let bucket_interval = format!("{} minutes", bucket_minutes);
        let rows = sqlx::query_as::<_, TimeseriesBucket>(
            r#"
            SELECT gs AS bucket, COALESCE(c.count, 0) AS count
            FROM generate_series(
                date_bin($2::interval, NOW() - $1::interval, '1970-01-01 00:00:00+00'::timestamptz),
                date_bin($2::interval, NOW(), '1970-01-01 00:00:00+00'::timestamptz),
                $2::interval
            ) gs
            LEFT JOIN (
                SELECT date_bin($2::interval, ingested_at, '1970-01-01 00:00:00+00'::timestamptz) AS bucket, COUNT(*)::bigint AS count
                FROM events
                WHERE ingested_at >= NOW() - $1::interval
                GROUP BY 1
            ) c ON c.bucket = gs
            ORDER BY gs
            "#,
        )
        .bind(&range_interval)
        .bind(&bucket_interval)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    // IP history
    async fn list_events_by_ip(&self, ip: &str, limit: u32) -> Result<Vec<AttackEvent>> {
        let events = sqlx::query_as::<_, AttackEvent>(
            concat!(r#"
            SELECT event_id, external_event_id, source, "#, event_time_sql!(), r#" AS event_timestamp, ingested_at,
                   victim_ip, vector, protocol, bps, pps, top_dst_ports_json, top_src_ports_json, confidence,
                   action, raw_details, outcome, outcome_reason, outcome_mitigation_ids, port_coverage, ban_admission_pop,
                   COALESCE(unban_kept_ids, '{}') AS kept_mitigation_ids
            FROM events WHERE prefixd_victim_inet(victim_ip) = ANY($1::inet[])
            ORDER BY ingested_at DESC LIMIT $2
            "#),
        )
        .bind(crate::domain::victim_lookup_keys(ip))
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(events)
    }

    async fn list_mitigations_by_ip(&self, ip: &str, limit: u32) -> Result<Vec<Mitigation>> {
        self.read_phase("list_mitigations_by_ip", async |db| {
            let rows = sqlx::query_as::<_, MitigationRow>(
                r#"
                SELECT mitigation_id, scope_hash, pop, customer_id, service_id, victim_ip, vector,
                       match_json, action_type, action_params_json, status,
                       created_at, updated_at, expires_at, withdrawn_at,
                       triggering_event_id, last_event_id, escalated_from_id, reason, rejection_reason,
                       acknowledged_at, acknowledged_by, signal_group_id, origin_mode,
                       unban_hold_requested_until, deferred_unban_operation_id, deferred_unban_event_id,
                       deferred_unban_source, deferred_unban_actor_type, deferred_unban_actor,
                       deferred_unban_reason, deferred_unban_at, policy_decision, upstreams
                FROM mitigations
                WHERE victim_ip = $1 OR prefixd_victim_inet(victim_ip) = ANY($3::inet[])
                ORDER BY created_at DESC LIMIT $2
                "#,
            )
            .bind(ip)
            .bind(limit as i64)
            .bind(crate::domain::victim_lookup_keys(ip))
            .fetch_all(&mut *db.bounded_read_connection().await?)
            .await?;
            rows.into_iter()
                .map(|row| {
                    Mitigation::from_row(row).map_err(|e| {
                        ROW_PARSE_ERRORS.with_label_values(&["mitigations"]).inc();
                        tracing::error!(error = %e, "failed to parse mitigation history row");
                        e
                    })
                })
                .collect()
        }).await
    }

    async fn has_more_mitigations_by_ip(&self, ip: &str, count: u32) -> Result<bool> {
        self.read_phase("has_more_mitigations_by_ip", async |db| {
            Ok(sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM mitigations
                 WHERE victim_ip = $1 OR prefixd_victim_inet(victim_ip) = ANY($3::inet[])
                 OFFSET $2)",
            )
            .bind(ip)
            .bind(count as i64)
            .bind(crate::domain::victim_lookup_keys(ip))
            .fetch_one(&mut *db.bounded_read_connection().await?)
            .await?)
        })
        .await
    }

    // Operator methods
    async fn get_operator_by_username(&self, username: &str) -> Result<Option<Operator>> {
        self.credential_read(async |conn| {
            sqlx::query_as::<_, OperatorRow>(
                r#"
            SELECT operator_id, username, password_hash, role, created_at, created_by, last_login_at
            FROM operators WHERE username = $1
            "#,
            )
            .bind(username)
            .fetch_optional(conn)
            .await
        })
        .await?
        .map(TryInto::try_into)
        .transpose()
    }

    async fn get_operator_by_id(&self, id: Uuid) -> Result<Option<Operator>> {
        self.credential_read(async |conn| {
            sqlx::query_as::<_, OperatorRow>(
                r#"
            SELECT operator_id, username, password_hash, role, created_at, created_by, last_login_at
            FROM operators WHERE operator_id = $1
            "#,
            )
            .bind(id)
            .fetch_optional(conn)
            .await
        })
        .await?
        .map(TryInto::try_into)
        .transpose()
    }

    async fn create_operator(
        &self,
        username: &str,
        password_hash: &str,
        role: OperatorRole,
        created_by: Option<&str>,
        writer: &AccessWriter,
    ) -> Result<Operator> {
        let mut tx = self.begin_startup_or_access_write().await?;
        let (_, actor) =
            Self::lock_access_writer(&mut tx, writer, &OperatorRole::Admin, None).await?;
        // Keeps the transaction usable, so an ended session is reported first.
        let row = sqlx::query_as::<_, OperatorRow>(
            r#"
            INSERT INTO operators (username, password_hash, role, created_by)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (username) DO NOTHING
            RETURNING operator_id, username, password_hash, role, created_at, created_by, last_login_at
            "#,
        )
        .bind(username)
        .bind(password_hash)
        .bind(role.to_string())
        .bind(created_by)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            Self::check_access_writer(&mut tx, writer).await?;
            return Err(PrefixdError::conflict(
                ConflictCause::ResourceExists,
                "username already exists",
            ));
        };
        let operator: Operator = row.try_into()?;
        let role = operator.role.to_string();
        let audit =
            AuditEntry::operator_created(&actor, operator.operator_id, &operator.username, &role);
        Self::insert_audit_on(&mut tx, &audit).await?;
        Self::check_access_writer(&mut tx, writer).await?;
        tx.commit().await?;
        Ok(operator)
    }

    async fn update_operator_last_login(&self, id: Uuid) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(1);
        self.advisory_write(deadline, async |conn| {
            sqlx::query("UPDATE operators SET last_login_at = NOW() WHERE operator_id = $1")
                .bind(id)
                .execute(conn)
                .await?;
            Ok(())
        })
        .await?;
        Ok(())
    }

    async fn update_operator_password(
        &self,
        id: Uuid,
        password_hash: &str,
        session: &ActingSession,
    ) -> Result<Option<String>> {
        let own = matches!(session, ActingSession::Local { operator_id, .. } if *operator_id == id);
        let required = if own {
            OperatorRole::Viewer
        } else {
            OperatorRole::Admin
        };
        let writer = AccessWriter::Session(session.clone());
        let mut tx = self.begin_startup_or_access_write().await?;
        let (exists, actor) =
            Self::lock_access_writer(&mut tx, &writer, &required, Some(id)).await?;
        if !exists {
            return Ok(None);
        }
        let username: String = sqlx::query_scalar(
            "UPDATE operators SET password_hash = $1 WHERE operator_id = $2 RETURNING username",
        )
        .bind(password_hash)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        let audit = AuditEntry::operator_password_changed(&actor, id, &username, own);
        Self::insert_audit_on(&mut tx, &audit).await?;
        Self::check_access_writer(&mut tx, &writer).await?;
        tx.commit().await?;
        Ok(Some(username))
    }

    async fn delete_operator(&self, id: Uuid, actor: &str) -> Result<bool> {
        // READ COMMITTED, so a row another delete removed while this statement
        // waited for its lock drops out of the result. The target may not be an
        // Admin. Locking it here too keeps every operator lock in ID order, so
        // two of these transactions cannot deadlock.
        let mut tx = self.begin_startup_or_access_write().await?;
        let locked: Vec<(Uuid, String, String)> = sqlx::query_as(
            "SELECT operator_id, username, role FROM operators \
             WHERE role = 'admin' OR operator_id = $1 ORDER BY operator_id FOR UPDATE",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        let Some((_, username, role)) = locked.iter().find(|(operator, _, _)| *operator == id)
        else {
            return Ok(false);
        };
        if locked.len() == 1 && locked[0].0 == id && locked[0].2.as_str() == "admin" {
            return Err(PrefixdError::conflict(
                ConflictCause::LastAdmin,
                "the last local admin cannot be deleted",
            ));
        }
        sqlx::query("DELETE FROM notification_preferences WHERE operator_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM operators WHERE operator_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let audit = AuditEntry::operator_deleted(actor, id, username, role);
        Self::insert_audit_on(&mut tx, &audit).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn list_operators(&self) -> Result<Vec<Operator>> {
        let rows = sqlx::query_as::<_, OperatorRow>(
            r#"
            SELECT operator_id, username, password_hash, role, created_at, created_by, last_login_at
            FROM operators ORDER BY created_at ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn create_oidc_login(&self, login: &NewOidcLogin) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO oidc_logins
                (state_hash, browser_hash, config_hash, nonce, pkce_verifier, expires_at)
            VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(secs => $6))
            "#,
        )
        .bind(&login.state_hash[..])
        .bind(&login.browser_hash[..])
        .bind(&login.config_hash[..])
        .bind(login.secrets.nonce.expose_secret())
        .bind(login.secrets.pkce_verifier.expose_secret())
        .bind(login.lifetime.as_secs_f64())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn claim_oidc_login(
        &self,
        state_hash: &Sha256Hash,
        browser_hash: &Sha256Hash,
        config_hash: &Sha256Hash,
    ) -> Result<Option<ClaimedOidcLogin>> {
        let row: Option<(String, String, i64)> = sqlx::query_as(
            r#"
            DELETE FROM oidc_logins
            WHERE state_hash = $1 AND browser_hash = $2 AND config_hash = $3
              AND expires_at > NOW()
            RETURNING nonce, pkce_verifier, start_order
            "#,
        )
        .bind(&state_hash[..])
        .bind(&browser_hash[..])
        .bind(&config_hash[..])
        .fetch_optional(&self.pool)
        .await?;
        Ok(
            row.map(|(nonce, pkce_verifier, start_order)| ClaimedOidcLogin {
                secrets: OidcLoginSecrets {
                    nonce: nonce.into(),
                    pkce_verifier: pkce_verifier.into(),
                },
                start_order,
            }),
        )
    }

    async fn create_oidc_grant(&self, grant: &NewOidcGrant<'_>) -> Result<Option<OidcGrant>> {
        let mut tx = self.begin_startup_or_access_write().await?;
        let inserted: Option<Uuid> = sqlx::query_scalar(
            r#"
            INSERT INTO oidc_identities (issuer, subject, display_name)
            VALUES ($1, $2, $3)
            ON CONFLICT (issuer, subject) DO NOTHING
            RETURNING identity_id
            "#,
        )
        .bind(grant.issuer)
        .bind(grant.subject)
        .bind(grant.display_name)
        .fetch_optional(&mut *tx)
        .await?;
        let (identity_id, audit) = if let Some(id) = inserted {
            (id, Some(AuditEntry::sso_account_activated(id, false)))
        } else {
            // A new statement sees a concurrent first sign-in that won the
            // insert. Lock before reading the old state: PostgreSQL rechecks
            // the cutoff after a wait, and only one callback can restore it.
            let updated: Option<(Uuid, bool)> = sqlx::query_as(
                r#"
                WITH locked AS (
                    SELECT identity_id, deleted_at IS NOT NULL AS restored
                    FROM oidc_identities
                    WHERE issuer = $1 AND subject = $2 AND sign_in_cutoff < $4
                    FOR UPDATE
                )
                UPDATE oidc_identities AS account
                SET display_name = $3, last_login_at = NOW(), deleted_at = NULL
                FROM locked
                WHERE account.identity_id = locked.identity_id
                RETURNING account.identity_id, locked.restored
                "#,
            )
            .bind(grant.issuer)
            .bind(grant.subject)
            .bind(grant.display_name)
            .bind(grant.start_order)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((id, restored)) = updated else {
                return Ok(None);
            };
            (
                id,
                restored.then(|| AuditEntry::sso_account_activated(id, true)),
            )
        };
        let grant_id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO oidc_grants (identity_id, role, config_hash, expires_at)
            VALUES ($1, $2, $3, NOW() + make_interval(secs => $4))
            RETURNING grant_id
            "#,
        )
        .bind(identity_id)
        .bind(grant.role.to_string())
        .bind(&grant.config_hash[..])
        .bind(grant.lifetime.as_secs_f64())
        .fetch_one(&mut *tx)
        .await?;
        let row = sqlx::query_as::<_, OidcGrantRow>(OIDC_GRANT)
            .bind(identity_id)
            .bind(grant_id)
            .bind(&grant.config_hash[..])
            .fetch_one(&mut *tx)
            .await?;
        let row = row.try_into()?;
        if let Some(audit) = audit {
            Self::insert_audit_on(&mut tx, &audit).await?;
        }
        tx.commit().await?;
        Ok(Some(row))
    }

    async fn get_oidc_grant(
        &self,
        identity_id: Uuid,
        grant_id: Uuid,
        config_hash: &Sha256Hash,
    ) -> Result<Option<OidcGrant>> {
        self.credential_read(async |conn| {
            sqlx::query_as::<_, OidcGrantRow>(OIDC_GRANT)
                .bind(identity_id)
                .bind(grant_id)
                .bind(&config_hash[..])
                .fetch_optional(conn)
                .await
        })
        .await?
        .map(TryInto::try_into)
        .transpose()
    }

    async fn delete_oidc_grant(&self, grant_id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM oidc_grants WHERE grant_id = $1")
            .bind(grant_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn list_sso_accounts(&self) -> Result<Vec<SsoAccount>> {
        let rows = sqlx::query_as::<_, SsoAccountRow>(
            r#"
            SELECT identity_id, issuer, subject, display_name, created_at, last_login_at, deleted_at
            FROM oidc_identities ORDER BY created_at, identity_id
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete_sso_account(&self, identity_id: Uuid, actor: &str) -> Result<bool> {
        let mut tx = self.begin_startup_or_access_write().await?;
        // Lock the account before deleting grants: a sign-in that holds the
        // lock commits first, and a later statement then sees its grant.
        let locked = sqlx::query(
            "SELECT 1 FROM oidc_identities WHERE identity_id = $1 AND deleted_at IS NULL FOR UPDATE",
        )
        .bind(identity_id)
        .fetch_optional(&mut *tx)
        .await?;
        if locked.is_none() {
            return Ok(false);
        }
        // Its own statement, after the lock. An UPDATE can call nextval before
        // it waits for the row, and a sign-in that started during the wait
        // would then be above the cutoff.
        let cutoff: i64 = sqlx::query_scalar("SELECT nextval('oidc_sign_in_order')")
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE oidc_identities SET deleted_at = NOW(), \
             sign_in_cutoff = GREATEST(sign_in_cutoff, $2) WHERE identity_id = $1",
        )
        .bind(identity_id)
        .bind(cutoff)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM oidc_grants WHERE identity_id = $1")
            .bind(identity_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM notification_preferences WHERE operator_id = $1")
            .bind(identity_id)
            .execute(&mut *tx)
            .await?;
        let audit = AuditEntry::sso_account_deleted(actor, identity_id);
        Self::insert_audit_on(&mut tx, &audit).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn delete_expired_oidc(&self) -> Result<()> {
        // SKIP LOCKED: cleanup never waits for a sign-in or account deletion.
        sqlx::query(
            r#"
            DELETE FROM oidc_logins WHERE state_hash IN (
                SELECT state_hash FROM oidc_logins WHERE expires_at <= NOW()
                FOR UPDATE SKIP LOCKED)
            "#,
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            r#"
            DELETE FROM oidc_grants WHERE grant_id IN (
                SELECT grant_id FROM oidc_grants WHERE expires_at <= NOW()
                FOR UPDATE SKIP LOCKED)
            "#,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn extend_session(
        &self,
        session_id: &str,
        idle: std::time::Duration,
        step: std::time::Duration,
        cap: Timestamp,
    ) -> Result<Option<i64>> {
        // An UPDATE never inserts: a session that logout, a sign-in or cleanup
        // deleted stays deleted, and one past its expiry is not revived. It
        // uses the database clock, as session cleanup does.
        let deadline = Instant::now() + crate::bgp::GUARDED_RPC_DEADLINE;
        let left = self
            .advisory_write(deadline, async |conn| {
                sqlx::query_scalar(
                    r#"
            WITH target AS (
                SELECT LEAST(NOW() + make_interval(secs => $2), $4) AS expiry_date
            )
            UPDATE tower_sessions.session s
            SET expiry_date = target.expiry_date
            FROM target
            WHERE s.id = $1
              AND s.expiry_date > NOW()
              AND s.expiry_date < target.expiry_date - make_interval(secs => $3)
            RETURNING FLOOR(EXTRACT(EPOCH FROM s.expiry_date - NOW()))::BIGINT
            "#,
                )
                .bind(session_id)
                .bind(idle.as_secs_f64())
                .bind(step.as_secs_f64())
                .bind(cap.to_sqlx())
                .fetch_optional(conn)
                .await
            })
            .await?;
        Ok(left.flatten())
    }

    async fn create_api_token(
        &self,
        token: &ApiToken,
        token_hash: &[u8; 32],
        audit: &AuditEntry,
        writer: &AccessWriter,
    ) -> Result<()> {
        let mut tx = self.begin_startup_or_access_write().await?;
        Self::lock_access_writer(&mut tx, writer, &OperatorRole::Admin, None).await?;
        Self::insert_api_token_on(&mut tx, token, token_hash, audit, writer).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn rotate_api_token(
        &self,
        original: &str,
        request: crate::auth::token::RotateToken,
        token_hash: &[u8; 32],
        session: ActingSession,
    ) -> Result<ApiToken> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut tx = self.write_transaction(3000, 4000).await?;
            let writer = AccessWriter::Session(session);
            let (_, actor) =
                Self::lock_access_writer(&mut tx, &writer, &OperatorRole::Admin, None).await?;
            // READ COMMITTED follows a revoke that won the row lock.
            let row = sqlx::query_as::<_, ApiTokenRow>(concat!(
                "SELECT ",
                api_token_columns!(),
                " FROM api_tokens WHERE name = $1 FOR UPDATE"
            ))
            .bind(original)
            .fetch_optional(&mut *tx)
            .await?;
            Self::check_access_writer(&mut tx, &writer).await?;
            let original = row.ok_or_else(|| PrefixdError::NotFound("token not found".into()))?;
            let (token, audit) =
                crate::auth::token::replacement(&original.try_into()?, request, actor)?;
            Self::insert_api_token_on(&mut tx, &token, token_hash, &audit, &writer).await?;
            tx.commit().await?;
            Ok(token)
        })
        .await
        .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
    }

    async fn session_data(&self, id: &str) -> Result<Option<Vec<u8>>> {
        self.credential_read(async |conn| {
            sqlx::query_scalar(
                "SELECT data FROM tower_sessions.session WHERE id = $1 AND expiry_date > $2",
            )
            .bind(id)
            .bind(tower_sessions::cookie::time::OffsetDateTime::now_utc())
            .fetch_optional(conn)
            .await
        })
        .await
    }

    async fn get_api_token_by_hash(&self, token_hash: &[u8; 32]) -> Result<Option<ApiToken>> {
        self.credential_read(async |conn| {
            sqlx::query_as::<_, ApiTokenRow>(concat!(
                "SELECT ",
                api_token_columns!(),
                " FROM api_tokens WHERE token_hash = $1"
            ))
            .bind(&token_hash[..])
            .fetch_optional(conn)
            .await
        })
        .await?
        .map(TryInto::try_into)
        .transpose()
    }

    async fn list_api_tokens(&self, created_by: Option<&str>) -> Result<Vec<ApiToken>> {
        let rows = sqlx::query_as::<_, ApiTokenRow>(concat!(
            "SELECT ",
            api_token_columns!(),
            " FROM api_tokens
             WHERE $1::text IS NULL OR created_by = $1
             ORDER BY created_at ASC, name ASC"
        ))
        .bind(created_by)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn api_token_expiry_counts(
        &self,
        pop: &str,
        now: Timestamp,
    ) -> Result<super::TokenExpiryCounts> {
        use super::TokenExpiryCounts;
        self.read_phase("api_token_expiry_counts", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            // Bind UTC instants, not calendar-day intervals in the server's time zone.
            let rows: Vec<(String, i64, i64, i64)> = sqlx::query_as(
                r#"SELECT scope,
                          count(*) FILTER (WHERE expires_at > $2),
                          count(*) FILTER (WHERE expires_at <= $2 AND last_used_at >= $3),
                          count(*) FILTER (WHERE expires_at <= $2 AND
                                           (last_used_at IS NULL OR last_used_at < $3))
                   FROM api_tokens
                   WHERE revoked_at IS NULL AND (pop IS NULL OR pop = $1)
                     AND expires_at BETWEEN $3 AND $4
                   GROUP BY scope"#,
            )
            .bind(pop)
            .bind(now.to_sqlx())
            .bind((now - TokenExpiryCounts::WINDOW).to_sqlx())
            .bind((now + TokenExpiryCounts::WINDOW).to_sqlx())
            .fetch_all(&mut *connection)
            .await?;
            let mut counts = TokenExpiryCounts::default();
            for (scope, soon, recent, other) in rows {
                let i = TokenExpiryCounts::SCOPES
                    .iter()
                    .position(|s| s.as_str() == scope)
                    .ok_or_else(|| PrefixdError::Internal("invalid API token scope".into()))?;
                counts.soon[i] = soon;
                counts.expired_recent_use[i] = recent;
                counts.expired_other[i] = other;
            }
            Ok(counts)
        })
        .await
    }

    async fn revoke_api_token(
        &self,
        name: &str,
        revoked_by: &str,
        now: Timestamp,
        audit: &AuditEntry,
    ) -> Result<Option<ApiToken>> {
        let mut tx = self.begin_startup_or_access_write().await?;
        let revoked = sqlx::query_as::<_, ApiTokenRow>(concat!(
            "UPDATE api_tokens SET revoked_at = $2, revoked_by = $3
             WHERE name = $1 AND revoked_at IS NULL
             RETURNING ",
            api_token_columns!()
        ))
        .bind(name)
        .bind(now.to_sqlx())
        .bind(revoked_by)
        .fetch_optional(&mut *tx)
        .await?;
        let row = match revoked {
            Some(row) => {
                Self::insert_audit_on(&mut tx, audit).await?;
                Some(row)
            }
            None => {
                sqlx::query_as::<_, ApiTokenRow>(concat!(
                    "SELECT ",
                    api_token_columns!(),
                    " FROM api_tokens WHERE name = $1"
                ))
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?
            }
        };
        tx.commit().await?;
        row.map(TryInto::try_into).transpose()
    }

    async fn touch_api_token(
        &self,
        token_id: Uuid,
        now: Timestamp,
        stale_before: Timestamp,
    ) -> Result<()> {
        // Advisory: skipped when no spare connection exists, and the next due
        // request stamps.
        let deadline = Instant::now() + Duration::from_secs(1);
        // SKIP LOCKED avoids a row wait, not a table lock or a slow UPDATE.
        self.advisory_write(deadline, async |conn| {
            sqlx::query(
                "UPDATE api_tokens SET last_used_at = $2
             WHERE token_id = (
                 SELECT token_id FROM api_tokens
                 WHERE token_id = $1 AND revoked_at IS NULL
                   AND (last_used_at IS NULL OR last_used_at <= $3)
                 FOR UPDATE SKIP LOCKED
             )",
            )
            .bind(token_id)
            .bind(now.to_sqlx())
            .bind(stale_before.to_sqlx())
            .execute(conn)
            .await?;
            Ok(())
        })
        .await?;
        Ok(())
    }

    async fn get_notification_preferences(
        &self,
        operator_id: Uuid,
    ) -> Result<Option<NotificationPreferences>> {
        let row = sqlx::query_as::<_, NotifPrefRow>(
            "SELECT muted_events, quiet_hours_start, quiet_hours_end FROM notification_preferences WHERE operator_id = $1",
        )
        .bind(operator_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| NotificationPreferences {
            muted_events: r.muted_events,
            quiet_hours_start: r.quiet_hours_start,
            quiet_hours_end: r.quiet_hours_end,
        }))
    }

    async fn upsert_notification_preferences(
        &self,
        operator_id: Uuid,
        prefs: &NotificationPreferences,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO notification_preferences (operator_id, muted_events, quiet_hours_start, quiet_hours_end, updated_at)
            VALUES ($1, $2, $3, $4, NOW())
            ON CONFLICT (operator_id) DO UPDATE SET
                muted_events = EXCLUDED.muted_events,
                quiet_hours_start = EXCLUDED.quiet_hours_start,
                quiet_hours_end = EXCLUDED.quiet_hours_end,
                updated_at = NOW()
            "#,
        )
        .bind(operator_id)
        .bind(&prefs.muted_events)
        .bind(prefs.quiet_hours_start)
        .bind(prefs.quiet_hours_end)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ── Signal groups ──────────────────────────────────────────────────

    async fn insert_signal_group(
        &self,
        group: &SignalGroup,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<SignalGroup> {
        let (tx, current, expired) = self
            .prepare_write(
                "insert_signal_group",
                false,
                "signal group admission timed out",
                async |db| {
                    let mut tx = db.write_transaction(3000, 4000).await?;
                    // The partial index arbitrates an absent key. If we lose the insert,
                    // READ COMMITTED gives the next lookup a fresh view of the winner.
                    loop {
                        // Evaluate the deadline after the row lock, on the sweep's clock.
                        let existing = sqlx::query_as::<_, LockedSignalGroup>(
                            "SELECT locked.*, window_expires_at <= clock_timestamp() AS due
                         FROM (SELECT * FROM signal_groups
                               WHERE victim_ip = $1 AND vector = $2 AND status = 'open'
                               FOR UPDATE) locked",
                        )
                        .bind(&group.victim_ip)
                        .bind(&group.vector)
                        .fetch_optional(&mut *tx)
                        .await?;

                        let expired = if let Some(locked) = existing {
                            let stored = SignalGroup::try_from(locked.group)?;
                            if !locked.due {
                                return Ok((tx, stored, None));
                            }
                            sqlx::query(
                                "UPDATE signal_groups SET status = 'expired' WHERE group_id = $1",
                            )
                            .bind(stored.group_id)
                            .execute(&mut *tx)
                            .await?;
                            Some(stored)
                        } else {
                            None
                        };

                        // Preserve the configured duration, not the controller's clock offset.
                        let inserted = sqlx::query_as::<_, SignalGroupRow>(
                            "INSERT INTO signal_groups
                         (group_id, victim_ip, vector, created_at, window_expires_at,
                          derived_confidence, source_count, status, corroboration_met,
                          primary_dimensions, playbook_name)
                         VALUES ($1, $2, $3, statement_timestamp(),
                                 statement_timestamp() + ($5::timestamptz - $4::timestamptz),
                                 $6, $7, $8, $9, $10, $11)
                         ON CONFLICT (victim_ip, vector) WHERE status = 'open' DO NOTHING
                         RETURNING *",
                        )
                        .bind(group.group_id)
                        .bind(&group.victim_ip)
                        .bind(&group.vector)
                        .bind(group.created_at.to_sqlx())
                        .bind(group.window_expires_at.to_sqlx())
                        .bind(group.derived_confidence)
                        .bind(group.source_count)
                        .bind(group.status.as_str())
                        .bind(group.corroboration_met)
                        .bind(serde_json::to_value(&group.primary_dimensions)?)
                        .bind(group.playbook_name.as_deref())
                        .fetch_optional(&mut *tx)
                        .await?;
                        if let Some(row) = inserted {
                            return Ok((tx, SignalGroup::try_from(row)?, expired));
                        }
                    }
                },
            )
            .await?;
        self.commit_prepared(
            "insert_signal_group",
            CommitContext::SignalGroup(current.group_id),
            tx,
            fence,
        )
        .await?;
        if let Some(group) = expired {
            super::record_group_timeout(&group);
        }
        Ok(current)
    }

    async fn update_signal_group(
        &self,
        group: &SignalGroup,
        refresh: crate::db::GroupRefresh,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        self.save_signal_group(group, refresh, None, &[], false, fence)
            .await
    }

    async fn corroborate_signal_group(
        &self,
        group: &SignalGroup,
        half_life: u32,
        fingerprint: &[u8; 32],
        gates: &[AutomationGate<'_>],
        whole_group: bool,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        self.save_signal_group(
            group,
            super::GroupRefresh::Members(half_life),
            Some(fingerprint),
            gates,
            whole_group,
            fence,
        )
        .await
    }

    async fn get_signal_group(&self, group_id: Uuid) -> Result<Option<SignalGroup>> {
        self.read_phase("get_signal_group", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let row = sqlx::query_as::<_, SignalGroupRow>(
                r#"
                SELECT group_id, victim_ip, vector, created_at, window_expires_at,
                       derived_confidence, source_count, status, corroboration_met,
                       primary_dimensions, playbook_name, pass_stamp
                FROM signal_groups WHERE group_id = $1
                "#,
            )
            .bind(group_id)
            .fetch_optional(&mut *connection)
            .await?;
            row.map(TryInto::try_into).transpose()
        })
        .await
    }

    async fn find_open_group(&self, victim_ip: &str, vector: &str) -> Result<Option<SignalGroup>> {
        self.read_phase("find_open_group", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let row = sqlx::query_as::<_, SignalGroupRow>(
                r#"
            SELECT group_id, victim_ip, vector, created_at, window_expires_at,
                   derived_confidence, source_count, status, corroboration_met,
                   primary_dimensions, playbook_name, pass_stamp
            FROM signal_groups
            WHERE victim_ip = $1 AND vector = $2 AND status = 'open'
              AND window_expires_at > NOW()
            LIMIT 1
            "#,
            )
            .bind(victim_ip)
            .bind(vector)
            .fetch_optional(&mut *connection)
            .await?;
            row.map(TryInto::try_into).transpose()
        })
        .await
    }

    async fn add_event_to_group(
        &self,
        group_id: Uuid,
        event_id: Uuid,
        source_weight: f32,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<bool> {
        let (tx, inserted) = self
            .prepare_write(
                "add_event_to_group",
                false,
                "signal group membership update timed out",
                async |db| {
                    let mut tx = db.write_transaction(3000, 4000).await?;
                    let result = sqlx::query(
                        r#"
                        INSERT INTO signal_group_events (group_id, event_id, source_weight, is_corroborating)
                        VALUES ($1, $2, $3, false)
                        ON CONFLICT (group_id, event_id) DO NOTHING
                        "#,
                    )
                    .bind(group_id)
                    .bind(event_id)
                    .bind(source_weight)
                    .execute(&mut *tx)
                    .await?;
                    Ok((tx, result.rows_affected() > 0))
                },
            )
            .await?;
        self.commit_prepared(
            "add_event_to_group",
            CommitContext::SignalGroup(group_id),
            tx,
            fence,
        )
        .await?;
        Ok(inserted)
    }

    async fn list_signal_group_events(&self, group_id: Uuid) -> Result<Vec<SignalGroupEvent>> {
        // For primary rows, source/confidence/ingested_at come from the events table.
        // For corroborator rows (is_corroborating=true), event_id is the corroborator's
        // signal_id and the denormalized columns on signal_group_events provide the data.
        self.read_phase("list_signal_group_events", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            Self::group_members(&mut connection, group_id).await
        })
        .await
    }

    async fn list_signal_groups(
        &self,
        filter: &SignalGroupFilter,
        params: &ListParams,
    ) -> Result<Vec<SignalGroup>> {
        let status_str = filter.status.map(|s| s.as_str().to_string());
        let rows = sqlx::query_as::<_, SignalGroupRow>(
            r#"
            SELECT group_id, victim_ip, vector, created_at, window_expires_at,
                   derived_confidence, source_count, status, corroboration_met,
                   primary_dimensions, playbook_name, pass_stamp
            FROM signal_groups
            WHERE ($1::text IS NULL OR status = $1)
              AND ($2::text IS NULL OR vector = $2)
              AND ($3::timestamptz IS NULL OR created_at >= $3)
              AND ($4::timestamptz IS NULL OR created_at < $4)
              AND ($5::timestamptz IS NULL OR (created_at, group_id) < ($5, $7))
            ORDER BY created_at DESC, group_id DESC
            LIMIT $6
            "#,
        )
        .bind(status_str.as_deref()) // $1
        .bind(filter.vector.as_deref()) // $2
        .bind(filter.start.map(ToSqlx::to_sqlx)) // $3
        .bind(filter.end.map(ToSqlx::to_sqlx)) // $4
        .bind(params.cursor.map(|c| c.timestamp.to_sqlx())) // $5
        .bind(params.limit as i64) // $6
        .bind(params.cursor.map(|c| c.id)) // $7
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn count_open_groups(&self) -> Result<u32> {
        let row: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM signal_groups WHERE status = 'open'")
                .fetch_one(&self.pool)
                .await?;
        Ok(row.0 as u32)
    }

    async fn expire_signal_groups(&self) -> Result<()> {
        const OP: &str = "expire_signal_groups";
        let (tx, expired) = self
            .prepare_write(OP, false, "signal expiry timed out", async |db| {
                let mut tx = db.write_transaction(3000, 4000).await?;
                let expired = sqlx::query_as::<_, SignalGroupRow>(
                    "UPDATE signal_groups SET status = 'expired'
                     WHERE status = 'open' AND window_expires_at <= statement_timestamp()
                       AND group_id IN (
                           SELECT group_id FROM signal_groups
                           WHERE status = 'open' AND window_expires_at <= statement_timestamp()
                           ORDER BY window_expires_at, group_id LIMIT $1
                       )
                     RETURNING *",
                )
                .bind(EXPIRY_BATCH)
                .fetch_all(&mut *tx)
                .await?
                .into_iter()
                .map(SignalGroup::try_from)
                .collect::<Result<Vec<_>>>()?;
                Ok((tx, expired))
            })
            .await?;
        self.commit_prepared(
            OP,
            CommitContext::Batch {
                count: expired.len(),
            },
            tx,
            None,
        )
        .await?;
        if expired.len() == EXPIRY_BATCH as usize {
            tracing::info!(expired = expired.len(), "full signal group expiry batch");
        }
        for group in expired {
            super::record_group_timeout(&group);
        }
        Ok(())
    }

    async fn list_open_signal_groups(&self) -> Result<Vec<SignalGroup>> {
        self.read_phase("list_open_signal_groups", async |db| {
            let rows: Vec<SignalGroupRow> = sqlx::query_as(
                r#"
            SELECT group_id, victim_ip, vector, created_at, window_expires_at,
                   derived_confidence, source_count, status, corroboration_met,
                   primary_dimensions, playbook_name, pass_stamp
            FROM signal_groups
            WHERE status = 'open'
            "#,
            )
            .fetch_all(&mut *db.bounded_read_connection().await?)
            .await?;
            rows.into_iter().map(TryInto::try_into).collect()
        })
        .await
    }

    async fn find_open_groups_by_dimensions(
        &self,
        vector: &Option<String>,
        dims: &EventDimensions,
    ) -> Result<Vec<SignalGroup>> {
        let rows: Vec<SignalGroupRow> = sqlx::query_as(
            r#"
            SELECT group_id, victim_ip, vector, created_at, window_expires_at,
                   derived_confidence, source_count, status, corroboration_met,
                   primary_dimensions, playbook_name, pass_stamp
            FROM signal_groups
            WHERE status = 'open'
              AND window_expires_at > statement_timestamp()
              AND ($1::text IS NULL OR vector = $1)
            "#,
        )
        .bind(vector.as_deref())
        .fetch_all(&self.pool)
        .await?;

        // Corrupt SQL-selected candidates fail before dimension matching; never invent dimensions.
        let groups: Vec<SignalGroup> = rows
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<_>>()?;
        Ok(groups
            .into_iter()
            .filter(|g| g.primary_dimensions.matches_probe(dims))
            .collect())
    }

    async fn find_mitigation_id_by_signal_group(
        &self,
        signal_group_id: Uuid,
    ) -> Result<Option<Uuid>> {
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT mitigation_id FROM mitigations WHERE signal_group_id = $1 LIMIT 1",
        )
        .bind(signal_group_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.0))
    }

    // Corroborating signals (ADR 021)

    async fn add_corroborator_event_to_group(
        &self,
        group_id: Uuid,
        signal: &CorroboratingSignal,
    ) -> Result<bool> {
        let result = sqlx::query(
            r#"
            INSERT INTO signal_group_events (
                group_id, event_id, source_weight, is_corroborating,
                corroborator_signal_id, corroborator_source, corroborator_confidence,
                corroborator_ingested_at
            )
            VALUES ($1, $2, $3, true, $2, $4, $5, $6)
            ON CONFLICT (group_id, event_id) DO NOTHING
            "#,
        )
        .bind(group_id)
        .bind(signal.signal_id)
        .bind(signal.weight)
        .bind(&signal.source)
        .bind(signal.confidence)
        .bind(signal.ingested_at.to_sqlx())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn attach_corroborators_to_group(
        &self,
        group_id: Uuid,
        signals: &[CorroboratingSignal],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<Vec<String>> {
        let ids: Vec<Uuid> = signals.iter().map(|s| s.signal_id).collect();
        let weights: Vec<f32> = signals.iter().map(|s| s.weight).collect();
        let sources: Vec<&str> = signals.iter().map(|s| s.source.as_str()).collect();
        let confidences: Vec<Option<f32>> = signals.iter().map(|s| s.confidence).collect();
        let ingested: Vec<_> = signals.iter().map(|s| s.ingested_at.to_sqlx()).collect();
        let (tx, attached) = self
            .prepare_write(
                "attach_corroborators_to_group",
                false,
                "corroborator attachment timed out",
                async |db| {
                    let mut tx = db.write_transaction(3000, 4000).await?;
                    // Both statements lock in signal order, so two controllers
                    // that attach the same signals cannot deadlock.
                    let attached: Vec<String> = sqlx::query_scalar(
                        r#"
                        INSERT INTO signal_group_events (
                            group_id, event_id, source_weight, is_corroborating,
                            corroborator_signal_id, corroborator_source, corroborator_confidence,
                            corroborator_ingested_at
                        )
                        SELECT $1, s.id, s.weight, true, s.id, s.source, s.confidence, s.ingested_at
                        FROM UNNEST($2::uuid[], $3::real[], $4::text[], $5::real[], $6::timestamptz[])
                            AS s(id, weight, source, confidence, ingested_at)
                        ORDER BY s.id
                        ON CONFLICT (group_id, event_id) DO NOTHING
                        RETURNING corroborator_source
                        "#,
                    )
                    .bind(group_id)
                    .bind(&ids)
                    .bind(&weights)
                    .bind(&sources)
                    .bind(&confidences)
                    .bind(&ingested)
                    .fetch_all(&mut *tx)
                    .await?;
                    // Also when the membership exists, so a retry repairs a
                    // back-reference that an earlier version left out.
                    sqlx::query(
                        r#"
                        WITH locked AS (
                            SELECT signal_id FROM corroborating_signals
                            WHERE signal_id = ANY($1) AND NOT ($2 = ANY(attached_group_ids))
                            ORDER BY signal_id FOR UPDATE
                        )
                        UPDATE corroborating_signals cs
                        SET attached_group_ids = array_append(cs.attached_group_ids, $2)
                        FROM locked WHERE cs.signal_id = locked.signal_id
                        "#,
                    )
                    .bind(&ids)
                    .bind(group_id)
                    .execute(&mut *tx)
                    .await?;
                    Ok((tx, attached))
                },
            )
            .await?;
        self.commit_prepared(
            "attach_corroborators_to_group",
            CommitContext::SignalGroup(group_id),
            tx,
            fence,
        )
        .await?;
        Ok(attached)
    }

    async fn group_has_primary_event(&self, group_id: Uuid) -> Result<bool> {
        let row: (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM signal_group_events
                WHERE group_id = $1 AND is_corroborating = false
            )
            "#,
        )
        .bind(group_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.0)
    }

    async fn insert_corroborating_signal(&self, signal: &CorroboratingSignal) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO corroborating_signals (
                signal_id, source, vector, customer_id, pop, service_id, interface,
                confidence, weight, ingested_at, expires_at, raw_details, attached_group_ids
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            "#,
        )
        .bind(signal.signal_id)
        .bind(&signal.source)
        .bind(signal.vector.as_deref())
        .bind(signal.customer_id.as_deref())
        .bind(signal.pop.as_deref())
        .bind(signal.service_id.as_deref())
        .bind(signal.interface.as_deref())
        .bind(signal.confidence)
        .bind(signal.weight)
        .bind(signal.ingested_at.to_sqlx())
        .bind(signal.expires_at.to_sqlx())
        .bind(signal.raw_details.clone())
        .bind(&signal.attached_group_ids)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn find_matching_corroborators(
        &self,
        vector: &str,
        dims: &EventDimensions,
        now: jiff::Timestamp,
    ) -> Result<Vec<CorroboratingSignal>> {
        // Pull all unexpired, unattached-to-this-group candidates matching the
        // vector filter (or with no vector filter), then apply the dimension
        // OR-match in Rust to keep the SQL predicate tractable.
        let customers: Vec<String> = dims.customer_ids.iter().cloned().collect();
        let pops: Vec<String> = dims.pops.iter().cloned().collect();
        let services: Vec<String> = dims.service_ids.iter().cloned().collect();
        let interfaces: Vec<String> = dims.interfaces.iter().cloned().collect();

        self.read_phase("find_matching_corroborators", async |db| {
            let mut connection = db.bounded_read_connection().await?;
            let rows: Vec<CorroboratingSignalRow> = sqlx::query_as(
                r#"
                SELECT signal_id, source, vector, customer_id, pop, service_id, interface,
                       confidence, weight, ingested_at, expires_at, raw_details, attached_group_ids
                FROM corroborating_signals
                WHERE expires_at > $1
                  AND (vector IS NULL OR vector = $2)
                  AND (
                       (customer_id IS NOT NULL AND customer_id = ANY($3))
                    OR (pop IS NOT NULL AND pop = ANY($4))
                    OR (service_id IS NOT NULL AND service_id = ANY($5))
                    OR (interface IS NOT NULL AND interface = ANY($6))
                  )
                "#,
            )
            .bind(now.to_sqlx())
            .bind(vector)
            .bind(&customers)
            .bind(&pops)
            .bind(&services)
            .bind(&interfaces)
            .fetch_all(&mut *connection)
            .await?;
            Ok(rows.into_iter().map(Into::into).collect())
        })
        .await
    }

    async fn delete_expired_corroborating_signals(
        &self,
        now: jiff::Timestamp,
    ) -> Result<crate::db::traits::CorroboratorSweepStats> {
        // Commit both deletes together. If the attached sweep stalls, the
        // next pass can still count every unattached miss by source.
        // Choose the oldest rows across both classes before filtering. The
        // second delete takes the remaining slots from the same ordering.
        const OP: &str = "delete_expired_corroborating_signals";
        let (tx, unattached_rows, attached, count) = self
            .prepare_write(OP, false, "cache sweep timed out", async |db| {
                let mut tx = db.write_transaction(3000, 4000).await?;
                let unattached_rows: Vec<(String, i64)> = sqlx::query_as(
                    r#"
            WITH deleted AS (
                DELETE FROM corroborating_signals
                WHERE expires_at <= $1
                  AND cardinality(attached_group_ids) = 0
                  AND signal_id IN (
                      SELECT signal_id FROM corroborating_signals
                      WHERE expires_at <= $1 ORDER BY expires_at, signal_id LIMIT $2
                  )
                RETURNING source
            )
            SELECT source, COUNT(*)::BIGINT AS n FROM deleted GROUP BY source
            "#,
                )
                .bind(now.to_sqlx())
                .bind(EXPIRY_BATCH)
                .fetch_all(&mut *tx)
                .await?;
                let misses = unattached_rows.iter().map(|(_, n)| n).sum::<i64>();
                let remaining = EXPIRY_BATCH - misses;
                let attached = if remaining == 0 {
                    0
                } else {
                    sqlx::query(
                        "DELETE FROM corroborating_signals
                         WHERE expires_at <= $1 AND cardinality(attached_group_ids) > 0
                           AND signal_id IN (
                               SELECT signal_id FROM corroborating_signals
                               WHERE expires_at <= $1 ORDER BY expires_at, signal_id LIMIT $2
                           )",
                    )
                    .bind(now.to_sqlx())
                    .bind(remaining)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected()
                };
                let count = misses as usize + attached as usize;
                Ok((tx, unattached_rows, attached, count))
            })
            .await?;
        self.commit_prepared(OP, CommitContext::Batch { count }, tx, None)
            .await?;
        let unattached_expired = unattached_rows
            .into_iter()
            .map(|(source, n)| (source, n.max(0) as u64))
            .collect();
        Ok(crate::db::traits::CorroboratorSweepStats {
            unattached_expired,
            attached_expired: attached,
        })
    }

    async fn count_cached_corroborators(&self, now: jiff::Timestamp) -> Result<u64> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM corroborating_signals WHERE expires_at > $1 AND cardinality(attached_group_ids) = 0",
        )
        .bind(now.to_sqlx())
        .fetch_one(&self.pool)
        .await?;
        Ok(row.0.max(0) as u64)
    }

    async fn list_cached_corroborators(
        &self,
        now: jiff::Timestamp,
        limit: i64,
        source: Option<&str>,
    ) -> Result<Vec<CorroboratingSignal>> {
        let rows: Vec<CorroboratingSignalRow> = sqlx::query_as(
            r#"
            SELECT signal_id, source, vector, customer_id, pop, service_id, interface,
                   confidence, weight, ingested_at, expires_at, raw_details, attached_group_ids
            FROM corroborating_signals
            WHERE expires_at > $1
              AND cardinality(attached_group_ids) = 0
              AND ($3::text IS NULL OR source = $3)
            ORDER BY ingested_at DESC
            LIMIT $2
            "#,
        )
        .bind(now.to_sqlx())
        .bind(limit.max(0))
        .bind(source)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn count_cached_corroborators_by_source(
        &self,
        now: Timestamp,
    ) -> Result<Vec<(String, u64)>> {
        self.read_phase("count_cached_corroborators_by_source", async |db| {
            let rows: Vec<(String, i64)> = sqlx::query_as(
                r#"
            SELECT source, COUNT(*)::BIGINT AS n
            FROM corroborating_signals
            WHERE expires_at > $1
              AND cardinality(attached_group_ids) = 0
            GROUP BY source
            "#,
            )
            .bind(now.to_sqlx())
            .fetch_all(&mut *db.bounded_read_connection().await?)
            .await?;
            Ok(rows
                .into_iter()
                .map(|(source, n)| (source, n.max(0) as u64))
                .collect())
        })
        .await
    }

    async fn corroborator_source_activity(
        &self,
        since: Timestamp,
    ) -> Result<Vec<crate::db::traits::CorroboratorSourceActivity>> {
        // Union the live cache (`corroborating_signals`) with attached
        // corroborator rows on signal groups (`signal_group_events WHERE
        // is_corroborating`). A signal that both attached *and* remains in
        // the cache for late fan-out is counted once per table; the
        // dashboard treats this as "activity volume" rather than "distinct
        // signals", which is accurate enough for a health indicator.
        let rows: Vec<(String, Option<jiff_sqlx::Timestamp>, i64)> = sqlx::query_as(
            r#"
            SELECT source,
                   MAX(ingested_at) AS last_seen,
                   COUNT(*)         AS n
            FROM (
                SELECT source, ingested_at
                FROM corroborating_signals
                WHERE ingested_at >= $1
                UNION ALL
                SELECT corroborator_source        AS source,
                       corroborator_ingested_at  AS ingested_at
                FROM signal_group_events
                WHERE is_corroborating = true
                  AND corroborator_source IS NOT NULL
                  AND corroborator_ingested_at IS NOT NULL
                  AND corroborator_ingested_at >= $1
            ) AS combined
            GROUP BY source
            "#,
        )
        .bind(since.to_sqlx())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(source, last_seen, n)| crate::db::traits::CorroboratorSourceActivity {
                    source,
                    last_seen: last_seen.map(jiff_sqlx::Timestamp::to_jiff),
                    count: n.max(0) as u64,
                },
            )
            .collect())
    }
}

#[derive(Debug, FromRow)]
struct CorroboratingSignalRow {
    signal_id: Uuid,
    source: String,
    vector: Option<String>,
    customer_id: Option<String>,
    pop: Option<String>,
    service_id: Option<String>,
    interface: Option<String>,
    confidence: Option<f32>,
    weight: f32,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    ingested_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    expires_at: Timestamp,
    raw_details: Option<serde_json::Value>,
    attached_group_ids: Vec<Uuid>,
}

impl From<CorroboratingSignalRow> for CorroboratingSignal {
    fn from(row: CorroboratingSignalRow) -> Self {
        Self {
            signal_id: row.signal_id,
            source: row.source,
            vector: row.vector,
            customer_id: row.customer_id,
            pop: row.pop,
            service_id: row.service_id,
            interface: row.interface,
            confidence: row.confidence,
            weight: row.weight,
            ingested_at: row.ingested_at,
            expires_at: row.expires_at,
            raw_details: row.raw_details,
            attached_group_ids: row.attached_group_ids,
        }
    }
}

// ── Signal group row types ─────────────────────────────────────────────

#[derive(Debug, FromRow)]
struct SignalGroupRow {
    group_id: Uuid,
    victim_ip: String,
    vector: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    window_expires_at: Timestamp,
    derived_confidence: f32,
    source_count: i32,
    status: String,
    corroboration_met: bool,
    pass_stamp: Option<Vec<u8>>,
    primary_dimensions: serde_json::Value,
    playbook_name: Option<String>,
}

#[derive(FromRow)]
struct LockedSignalGroup {
    #[sqlx(flatten)]
    group: SignalGroupRow,
    due: bool,
}

impl TryFrom<SignalGroupRow> for SignalGroup {
    type Error = PrefixdError;

    fn try_from(row: SignalGroupRow) -> Result<Self> {
        Ok(Self {
            group_id: row.group_id,
            victim_ip: row.victim_ip,
            vector: row.vector,
            created_at: row.created_at,
            window_expires_at: row.window_expires_at,
            derived_confidence: row.derived_confidence,
            source_count: row.source_count,
            status: row
                .status
                .parse()
                .map_err(|_| PrefixdError::Internal("invalid stored signal-group status".into()))?,
            corroboration_met: row.corroboration_met,
            pass_stamp: row.pass_stamp,
            primary_dimensions: serde_json::from_value(row.primary_dimensions)?,
            playbook_name: row.playbook_name,
        })
    }
}

#[derive(Debug, FromRow)]
struct SignalGroupEventRow {
    group_id: Uuid,
    event_id: Uuid,
    source_weight: f32,
    is_corroborating: bool,
    source: Option<String>,
    confidence: Option<f32>,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    ingested_at: Option<Timestamp>,
}

impl From<SignalGroupEventRow> for SignalGroupEvent {
    fn from(row: SignalGroupEventRow) -> Self {
        Self {
            group_id: row.group_id,
            event_id: row.event_id,
            source_weight: row.source_weight,
            is_corroborating: row.is_corroborating,
            source: row.source,
            confidence: row.confidence,
            ingested_at: row.ingested_at,
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
struct NotifPrefRow {
    muted_events: Vec<String>,
    quiet_hours_start: Option<i16>,
    quiet_hours_end: Option<i16>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct SafelistEntry {
    pub prefix: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub added_at: jiff::Timestamp,
    pub added_by: String,
    pub reason: Option<String>,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub expires_at: Option<jiff::Timestamp>,
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct PopInfo {
    pub pop: String,
    pub active_mitigations: u32,
    pub total_mitigations: u32,
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct GlobalStats {
    pub total_active: u32,
    pub total_mitigations: u32,
    pub total_events: u32,
    pub pops: Vec<PopStats>,
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct PopStats {
    pub pop: String,
    pub active: u32,
    pub total: u32,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct TimeseriesBucket {
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub bucket: Timestamp,
    pub count: i64,
}

#[derive(Debug, FromRow)]
struct OperatorRow {
    operator_id: Uuid,
    username: String,
    #[sqlx(try_from = "String")]
    password_hash: crate::domain::SecretString,
    role: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    created_by: Option<String>,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    last_login_at: Option<Timestamp>,
}

/// Milliseconds from `SHOW` of a millisecond setting. PostgreSQL prints the
/// largest unit that divides the value exactly, such as `0`, `750ms` or `5s`.
fn shown_milliseconds(shown: &str) -> Option<i64> {
    let digits = shown
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(shown.len());
    let (value, unit) = shown.split_at(digits);
    let scale = match unit {
        "" | "ms" => 1,
        "s" => 1_000,
        "min" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    value.parse::<i64>().ok()?.checked_mul(scale)
}

fn session_ended() -> PrefixdError {
    PrefixdError::unauthorized(
        UnauthorizedCause::SessionEnded,
        "the session has ended; sign in again",
    )
}

/// The one way to read a grant: both IDs, this controller's configuration and
/// the deadline, all in the query.
const OIDC_GRANT: &str = "SELECT g.grant_id, g.identity_id, g.role, i.display_name, i.created_at, \
    i.last_login_at, EXTRACT(EPOCH FROM g.expires_at - NOW())::float8 AS remaining \
    FROM oidc_grants g JOIN oidc_identities i USING (identity_id) \
    WHERE g.identity_id = $1 AND g.grant_id = $2 AND g.config_hash = $3 AND g.expires_at > NOW()";

#[derive(FromRow)]
struct OidcGrantRow {
    grant_id: Uuid,
    identity_id: Uuid,
    role: String,
    display_name: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    last_login_at: Timestamp,
    remaining: f64,
}

impl TryFrom<OidcGrantRow> for OidcGrant {
    type Error = PrefixdError;

    /// An unknown role or a nonsensical remaining time fails closed.
    fn try_from(row: OidcGrantRow) -> Result<Self> {
        Ok(Self {
            grant_id: row.grant_id,
            identity_id: row.identity_id,
            role: row
                .role
                .parse()
                .map_err(|_| PrefixdError::Internal("SSO grant has an unknown role".into()))?,
            display_name: row.display_name,
            created_at: row.created_at,
            last_login_at: row.last_login_at,
            remaining: std::time::Duration::try_from_secs_f64(row.remaining)
                .map_err(|_| PrefixdError::Internal("SSO grant has an invalid deadline".into()))?,
        })
    }
}

#[derive(FromRow)]
struct SsoAccountRow {
    identity_id: Uuid,
    issuer: String,
    subject: String,
    display_name: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    last_login_at: Timestamp,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    deleted_at: Option<Timestamp>,
}

impl From<SsoAccountRow> for SsoAccount {
    fn from(row: SsoAccountRow) -> Self {
        Self {
            account_id: row.identity_id,
            actor: crate::domain::directory_actor(row.identity_id),
            issuer: row.issuer,
            subject: row.subject,
            display_name: row.display_name,
            first_login_at: row.created_at,
            last_login_at: row.last_login_at,
            deleted_at: row.deleted_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct ApiTokenRow {
    token_id: Uuid,
    name: String,
    scope: String,
    source: Option<String>,
    pop: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    created_by: String,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    expires_at: Option<Timestamp>,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    last_used_at: Option<Timestamp>,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    revoked_at: Option<Timestamp>,
    revoked_by: Option<String>,
}

impl TryFrom<ApiTokenRow> for ApiToken {
    type Error = PrefixdError;

    /// A scope this binary does not know fails closed instead of defaulting.
    fn try_from(row: ApiTokenRow) -> Result<Self> {
        let scope = row.scope.parse().map_err(|_| {
            PrefixdError::Internal(format!("token {:?} has an unknown scope", row.name))
        })?;
        Ok(Self {
            token_id: row.token_id,
            name: row.name,
            scope,
            source: row.source,
            pop: row.pop,
            created_at: row.created_at,
            created_by: row.created_by,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
            revoked_at: row.revoked_at,
            revoked_by: row.revoked_by,
        })
    }
}

impl TryFrom<OperatorRow> for Operator {
    type Error = PrefixdError;

    /// An unknown role fails closed: the operator is refused, never read as a
    /// default role.
    fn try_from(row: OperatorRow) -> Result<Self> {
        let role: OperatorRole = row.role.parse().map_err(|_| {
            PrefixdError::Internal(format!("operator {:?} has an unknown role", row.username))
        })?;
        Ok(Self {
            operator_id: row.operator_id,
            username: row.username,
            password_hash: row.password_hash,
            role,
            created_at: row.created_at,
            created_by: row.created_by,
            last_login_at: row.last_login_at,
        })
    }
}

#[cfg(test)]
#[test]
fn the_queries_and_the_domain_agree_on_outcomes_that_hold_rules() {
    use crate::domain::EventOutcome;
    let listed = EventOutcome::ALL
        .into_iter()
        .filter(|outcome| rule_outcomes_sql!().contains(&format!("'{}'", outcome.as_str())));
    let held = EventOutcome::ALL.into_iter().filter(|o| o.holds_rules());
    assert!(listed.eq(held));
    assert_eq!(rule_outcomes_sql!().matches(',').count(), 3);
}

#[cfg(all(test, feature = "test-utils"))]
mod checked_timestamp_rows {
    use super::*;
    use sqlx::AssertSqlSafe;

    // Exercise actual FromRow implementations, including rows private to this module.
    #[tokio::test]
    async fn every_owned_timestamp_row_checks_binary_values_and_preserves_valid_dates() {
        let (_container, pool) = crate::db::turn_tests::postgres().await;
        let valid = [
            "1969-12-31T23:59:59.123456Z".parse::<Timestamp>().unwrap(),
            "-004000-01-01T00:00:00Z".parse().unwrap(),
            latest_event_time!().parse().unwrap(),
        ];
        macro_rules! check_row {
            ($row:ty, $base:expr, [$($required:ident),*], [$($optional:ident),*]) => {{
                let fields = [$(stringify!($required),)* $(stringify!($optional),)*];
                let query = format!("SELECT {}{}", $base,
                    fields.iter().map(|field| format!(", $1::timestamptz AS {field}")).collect::<String>());
                for expected in valid {
                    let row = sqlx::query_as::<_, $row>(AssertSqlSafe(query.as_str())).bind(expected.to_sqlx()).fetch_one(&pool).await.unwrap();
                    $(assert_eq!(row.$required, expected);)*
                    $(assert_eq!(row.$optional, Some(expected));)*
                }
                let required_fields: &[&str] = &[$(stringify!($required),)*];
                let optional_fields: &[&str] = &[$(stringify!($optional),)*];
                let null_query = format!("SELECT {}{}{}", $base,
                    required_fields.iter().map(|field| format!(", TIMESTAMPTZ '2000-01-01' AS {field}")).collect::<String>(),
                    optional_fields.iter().map(|field| format!(", NULL::timestamptz AS {field}")).collect::<String>());
                let row = sqlx::query_as::<_, $row>(AssertSqlSafe(null_query)).fetch_one(&pool).await.unwrap();
                $(assert!(row.$optional.is_none());)*
                let _ = row;
                for target in required_fields {
                    let query = format!("SELECT {}{}", $base,
                        fields.iter().map(|field| if field == target {
                            format!(", NULL::timestamptz AS {field}")
                        } else { format!(", TIMESTAMPTZ '2000-01-01' AS {field}") }).collect::<String>());
                    let result = sqlx::query_as::<_, $row>(AssertSqlSafe(query)).fetch_one(&pool).await;
                    assert!(matches!(result, Err(sqlx::Error::ColumnDecode { .. })),
                        "{}.{target} accepted NULL: {:?}", stringify!($row), result.err());
                }
                for target in fields {
                    let query = format!("SELECT {}{}", $base,
                        fields.iter().map(|field| if *field == target {
                            format!(", $1::text::timestamptz AS {field}")
                        } else { format!(", TIMESTAMPTZ '2000-01-01' AS {field}") }).collect::<String>());
                    for bad in ["infinity", "-infinity", "280000-01-01 00:00:00+00"] {
                        let result = sqlx::query_as::<_, $row>(AssertSqlSafe(query.as_str())).bind(bad).fetch_one(&pool).await;
                        assert!(matches!(result, Err(sqlx::Error::ColumnDecode { .. })),
                            "{}.{target} accepted {bad}: {:?}", stringify!($row), result.err());
                    }
                }
            }};
        }
        check_row!(
            AttackEvent,
            "gen_random_uuid() AS event_id, NULL::text AS external_event_id, 'test'::text AS source, '203.0.113.1'::text AS victim_ip, 'udp_flood'::text AS vector, 17::integer AS protocol, NULL::bigint AS bps, NULL::bigint AS pps, '[]'::text AS top_dst_ports_json, NULL::text AS top_src_ports_json, NULL::real AS confidence, 'ban'::text AS action, NULL::jsonb AS raw_details, NULL::text AS outcome, NULL::text AS outcome_reason, '{}'::uuid[] AS outcome_mitigation_ids, NULL::jsonb AS port_coverage, NULL::text AS ban_admission_pop",
            [event_timestamp, ingested_at],
            []
        );
        check_row!(
            MitigationRow,
            "gen_random_uuid() AS mitigation_id, 'scope'::text AS scope_hash, 'test'::text AS pop, NULL::text AS customer_id, NULL::text AS service_id, '203.0.113.1'::text AS victim_ip, 'udp_flood'::text AS vector, '{}'::text AS match_json, 'discard'::text AS action_type, NULL::text AS action_params_json, 'active'::text AS status, gen_random_uuid() AS triggering_event_id, gen_random_uuid() AS last_event_id, NULL::uuid AS escalated_from_id, NULL::text AS reason, NULL::text AS rejection_reason, NULL::text AS acknowledged_by, NULL::uuid AS signal_group_id, NULL::text AS origin_mode, NULL::uuid AS deferred_unban_operation_id, NULL::uuid AS deferred_unban_event_id, NULL::text AS deferred_unban_source, NULL::text AS deferred_unban_actor_type, NULL::text AS deferred_unban_actor, NULL::text AS deferred_unban_reason, NULL::jsonb AS policy_decision, NULL::jsonb AS upstreams",
            [created_at, updated_at, expires_at],
            [
                withdrawn_at,
                acknowledged_at,
                unban_hold_requested_until,
                deferred_unban_at
            ]
        );
        check_row!(
            WithdrawalRequest,
            "gen_random_uuid() AS operation_id, gen_random_uuid() AS mitigation_id, 'test'::text AS pop, 'hash'::text AS nlri_hash, 'flowspec'::text AS rule_kind, '{}'::text AS rule_json, 'withdrawn'::text AS terminal_status, true AS speaker_delete_required, 'system'::text AS actor_type, 'test'::text AS actor, 'test'::text AS reason, NULL::uuid AS target_id, NULL::text AS detector_source",
            [mitigation_updated_at, requested_at],
            [completed_at]
        );
        check_row!(
            AuditRow,
            "gen_random_uuid() AS audit_id, 1::integer AS schema_version, 'system'::text AS actor_type, NULL::text AS actor_id, 'test'::text AS action, NULL::text AS target_type, NULL::text AS target_id, '{}'::text AS details_json, NULL::text AS mitigation_ip",
            [timestamp],
            []
        );
        check_row!(
            CorroboratingSignalRow,
            "gen_random_uuid() AS signal_id, 'test'::text AS source, NULL::text AS vector, NULL::text AS customer_id, NULL::text AS pop, NULL::text AS service_id, NULL::text AS interface, NULL::real AS confidence, 1::real AS weight, NULL::jsonb AS raw_details, '{}'::uuid[] AS attached_group_ids",
            [ingested_at, expires_at],
            []
        );
        check_row!(
            SignalGroupRow,
            "gen_random_uuid() AS group_id, '203.0.113.1'::text AS victim_ip, 'udp_flood'::text AS vector, 0.5::real AS derived_confidence, 1::integer AS source_count, 'open'::text AS status, false AS corroboration_met, '{}'::jsonb AS primary_dimensions, NULL::text AS playbook_name, NULL::bytea AS pass_stamp",
            [created_at, window_expires_at],
            []
        );
        check_row!(
            SignalGroupEventRow,
            "gen_random_uuid() AS group_id, gen_random_uuid() AS event_id, 1::real AS source_weight, true AS is_corroborating, 'test'::text AS source, NULL::real AS confidence",
            [],
            [ingested_at]
        );
        check_row!(
            SafelistEntry,
            "'203.0.113.1/32'::text AS prefix, 'test'::text AS added_by, NULL::text AS reason",
            [added_at],
            [expires_at]
        );
        check_row!(TimeseriesBucket, "0::bigint AS count", [bucket], []);
        check_row!(
            OperatorRow,
            "gen_random_uuid() AS operator_id, 'test'::text AS username, 'hash'::text AS password_hash, 'admin'::text AS role, NULL::text AS created_by",
            [created_at],
            [last_login_at]
        );
        check_row!(
            OidcGrantRow,
            "gen_random_uuid() AS grant_id, gen_random_uuid() AS identity_id, 'admin'::text AS role, NULL::text AS display_name, 60::float8 AS remaining",
            [created_at, last_login_at],
            []
        );
        check_row!(
            SsoAccountRow,
            "gen_random_uuid() AS identity_id, 'https://idp.example'::text AS issuer, 'subject'::text AS subject, NULL::text AS display_name",
            [created_at, last_login_at],
            [deleted_at]
        );
        check_row!(
            ApiTokenRow,
            "gen_random_uuid() AS token_id, 'token'::text AS name, 'detector'::text AS scope, NULL::text AS source, NULL::text AS pop, 'admin'::text AS created_by, NULL::text AS revoked_by",
            [created_at],
            [expires_at, last_used_at, revoked_at]
        );
        // The MAX tuple is a separate Decode surface from the derived rows.
        let tuple: (String, Option<jiff_sqlx::Timestamp>, i64) = sqlx::query_as(
            "SELECT 'source'::text, MAX(ts), 1::bigint FROM (VALUES ($1::timestamptz)) AS input(ts)")
            .bind(valid[0].to_sqlx()).fetch_one(&pool).await.unwrap();
        assert_eq!(tuple.1, Some(valid[0].to_sqlx()));
        let tuple: (String, Option<jiff_sqlx::Timestamp>, i64) = sqlx::query_as(
            "SELECT 'source'::text, MAX(ts), 0::bigint FROM (VALUES (NULL::timestamptz)) AS input(ts)")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(tuple.1, None);
        // raw_sql uses the simple query protocol, so these decode the text format.
        let row = sqlx::raw_sql("SELECT TIMESTAMPTZ '1969-12-31 23:59:59.123456+00' AS ts")
            .fetch_one(&pool)
            .await
            .unwrap();
        let decoded: jiff_sqlx::Timestamp = sqlx::Row::try_get(&row, "ts").unwrap();
        assert_eq!(decoded, valid[0].to_sqlx());
        let row = sqlx::raw_sql("SELECT NULL::timestamptz AS ts")
            .fetch_one(&pool)
            .await
            .unwrap();
        let result: std::result::Result<jiff_sqlx::Timestamp, _> = sqlx::Row::try_get(&row, "ts");
        assert!(matches!(result, Err(sqlx::Error::ColumnDecode { .. })));
        for bad in ["infinity", "-infinity", "280000-01-01 00:00:00+00"] {
            let row = sqlx::raw_sql(AssertSqlSafe(format!("SELECT TIMESTAMPTZ '{bad}' AS ts")))
                .fetch_one(&pool)
                .await
                .unwrap();
            let result: std::result::Result<jiff_sqlx::Timestamp, _> =
                sqlx::Row::try_get(&row, "ts");
            assert!(matches!(result, Err(sqlx::Error::ColumnDecode { .. })));
        }
        for bad in ["infinity", "-infinity", "280000-01-01 00:00:00+00"] {
            let result = sqlx::query_as::<_, (String, Option<jiff_sqlx::Timestamp>, i64)>(
                "SELECT 'source'::text, MAX(ts), 1::bigint FROM (VALUES ($1::text::timestamptz)) AS input(ts)")
                .bind(bad).fetch_one(&pool).await;
            assert!(matches!(result, Err(sqlx::Error::ColumnDecode { .. })));
        }
        pool.close().await;
    }
}
#[cfg(all(test, feature = "test-utils"))]
#[path = "idle_transaction_tests.rs"]
mod idle_transaction_tests;

#[cfg(all(test, feature = "test-utils"))]
mod sent_reports_plan {
    /// The list needs no table row, so it never opens the detector text.
    #[tokio::test]
    async fn sent_reports_come_from_the_index_alone() {
        let (_database, pool) = crate::db::turn_tests::postgres().await;
        sqlx::raw_sql(
            "INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip,
                 vector, top_dst_ports_json, raw_details, sent_bps, sent_pps)
             SELECT gen_random_uuid(), 'test', now(), now() - n * interval '1 minute',
                 '203.0.113.10', 'udp_flood', '[]', '{}', sent, sent
             FROM generate_series(1, 20000) n, LATERAL (SELECT CASE n % 20 WHEN 0 THEN n END) s(sent)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::raw_sql("VACUUM ANALYZE events")
            .execute(&pool)
            .await
            .unwrap();
        for plans in ["force_custom_plan", "force_generic_plan"] {
            let mut connection = pool.acquire().await.unwrap();
            let lines: Vec<String> = {
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                    "SET plan_cache_mode = {plans};
                     PREPARE sent (timestamptz, timestamptz) AS {}",
                    super::SENT_REPORTS_SQL
                )))
                .execute(&mut *connection)
                .await
                .unwrap();
                sqlx::query_scalar(
                    "EXPLAIN (VERBOSE) EXECUTE sent (now() - interval '90 days', now())",
                )
                .fetch_all(&mut *connection)
                .await
                .unwrap()
            };
            let plan = lines.join("\n");
            assert!(
                plan.contains("Index Only Scan Backward using idx_events_sent_attacks"),
                "{plans}: {plan}"
            );
            for absent in ["Seq Scan", "raw_details", "prefixd_victim_inet"] {
                assert!(!plan.contains(absent), "{plans}, {absent}: {plan}");
            }
            // The setting must not reach the next user of this connection.
            connection.close().await.unwrap();
        }
    }
}

#[cfg(all(test, feature = "test-utils"))]
mod unban_plan_under_lock {
    //! ADR 036: a pending immutable withdrawal wins over an in-hold deferral,
    //! and a new deferral versions the row it changes.
    use super::*;
    use crate::db::turn_tests::while_waiting;
    use crate::domain::{
        ActionParams, AttackEventInput, AttackVector, MatchCriteria, MitigationIntent,
        UnbanCommitGuard, UnbanPlanOutcome, UnbanTerms,
    };
    use crate::fence::ControllerFence;
    use sqlx::AssertSqlSafe;
    use testcontainers::{ImageExt, runners::AsyncRunner};
    use testcontainers_modules::postgres::Postgres;

    const POP: &str = "unban-plan-pop";

    #[tokio::test]
    async fn idle_writer_releases_replay_lock_and_late_commit_is_not_success() {
        let (_container, pool) = crate::db::turn_tests::postgres().await;
        let old = Repository::new(pool.clone());
        let new = Repository::new(pool.clone());
        let mut event = unban("detector", "192.0.2.3");
        let old_id = event.event_id;
        let mut tx = old.write_transaction(1500, 1500).await.unwrap();
        Repository::lock_unban_replay(
            &mut tx,
            POP,
            &event.source,
            event.external_event_id.as_deref(),
        )
        .await
        .unwrap();
        let record = UnbanRecord {
            pop: POP,
            ..Default::default()
        };
        Repository::insert_event_on(&mut tx, &event, Some(record))
            .await
            .unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .unwrap();

        // Stop polling this connection. The next owner needs the very same
        // key; prove it is waiting on our idle backend, not just a slow query.
        event.event_id = Uuid::new_v4();
        let clock = crate::clock::SystemClock;
        let terms = UnbanTerms::fixture(&event, POP, &clock);
        let write = new.begin_unban_plan(&event, &terms, None);
        tokio::pin!(write);
        let blocked = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT FROM pg_stat_activity a JOIN pg_locks l USING (pid)
                        WHERE a.pid=$1 AND a.state='idle in transaction'
                          AND a.datname = current_database()
                          AND l.locktype='advisory' AND l.granted
                          AND EXISTS (SELECT FROM pg_locks w WHERE NOT w.granted
                              AND w.locktype='advisory' AND a.pid=ANY(pg_blocking_pids(w.pid))))",
                )
                .bind(pid)
                .fetch_one(&pool)
                .await
                .unwrap();
                if waiting {
                    break;
                }
                tokio::task::yield_now().await;
            }
        });
        tokio::select! {
            waited = blocked => waited.expect("the second writer waits on the idle backend"),
            _ = &mut write => panic!("the second writer never waited for the replay lock"),
        }
        write
            .await
            .expect("the idle backend must release the replay lock");
        let logs = crate::test_support::CapturedLogs::default();
        let _capture = crate::test_support::capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .finish(),
        );
        let error = old
            .commit_prepared("insert_event", CommitContext::Event(old_id), tx, None)
            .await
            .unwrap_err();
        assert!(error.status_code().is_server_error());
        let PrefixdError::Database(driver) = error else {
            panic!("{error}")
        };
        assert_eq!(
            driver.as_database_error().unwrap().code().as_deref(),
            Some("25P03")
        );
        let text = logs.text();
        assert!(
            text.lines()
                .any(|line| line.contains("database commit outcome unknown")
                    && line.contains("sqlstate=\"25P03\"")
                    && line.contains(&old_id.to_string())),
            "{text}"
        );
        let ids: Vec<Uuid> = sqlx::query_scalar("SELECT event_id FROM events")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(ids, [event.event_id]);
    }

    fn micros(now: Timestamp) -> Timestamp {
        jiff::Timestamp::from_microsecond(now.as_microsecond()).expect("valid timestamp")
    }

    fn mitigation(now: Timestamp, victim: &str) -> Mitigation {
        let mut mitigation = Mitigation::from_intent_at(
            MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: POP.into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("{victim}/32"),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 600,
                unban_hold_seconds: 300,
                reason: "detector ban".into(),
            },
            victim.into(),
            AttackVector::UdpFlood,
            now,
        );
        mitigation.status = MitigationStatus::Active;
        mitigation
    }

    fn unban(source: &str, victim: &str) -> AttackEvent {
        AttackEvent::from_input(AttackEventInput {
            event_id: Some(format!("unban-{}", Uuid::new_v4())),
            direction: None,
            outgoing_pps: None,
            outgoing_bps: None,
            timestamp: micros(Timestamp::now()),
            source: source.into(),
            victim_ip: victim.into(),
            vector: AttackVector::UdpFlood,
            bps: None,
            pps: None,
            top_dst_ports: None,
            top_src_ports: None,
            confidence: None,
            action: "unban".into(),
            raw_details: None,
        })
    }

    /// A live rule that a ban of `source` created.
    async fn banned(repo: &Repository, now: Timestamp, victim: &str, source: &str) -> Mitigation {
        let mut ban = unban(source, victim);
        ban.action = "ban".into();
        repo.insert_event(&ban).await.unwrap();
        let mut rule = mitigation(now, victim);
        rule.triggering_event_id = ban.event_id;
        rule.last_event_id = ban.event_id;
        repo.insert_mitigation(&rule).await.unwrap();
        rule
    }

    /// Both ways of deciding an unban read back as stored. Lists that do not
    /// line up are an error, never a pair of the wrong rule and operation.
    #[tokio::test]
    async fn a_stored_decision_reads_back_aligned_or_not_at_all() {
        let (_container, pool) = crate::db::turn_tests::postgres().await;
        let repo = Repository::new(pool.clone());
        let ids: [Uuid; 6] = std::array::from_fn(|_| Uuid::new_v4());
        let [first, second, kept, now, operation_a, operation_b] = ids;
        let read = async |event: &AttackEvent| {
            let id = event.external_event_id.as_deref().unwrap();
            repo.find_unban_replay(POP, &event.source, id).await
        };
        for decided in [
            None,
            Some((&[][..], &[operation_a, operation_b][..])),
            Some((&[kept][..], &[operation_b, operation_a][..])),
        ] {
            let event = unban("detector", "192.0.2.3");
            let record = UnbanRecord {
                pop: POP,
                targets: &[now, first, second],
                deferred: &[first, second],
                decided,
            };
            let mut connection = pool.acquire().await.unwrap();
            Repository::insert_event_on(&mut connection, &event, Some(record))
                .await
                .unwrap();
            let stored = read(&event).await.unwrap().unwrap();
            assert_eq!(stored.target_ids, record.targets);
            assert_eq!(stored.deferred_ids, record.deferred);
            assert_eq!(
                (stored.kept_ids, stored.deferred_operation_ids),
                match decided {
                    None => (None, vec![]),
                    Some((kept, operations)) => (Some(kept.to_vec()), operations.to_vec()),
                }
            );

            sqlx::query(
                "UPDATE events SET unban_deferred_operation_ids = unban_deferred_operation_ids[1:1]
                 WHERE event_id = $1",
            )
            .bind(event.event_id)
            .execute(&pool)
            .await
            .unwrap();
            let read = read(&event).await;
            match decided {
                None => assert_eq!(read.unwrap().unwrap().kept_ids, None),
                Some(_) => {
                    let error = read.unwrap_err().to_string();
                    assert!(error.contains("1 deferral operations for 2"), "{error}");
                }
            }
        }
    }

    const RULE_LOCK: &str = "SELECT mitigation_id FROM mitigations%FOR UPDATE%";

    /// Another writer's transaction that holds the row lock of `rule`.
    async fn hold_rule(pool: &PgPool, rule: Uuid) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut writer = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
            .bind(rule)
            .execute(&mut *writer)
            .await
            .unwrap();
        writer
    }

    /// What a writer changes while the unban waits for its rule decides, not what
    /// the unban read before the wait.
    #[tokio::test]
    async fn an_unban_decides_what_the_lock_wait_left() {
        let (_container, pool) = crate::db::turn_tests::postgres().await;
        let repo = Repository::new(pool.clone());
        let now = micros(Timestamp::now());
        for (index, change) in [
            "new rule",
            "hold over",
            "other rate",
            "ended",
            "operator intent",
            "operator intent after the hold",
        ]
        .into_iter()
        .enumerate()
        {
            let victim = format!("203.0.113.{}", 10 + index);
            let clock = crate::clock::ManualClock::new(now);
            let rule = banned(&repo, now, &victim, "detector").await;
            let hold = rule.unban_hold_requested_until.unwrap();
            if change == "operator intent after the hold" {
                clock.set(hold);
            }
            let event = unban("detector", &victim);
            let terms = UnbanTerms::fixture(&event, POP, &clock);
            let mut joined = mitigation(now, &victim);
            joined.match_criteria.dst_ports = vec![123];
            joined.scope_hash = joined.match_criteria.scope_hash_for(joined.action_type);
            let operator = WithdrawalRequest::new(
                &rule,
                false,
                "operator",
                "alice",
                "operator review".into(),
                false,
            )
            .unwrap();

            let mut writer = hold_rule(&pool, rule.mitigation_id).await;
            let plan = repo.begin_unban_plan(&event, &terms, None);
            let commit = while_waiting(&pool, RULE_LOCK, plan, async {
                match change {
                    "new rule" => {
                        let mut ban = unban("detector", &victim);
                        ban.action = "ban".into();
                        joined.triggering_event_id = ban.event_id;
                        joined.last_event_id = ban.event_id;
                        Repository::insert_event_on(&mut writer, &ban, None)
                            .await
                            .unwrap();
                        Repository::insert_mitigation_on(&mut writer, &joined)
                            .await
                            .unwrap();
                    }
                    "hold over" => clock.set(hold),
                    "other rate" | "ended" => {
                        let sql = if change == "ended" {
                            "UPDATE mitigations SET status = 'expired' WHERE mitigation_id = $1"
                        } else {
                            "UPDATE mitigations SET action_type = 'police', unban_hold_requested_until = NULL,
                                 action_params_json = '{\"rate_bps\": 7000000}'
                             WHERE mitigation_id = $1"
                        };
                        sqlx::query(sql)
                            .bind(rule.mitigation_id)
                            .execute(&mut *writer)
                            .await
                            .unwrap();
                    }
                    _ => {
                        let stored = Repository::insert_withdrawal_on(&mut writer, &operator);
                        assert!(stored.await.unwrap().is_some());
                    }
                }
                writer.commit().await.unwrap();
            })
            .await
            .unwrap()
            .committed();

            let id = rule.mitigation_id;
            let operations: Vec<_> = commit.requests.iter().map(|r| r.operation_id).collect();
            match change {
                "new rule" => {
                    let mut both = [id, joined.mitigation_id];
                    both.sort_unstable();
                    let mut targets = commit.targets.clone();
                    targets.sort_unstable();
                    assert_eq!(targets, both);
                    assert_eq!(commit.updated.len(), 2);
                }
                "hold over" | "other rate" => {
                    assert_eq!(commit.targets, [id], "{change}");
                    assert!(commit.deferred_ids.is_empty(), "{change}");
                    let current = repo.get_mitigation(id).await.unwrap().unwrap();
                    let route = crate::domain::mitigation_rule(&current).unwrap();
                    assert_eq!(
                        commit.requests[0].rule_json,
                        serde_json::to_string(&route).unwrap(),
                        "{change}"
                    );
                }
                "ended" => assert!(commit.targets.is_empty() && commit.requests.is_empty()),
                // Never replaced, and its row stays as the operator left it.
                _ => {
                    assert_eq!(operations, [operator.operation_id], "{change}");
                    assert_eq!(commit.requests[0].actor, "alice", "{change}");
                    assert!(commit.deferred_ids.is_empty(), "{change}");
                    assert_eq!(repo.get_mitigation(id).await.unwrap().unwrap(), rule);
                }
            }
            let replay = repo
                .find_unban_replay(POP, "detector", event.external_event_id.as_deref().unwrap())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(replay.target_ids, commit.targets, "{change}");
        }
    }

    /// It waits for the rule with the lowest ID without holding another one, whatever
    /// the order of the request or of the table is. Holding one could deadlock with an
    /// unban, which locks rules by ID.
    #[tokio::test]
    async fn an_acknowledgment_locks_rules_by_id() {
        let (_container, pool) = crate::db::turn_tests::postgres().await;
        let repo = Repository::new(pool.clone());
        let now = micros(Timestamp::now());
        let [high, low] = [u128::MAX, 1].map(Uuid::from_u128);
        for (id, port) in [(high, 53), (low, 123)] {
            let mut rule = mitigation(now, "203.0.113.10");
            rule.mitigation_id = id;
            rule.match_criteria.dst_ports = vec![port];
            rule.scope_hash = rule.match_criteria.scope_hash_for(rule.action_type);
            repo.insert_mitigation(&rule).await.unwrap();
        }
        let mut other = hold_rule(&pool, low).await;
        let ids = [high, low];
        let acknowledge = repo.acknowledge_mitigations(&ids, "alice");
        let mut done = while_waiting(&pool, "%acknowledged_at%", acknowledge, async {
            sqlx::query("SELECT 1 FROM mitigations WHERE mitigation_id = $1 FOR UPDATE NOWAIT")
                .bind(high)
                .execute(&mut *other)
                .await
                .expect("the acknowledgment holds no later rule");
            other.commit().await.unwrap();
        })
        .await
        .unwrap();
        done.sort_unstable();
        assert_eq!(done, [low, high]);
        // Already acknowledged.
        let again = repo.acknowledge_mitigations(&ids, "bob").await.unwrap();
        assert!(again.is_empty());
    }

    /// The caller's timeout polls the plan first, so an answer that is ready when
    /// the time is over could still send COMMIT.
    #[tokio::test]
    async fn no_commit_starts_after_the_deadline() {
        let (_container, pool) = crate::db::turn_tests::postgres().await;
        let repo = Repository::new(pool.clone());
        let now = micros(Timestamp::now());
        let clock = crate::clock::ManualClock::new(now);
        for late in [false, true] {
            let victim = if late { "203.0.113.11" } else { "203.0.113.10" };
            let rule = banned(&repo, now, victim, "detector").await;
            let event = unban("detector", victim);
            let fence = ControllerFence::new(true);
            let guard = UnbanCommitGuard::new(&fence, fence.epoch().unwrap());
            let writer = hold_rule(&pool, rule.mitigation_id).await;
            let result = crate::db::postgres_server::with_frozen_client(async {
                let terms = UnbanTerms::fixture(&event, POP, &clock);
                let plan = repo.begin_unban_plan(&event, &terms, Some(&guard));
                while_waiting(&pool, RULE_LOCK, plan, async {
                    let left = terms.deadline - tokio::time::Instant::now();
                    let short = std::time::Duration::from_millis(u64::from(!late));
                    tokio::time::advance(left - short).await;
                    writer.commit().await.unwrap();
                })
                .await
            })
            .await;
            assert_eq!(guard.sent().is_none(), late, "{result:?}");
            let external_id = event.external_event_id.as_deref().unwrap();
            let stored = repo.find_unban_replay(POP, "detector", external_id).await;
            assert_eq!(stored.unwrap().is_none(), late);
            let current = repo.get_mitigation(rule.mitigation_id).await;
            if late {
                let error = result.unwrap_err();
                assert!(matches!(error, PrefixdError::DatabaseBudgetExceeded));
                assert_eq!(current.unwrap().unwrap(), rule);
            } else {
                let commit = result.unwrap().committed();
                assert_eq!(commit.deferred_ids, [rule.mitigation_id]);
            }
        }
    }

    /// A rule that joins the selection sorts before the one the unban holds, and
    /// another writer locks both in order. The unban lets go of its lock and starts
    /// over. Locking the new rule at once would be a deadlock.
    #[tokio::test]
    async fn a_joining_rule_never_takes_the_locks_out_of_order() {
        let (_container, pool) = crate::db::turn_tests::postgres().await;
        let repo = Repository::new(pool.clone());
        let now = micros(Timestamp::now());
        let clock = crate::clock::ManualClock::new(now);
        let victim = "203.0.113.10";
        let mut rules = Vec::new();
        for port in [53, 123] {
            let mut ban = unban("detector", victim);
            ban.action = "ban".into();
            repo.insert_event(&ban).await.unwrap();
            let mut rule = mitigation(now, victim);
            rule.match_criteria.dst_ports = vec![port];
            rule.scope_hash = rule.match_criteria.scope_hash_for(rule.action_type);
            rule.triggering_event_id = ban.event_id;
            rule.last_event_id = ban.event_id;
            repo.insert_mitigation(&rule).await.unwrap();
            rules.push((rule.mitigation_id, ban));
        }
        rules.sort_by_key(|(id, _)| *id);
        let [(first, _), (second, ban)] = &rules[..] else {
            unreachable!()
        };
        // Exact episode: only the later rule was last changed by this ban.
        let mut event = unban("detector", victim);
        event.external_event_id = ban.external_event_id.clone();
        let mut terms = UnbanTerms::fixture(&event, POP, &clock);
        terms.ends.episode = ban.external_event_id.clone();

        let mut writer = hold_rule(&pool, *second).await;
        sqlx::query("UPDATE mitigations SET last_event_id = $2 WHERE mitigation_id = $1")
            .bind(first)
            .bind(ban.event_id)
            .execute(&mut *writer)
            .await
            .unwrap();
        let in_order = tokio::spawn({
            let (pool, first, second) = (pool.clone(), *first, *second);
            async move {
                let mut next = hold_rule(&pool, first).await;
                sqlx::query("SELECT 1 FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
                    .bind(second)
                    .execute(&mut *next)
                    .await?;
                next.commit().await
            }
        });
        crate::db::turn_tests::lock_waiter(&pool, "SELECT 1 FROM mitigations%FOR UPDATE").await;
        let plan = repo.begin_unban_plan(&event, &terms, None);
        let commit = while_waiting(&pool, RULE_LOCK, plan, async {
            writer.commit().await.unwrap();
        })
        .await
        .unwrap()
        .committed();
        in_order.await.unwrap().unwrap();
        let mut targets = commit.targets;
        targets.sort_unstable();
        assert_eq!(targets, [*first, *second]);
    }

    #[tokio::test]
    async fn pending_immutable_intent_wins_and_only_new_deferrals_write() {
        let container = Postgres::default()
            .with_tag(crate::db::test_postgres_tag())
            .with_startup_timeout(std::time::Duration::from_secs(60))
            .with_host_config_modifier(|config| {
                config.cpuset_cpus = std::env::var("PREFIXD_TEST_CPUSET").ok();
            })
            .start()
            .await
            .unwrap();
        let host = container.get_host().await.unwrap();
        let port = container.get_host_port_ipv4(5432).await.unwrap();
        let pool = PgPool::connect(&format!(
            "postgres://postgres:postgres@{host}:{port}/postgres"
        ))
        .await
        .unwrap();
        crate::db::migrate::run(&pool).await.unwrap();
        // Migration 028 replays without failing on the constraint it added.
        sqlx::raw_sql(include_str!("../../migrations/028_unban_hold.sql"))
            .execute(&pool)
            .await
            .unwrap();
        let repo = Repository::new(pool.clone());
        let now = micros(Timestamp::now());
        let clock = crate::clock::ManualClock::new(now);

        // A new deferral lowers the deadline, moves `updated_at`, and is the
        // only target the replay record stores.
        let victim = "203.0.113.10";
        let target = banned(&repo, now, victim, "detector-a").await;
        let hold = target.unban_hold_requested_until.unwrap();
        let event = unban("detector-a", victim);
        let commit = repo
            .begin_unban_plan(
                &event,
                &UnbanTerms::fixture(&event, POP, &clock),
                Some(&UnbanCommitGuard::new(&ControllerFence::new(true), 0)),
            )
            .await
            .unwrap()
            .committed();
        assert!(commit.requests.is_empty());
        assert_eq!(commit.deferred_ids, vec![target.mitigation_id]);
        assert_eq!(commit.updated.len(), 1);
        let row = repo
            .get_mitigation(target.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.expires_at, hold);
        assert_eq!(row.updated_at, now);
        let deferred = row.deferred_by.clone().unwrap();
        assert_eq!(deferred.event_id, event.event_id);
        assert_eq!(commit.updated[0], row);
        let replay = repo
            .find_unban_replay(
                POP,
                &event.source,
                event.external_event_id.as_deref().unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replay.target_ids, vec![target.mitigation_id]);
        assert_eq!(replay.deferred_ids, vec![target.mitigation_id]);

        // A deferred retry reuses the operation ID. Use a stale epoch as a
        // tripwire at the commit boundary: only a new insert must reach it.
        let request = crate::domain::deferred_withdrawal_request(&row, false).unwrap();
        let fence = ControllerFence::new(true);
        let epoch = fence.epoch().unwrap();
        fence.set(false);
        assert!(matches!(
            repo.begin_withdrawal(&request, Some((&fence, epoch))).await,
            Err(PrefixdError::FenceLost)
        ));
        let saved = repo.begin_withdrawal(&request, None).await.unwrap();
        let mut retry = request;
        retry.reason = "retry must not replace stored intent".into();
        let existing = repo
            .begin_withdrawal(&retry, Some((&fence, epoch)))
            .await
            .expect("reading existing intent must not require another commit");
        assert_eq!(existing.operation_id, deferred.operation_id);
        assert_eq!(existing.reason, saved.reason);
        assert_eq!(existing.actor, saved.actor);
        assert_eq!(existing.requested_at, saved.requested_at);

        // An operator withdrawal that timed out has immutable intent already
        // stored. The in-hold unban may only retry it: no deferral, and none
        // of the row the pending request was prepared from changes.
        let victim = "203.0.113.11";
        let target = banned(&repo, now, victim, "detector-b").await;
        let operator = WithdrawalRequest::new(
            &target,
            false,
            "operator",
            "alice",
            "operator review".into(),
            false,
        )
        .unwrap();
        let stored = repo.begin_withdrawal(&operator, None).await.unwrap();
        assert_eq!(stored.operation_id, operator.operation_id);
        let event = unban("detector-b", victim);
        let commit = repo
            .begin_unban_plan(
                &event,
                &UnbanTerms::fixture(&event, POP, &clock),
                Some(&UnbanCommitGuard::new(&ControllerFence::new(true), 0)),
            )
            .await
            .unwrap()
            .committed();
        assert_eq!(commit.requests.len(), 1);
        assert_eq!(commit.requests[0].operation_id, operator.operation_id);
        assert!(commit.deferred_ids.is_empty());
        assert!(commit.updated.is_empty());
        let row = repo
            .get_mitigation(target.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert!(row.deferred_by.is_none());
        assert_eq!(row.updated_at, target.updated_at);
        assert_eq!(row.expires_at, target.expires_at);
        assert_eq!(
            row.unban_hold_requested_until,
            target.unban_hold_requested_until
        );
        // The retried intent still completes under its stored version token.
        let completed = repo
            .finish_withdrawal(&commit.requests[0], &[], None)
            .await
            .unwrap()
            .expect("pending intent must still complete");
        assert_eq!(completed.status, MitigationStatus::Withdrawn);
        let replay = repo
            .find_unban_replay(
                POP,
                &event.source,
                event.external_event_id.as_deref().unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replay.target_ids, vec![target.mitigation_id]);
        assert!(replay.deferred_ids.is_empty());

        // The same plan again finds its own event under the advisory lock.
        match repo
            .begin_unban_plan(&event, &UnbanTerms::fixture(&event, POP, &clock), None)
            .await
            .unwrap()
        {
            UnbanPlanOutcome::AlreadyRecorded(original) => assert_eq!(original, replay),
            outcome => panic!("the event committed twice: {outcome:?}"),
        }
        // A controller that lost the fence does not get that decision either.
        for regained in [false, true] {
            let fence = ControllerFence::new(true);
            let guard = UnbanCommitGuard::new(&fence, fence.epoch().unwrap());
            fence.set(false);
            fence.set(regained);
            let outcome = repo
                .begin_unban_plan(
                    &event,
                    &UnbanTerms::fixture(&event, POP, &clock),
                    Some(&guard),
                )
                .await;
            assert!(
                matches!(outcome, Err(PrefixdError::FenceLost)),
                "{outcome:?}"
            );
        }

        // Nor does it write the event's outcome after waiting for the row.
        let record = crate::domain::EventOutcomeRecord::new(
            crate::domain::EventOutcome::Withdrawn,
            None,
            vec![target.mitigation_id],
        );
        let recorded = async || {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT outcome FROM events WHERE event_id = $1",
            )
            .bind(replay.event_id)
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        for regained in [false, true] {
            let fence = ControllerFence::new(true);
            let held = Some((&fence, fence.epoch().unwrap()));
            let mut barrier = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM events WHERE event_id = $1 FOR UPDATE")
                .bind(replay.event_id)
                .execute(&mut *barrier)
                .await
                .unwrap();
            let outcome = while_waiting(
                &pool,
                "UPDATE events SET outcome%",
                repo.record_event_outcome(replay.event_id, &record, held),
                async {
                    fence.set(false);
                    fence.set(regained);
                    barrier.rollback().await.unwrap();
                },
            )
            .await;
            assert!(
                matches!(outcome, Err(PrefixdError::FenceLost)),
                "{outcome:?}"
            );
            assert_eq!(recorded().await, None);
        }
        let fence = ControllerFence::new(true);
        repo.record_event_outcome(replay.event_id, &record, Some((&fence, 0)))
            .await
            .unwrap();
        assert_eq!(recorded().await.as_deref(), Some("withdrawn"));

        // The ban lookup locks its row under the caller's read deadline: with
        // too little time left for a statement, it sends none.
        std::sync::Arc::new(Repository::new(pool.clone()))
            .for_bounded_reads(tokio::time::Instant::now() + Duration::from_millis(400))
            .unwrap()
            .find_ban_event_by_external_id("detector-a", "none")
            .await
            .expect_err("the lookup ignored the read deadline");
        assert!(
            repo.find_ban_event_by_external_id("detector-a", "none")
                .await
                .unwrap()
                .is_none()
        );

        // A withdrawal that loses the fence while it waits for the row lock
        // stores no intent, and its next attempt does.
        for (victim, safelisted, regained) in [
            ("203.0.113.20", false, false),
            ("203.0.113.21", false, true),
            ("203.0.113.22", true, false),
            ("203.0.113.23", true, true),
        ] {
            let target = mitigation(now, victim);
            repo.insert_mitigation(&target).await.unwrap();
            let fence = std::sync::Arc::new(ControllerFence::new(true));
            let turn = fence.begin_turn().unwrap();
            let persist = |turn: crate::fence::Turn| {
                let (repo, target) = (&repo, &target);
                async move {
                    let held = Some(turn.held());
                    if safelisted {
                        crate::domain::request_safelisted_withdrawal(
                            repo, false, target, None, &turn,
                        )
                        .await
                    } else {
                        crate::domain::request_withdrawal_at(
                            repo,
                            target,
                            true,
                            "system",
                            "reconciliation",
                            "TTL expired".into(),
                            true,
                            None,
                            now,
                            held,
                        )
                        .await
                    }
                }
            };
            let mut barrier = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
                .bind(target.mitigation_id)
                .execute(&mut *barrier)
                .await
                .unwrap();
            let outcome = while_waiting(
                &pool,
                "SELECT mitigation_id FROM mitigations%FOR UPDATE%",
                persist(turn),
                async {
                    fence.set(false);
                    fence.set(regained);
                    barrier.rollback().await.unwrap();
                },
            )
            .await;
            assert!(
                matches!(outcome, Err(PrefixdError::FenceLost)),
                "{outcome:?}"
            );
            let pending = async || {
                let pending = repo.pending_withdrawals(Some(POP)).await.unwrap();
                pending
                    .iter()
                    .any(|request| request.mitigation_id == target.mitigation_id)
            };
            assert!(!pending().await, "{victim}");

            // Losing it during the owner read refuses before the row lock,
            // which the barrier still holds: only its table lock is released.
            fence.set(true);
            let turn = fence.begin_turn().unwrap();
            let mut barrier = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
                .bind(target.mitigation_id)
                .execute(&mut *barrier)
                .await
                .unwrap();
            sqlx::raw_sql("SAVEPOINT reads; LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *barrier)
                .await
                .unwrap();
            let outcome = while_waiting(&pool, "%FROM mitigations%", persist(turn), async {
                fence.set(false);
                fence.set(regained);
                sqlx::raw_sql("ROLLBACK TO SAVEPOINT reads")
                    .execute(&mut *barrier)
                    .await
                    .unwrap();
            })
            .await;
            // Waiting for the row would end in a lock timeout instead.
            assert!(
                matches!(outcome, Err(PrefixdError::FenceLost)),
                "{outcome:?}"
            );
            barrier.rollback().await.unwrap();

            fence.set(true);
            persist(fence.begin_turn().unwrap()).await.unwrap();
            assert!(pending().await, "{victim}");
        }

        // Completion checks the fence after its last lock wait. A controller
        // that lost it there, whether its delete applied or the row was
        // local-only, leaves the row active and the same request pending, and
        // its next turn completes it once.
        for (index, (remote, held, regained)) in [
            (true, "withdrawal_requests", true),
            (true, "mitigations", false),
            (false, "withdrawal_requests", false),
            (false, "mitigations", true),
        ]
        .into_iter()
        .enumerate()
        {
            let case = format!("remote {remote}, waiting for {held}, regained {regained}");
            let target = mitigation(now, &format!("203.0.113.{}", 30 + index));
            repo.insert_mitigation(&target).await.unwrap();
            let request = crate::domain::request_withdrawal(
                &repo,
                &target,
                false,
                "operator",
                "alice",
                "investigated".into(),
                remote,
                None,
            )
            .await
            .unwrap();
            let speaker = crate::bgp::MockAnnouncer::new();
            let rule = crate::domain::mitigation_rule(&target).unwrap();
            crate::bgp::FlowSpecWriter::announce(&speaker, &rule, crate::fence::fixture::auth())
                .await
                .unwrap();
            let complete = async |turn: crate::fence::Turn| {
                if remote {
                    let policy = crate::bgp::RetryPolicy::Durable;
                    crate::domain::execute_withdrawal(
                        &repo, &speaker, false, &request, None, policy, &turn,
                    )
                    .await
                } else {
                    let held = Some(turn.held());
                    crate::domain::complete_local_withdrawal(&repo, &request, None, held).await
                }
            };
            let audited = async || {
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM audit_log WHERE target_id = $1 AND action = 'withdraw'",
                )
                .bind(target.mitigation_id.to_string())
                .fetch_one(&pool)
                .await
                .unwrap()
            };
            let fence = std::sync::Arc::new(ControllerFence::new(true));
            let mut barrier = pool.begin().await.unwrap();
            sqlx::query(AssertSqlSafe(format!(
                "SELECT 1 FROM {held} WHERE mitigation_id = $1 FOR UPDATE"
            )))
            .bind(target.mitigation_id)
            .execute(&mut *barrier)
            .await
            .unwrap();
            let waiting = if held == "mitigations" {
                "UPDATE mitigations SET status%"
            } else {
                "SELECT * FROM withdrawal_requests%FOR UPDATE%"
            };
            let outcome = while_waiting(
                &pool,
                waiting,
                complete(fence.begin_turn().unwrap()),
                async {
                    fence.set(false);
                    fence.set(regained);
                    barrier.rollback().await.unwrap();
                },
            )
            .await;
            assert!(
                matches!(outcome, Err(PrefixdError::FenceLost)),
                "{case}: {outcome:?}"
            );
            let stored = repo.get_mitigation(target.mitigation_id).await.unwrap();
            let stored = stored.unwrap();
            assert!(stored.is_active(), "{case}");
            assert_eq!(stored.updated_at, target.updated_at, "{case}");
            let pending = repo.pending_withdrawals(Some(POP)).await.unwrap();
            let pending: Vec<_> = pending
                .iter()
                .filter(|pending| pending.mitigation_id == target.mitigation_id)
                .collect();
            assert_eq!(pending.len(), 1, "{case}");
            assert_eq!(pending[0].operation_id, request.operation_id, "{case}");
            assert_eq!(audited().await, 0, "{case}");

            fence.set(true);
            let fresh = fence.begin_turn().unwrap();
            assert!(
                !complete(fresh.clone()).await.unwrap().is_active(),
                "{case}"
            );
            assert_eq!(audited().await, 1, "{case}");
            assert_eq!(speaker.announced_count().await, usize::from(!remote));
        }

        // A controller that lost the fence after its first write, and took it
        // back before COMMIT, commits nothing.
        let victim = "203.0.113.12";
        let target = banned(&repo, now, victim, "detector-c").await;
        let event = unban("detector-c", victim);
        let fence = ControllerFence::new(true);
        let guard = UnbanCommitGuard::new(&fence, fence.epoch().unwrap());
        // The plan updates the row, then waits for this lock to write its audit.
        let mut barrier = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *barrier)
            .await
            .unwrap();
        let terms = UnbanTerms::fixture(&event, POP, &clock);
        let outcome = while_waiting(
            &pool,
            "%INSERT INTO audit_log%",
            repo.begin_unban_plan(&event, &terms, Some(&guard)),
            async {
                fence.set(false);
                fence.set(true);
                barrier.rollback().await.unwrap();
            },
        )
        .await;
        assert!(
            matches!(outcome, Err(PrefixdError::FenceLost)),
            "{outcome:?}"
        );
        assert!(guard.sent().is_none());
        let row = repo
            .get_mitigation(target.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert!(row.deferred_by.is_none());
        assert_eq!(row.expires_at, target.expires_at);
        assert!(
            repo.find_unban_replay(
                POP,
                &event.source,
                event.external_event_id.as_deref().unwrap()
            )
            .await
            .unwrap()
            .is_none()
        );

        // Pending intent recorded for another speaker target is not reused.
        let pending = WithdrawalRequest::new(
            &target,
            false,
            "operator",
            "alice",
            "operator review".into(),
            false,
        )
        .unwrap();
        repo.begin_withdrawal(&pending, None).await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "INSERT INTO speaker_targets (target_id, backend, endpoint, routing_namespace) VALUES ('{0}', 'mock', 'other', 'GLOBAL');
             INSERT INTO speaker_pop_bindings (pop, target_id) VALUES ('{POP}', '{0}')",
            Uuid::new_v4()
        )))
        .execute(&pool)
        .await
        .unwrap();
        let error = repo
            .begin_unban_plan(&event, &UnbanTerms::fixture(&event, POP, &clock), None)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            crate::domain::binding_mismatch().to_string()
        );

        pool.close().await;
        container.rm().await.unwrap();
    }
}

/// Lets a test commit between the two statements of `operations_state`.
#[cfg(test)]
pub(crate) mod snapshot_read_hook {
    use std::sync::Arc;
    use tokio::sync::Notify;

    #[derive(Clone, Default)]
    pub(crate) struct Hook {
        pub(crate) paused: Arc<Notify>,
        pub(crate) resume: Arc<Notify>,
    }

    tokio::task_local! {
        pub(crate) static HOOK: Hook;
    }

    pub(super) async fn pause() {
        if let Ok(hook) = HOOK.try_with(Hook::clone) {
            hook.paused.notify_one();
            hook.resume.notified().await;
        }
    }
}

/// Lets a test act between a credential read's permit and its checkout.
#[cfg(test)]
pub(crate) mod checkout_hook {
    use std::sync::Arc;
    use tokio::sync::Notify;

    /// `paused` fires when the read reaches checkout; it waits for `resume`.
    #[derive(Clone, Default)]
    pub(crate) struct Hook {
        pub(crate) paused: Arc<Notify>,
        pub(crate) resume: Arc<Notify>,
    }

    tokio::task_local! {
        pub(crate) static HOOK: Hook;
    }

    pub(super) async fn pause() {
        if let Ok(hook) = HOOK.try_with(Hook::clone) {
            hook.paused.notify_one();
            hook.resume.notified().await;
        }
    }
}
