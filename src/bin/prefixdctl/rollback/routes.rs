use prefixd::config::OperationMode;
use std::collections::BTreeMap;

use chrono::Duration;
use sqlx::PgConnection;
use uuid::Uuid;

use prefixd::domain::{
    ActionParams, ActionType, AttackVector, BlackholeRule, FlowSpecAction, FlowSpecNlri,
    FlowSpecRule, MatchCriteria, MitigationRoute, MitigationStatus,
};
use prefixd::scrubber::{Diversion, DiversionStatus};

use super::{Report, Result, Time};

const FORCED: &str = "forced";
const SHORTENED: &str = "shortened";
const UNCHANGED: &str = "unchanged";
const PENDING: &str = "pending";
const ABSENT_ON_RESTORE: &str = "absent_on_restore";

const SOURCE_LIVE_ABSENT: &str = "source has live mitigations absent from restored live intent";
const SOURCE_WITHDRAWALS_PENDING: &str = "source withdrawals are pending";
const SOURCE_UNBANS_DEFERRED: &str = "source unbans are still deferred";
const SOURCE_DIVERSIONS_UNDRAINED: &str = "source diversions have not drained";
const ENFORCED_RETIRED: &str = "enforced mitigation retired without speaker deletion";
const HISTORY_INCONSISTENT: &str = "mitigation or withdrawal history is inconsistent";
const DIVERSION_IDENTITY: &str = "diversion identity differs";
const INVALID_DATA: &str = "invalid rollback data";

const SOURCE_MITIGATIONS: &str = r#"
SELECT mitigation_id, pop, created_at, updated_at, expires_at, status,
       origin_mode, scope_hash, victim_ip, vector, action_type,
       match_json, action_params_json, last_event_id,
       customer_id, service_id, schema_version, withdrawn_at, triggering_event_id,
       escalated_from_id, reason, rejection_reason, acknowledged_at, acknowledged_by, signal_group_id,
       CASE WHEN status IN ('active','escalated') THEN deferred_unban_operation_id END AS deferred_unban_operation_id,
       NULL::text AS last_event_source
FROM public.mitigations
ORDER BY mitigation_id
"#;

const TARGET_MITIGATIONS: &str = r#"
SELECT m.mitigation_id, m.pop, m.created_at, m.updated_at, m.expires_at, m.status,
       m.origin_mode, m.scope_hash, m.victim_ip, m.vector, m.action_type,
       m.match_json, m.action_params_json, m.last_event_id,
       m.customer_id, m.service_id, m.schema_version, m.withdrawn_at, m.triggering_event_id,
       m.escalated_from_id, m.reason, m.rejection_reason, m.acknowledged_at, m.acknowledged_by, m.signal_group_id,
       NULL::uuid AS deferred_unban_operation_id,
       e.source AS last_event_source
FROM public.mitigations m
LEFT JOIN public.events e ON e.event_id = m.last_event_id AND m.status IN ('active','escalated')
ORDER BY m.mitigation_id
"#;

const WITHDRAWALS: &str = r#"
SELECT operation_id, mitigation_id, pop, target_id, mitigation_updated_at,
       rule_kind, nlri_hash, rule_json, terminal_status, speaker_delete_required,
       actor_type, actor, reason, detector_source, requested_at, completed_at
FROM public.withdrawal_requests
ORDER BY operation_id
"#;

const DIVERSIONS: &str = r#"
SELECT id, pop, host(victim) AS victim, masklen(victim) AS bits, customer_id,
       profile_id, profile_revision, admission_revision, status, created_at, snapshot_json
FROM public.scrubber_diversions
ORDER BY id
"#;

/// The guarded expiry written for a forced row, also used to report the
/// latest forced deadline. It never moves a deadline later than any of its
/// three inputs and keeps the forced result past a skewed host clock.
pub(super) fn forced_deadline(expiry: Time, created: Time, transaction: Time) -> Time {
    expiry.min(created).min(transaction - Duration::hours(1))
}

// Equality includes every stored 027 column. The two live-only projections
// are NULL for finished history, including retained terminal deferrals.
#[derive(sqlx::FromRow, PartialEq, Eq)]
struct MitigationRow {
    mitigation_id: Uuid,
    customer_id: Option<String>,
    service_id: Option<String>,
    schema_version: i32,
    withdrawn_at: Option<Time>,
    triggering_event_id: Uuid,
    escalated_from_id: Option<Uuid>,
    reason: Option<String>,
    rejection_reason: Option<String>,
    acknowledged_at: Option<Time>,
    acknowledged_by: Option<String>,
    signal_group_id: Option<Uuid>,
    pop: String,
    created_at: Time,
    updated_at: Time,
    expires_at: Time,
    status: String,
    origin_mode: Option<String>,
    scope_hash: String,
    victim_ip: String,
    vector: String,
    action_type: String,
    match_json: String,
    action_params_json: Option<String>,
    last_event_id: Uuid,
    deferred_unban_operation_id: Option<Uuid>,
    last_event_source: Option<String>,
}

impl MitigationRow {
    // Check the write-once pair separately before comparing stored history.
    fn take_acknowledgment(&mut self) -> (Option<Time>, Option<String>) {
        (self.acknowledged_at.take(), self.acknowledged_by.take())
    }

    fn finished(&self) -> bool {
        matches!(self.status.as_str(), "withdrawn" | "expired" | "rejected")
    }

    // Compare admission metadata before projecting the rows onto route intent.
    // Completion sets withdrawn_at and can replace the reason. A detector
    // extension writes a legacy NULL reason back as the empty string.
    fn same_admission(&self, restored: &Self) -> bool {
        self.customer_id == restored.customer_id
            && self.service_id == restored.service_id
            && self.schema_version == restored.schema_version
            && self.triggering_event_id == restored.triggering_event_id
            && self.escalated_from_id == restored.escalated_from_id
            && self.signal_group_id == restored.signal_group_id
            && self.rejection_reason == restored.rejection_reason
            && (self.finished() || self.withdrawn_at == restored.withdrawn_at)
            && (self.status == "withdrawn"
                || self.reason == restored.reason
                || (restored.reason.is_none() && self.reason.as_deref() == Some("")))
    }

    fn parse(self) -> Option<Mitigation> {
        let status: MitigationStatus = self.status.parse().ok()?;
        if status == MitigationStatus::Pending || status.as_str() != self.status {
            return None;
        }
        let origin = match self.origin_mode {
            Some(value) => Some(OperationMode::parse(&value)?),
            None if status.is_active() => return None,
            None => None,
        };
        let vector: AttackVector = self.vector.parse().ok()?;
        let action_type: ActionType = self.action_type.parse().ok()?;
        let match_criteria: MatchCriteria = serde_json::from_str(&self.match_json).ok()?;
        let action_params = match self.action_params_json.as_deref() {
            Some(json) => serde_json::from_str::<ActionParams>(json).ok()?,
            None => ActionParams::default(),
        };
        validate_rule(action_type, &match_criteria, &action_params)?;
        Some(Mitigation {
            pop: self.pop,
            created_at: self.created_at,
            updated_at: self.updated_at,
            expires_at: self.expires_at,
            status,
            origin,
            scope_hash: self.scope_hash,
            victim_ip: self.victim_ip,
            vector,
            match_criteria,
            action_params,
            action_type,
            last_event_id: self.last_event_id,
            last_event_source: self.last_event_source,
        })
    }
}

fn validate_rule(
    action_type: ActionType,
    criteria: &MatchCriteria,
    params: &ActionParams,
) -> Option<()> {
    if action_type == ActionType::Blackhole {
        let rule = params.blackhole.as_ref()?;
        if params.dscp.is_some()
            || params.rate_bps.is_some()
            || !params.injection_owner.is_empty()
            || criteria.dst_prefix.parse::<ipnet::IpNet>().ok()? != rule.prefix
            || criteria.scope.is_some()
            || criteria.src_prefix.is_some()
            || criteria.protocol.is_some()
            || !criteria.dst_ports.is_empty()
            || !criteria.src_ports.is_empty()
            || criteria.packet_length.is_some()
            || criteria.fragment.is_some()
            || criteria.tcp_flags.is_some()
        {
            return None;
        }
        rule.route().ok()?;
    } else {
        if params.blackhole.is_some()
            || (action_type == ActionType::Mark
                && (criteria.scope.is_none() || criteria.dst_prefix.is_empty()))
        {
            return None;
        }
        FlowSpecNlri::from(criteria).validate().ok()?;
        FlowSpecAction {
            action_type,
            dscp: params.dscp,
            rate_bps: params.rate_bps,
        }
        .validate()
        .ok()?;
    }
    Some(())
}
struct Mitigation {
    pop: String,
    created_at: Time,
    updated_at: Time,
    expires_at: Time,
    status: MitigationStatus,
    origin: Option<OperationMode>,
    scope_hash: String,
    victim_ip: String,
    vector: AttackVector,
    match_criteria: MatchCriteria,
    action_params: ActionParams,
    action_type: ActionType,
    last_event_id: Uuid,
    last_event_source: Option<String>,
}

impl Mitigation {
    fn same_immutable(&self, other: &Self) -> bool {
        self.pop == other.pop
            && self.created_at == other.created_at
            && self.origin == other.origin
            && self.scope_hash == other.scope_hash
            && self.victim_ip == other.victim_ip
            && self.vector == other.vector
            && self.match_criteria == other.match_criteria
            && self.action_params == other.action_params
            && self.action_type == other.action_type
    }
}

fn nlri_eq(left: &FlowSpecNlri, right: &FlowSpecNlri) -> bool {
    left.scope == right.scope
        && left.dst_prefix == right.dst_prefix
        && left.src_prefix == right.src_prefix
        && left.protocol == right.protocol
        && left.dst_ports == right.dst_ports
        && left.src_ports == right.src_ports
        && left.fragment == right.fragment
        && left.packet_length == right.packet_length
        && left.tcp_flags == right.tcp_flags
}

fn action_eq(left: &FlowSpecAction, right: &FlowSpecAction) -> bool {
    left.dscp == right.dscp
        && left.action_type == right.action_type
        && left.rate_bps == right.rate_bps
}

fn flow_rule_eq(left: &FlowSpecRule, right: &FlowSpecRule) -> bool {
    nlri_eq(&left.nlri, &right.nlri)
        && left.actions.len() == right.actions.len()
        && left
            .actions
            .iter()
            .zip(&right.actions)
            .all(|(left, right)| action_eq(left, right))
        && left.route_targets == right.route_targets
        && left.owner == right.owner
}

#[derive(sqlx::FromRow, PartialEq, Eq)]
struct Intent {
    operation_id: Uuid,
    mitigation_id: Uuid,
    pop: String,
    target_id: Option<Uuid>,
    mitigation_updated_at: Time,
    rule_kind: String,
    nlri_hash: String,
    rule_json: String,
    terminal_status: String,
    speaker_delete_required: bool,
    actor_type: String,
    actor: String,
    reason: String,
    detector_source: Option<String>,
    requested_at: Time,
}

#[derive(sqlx::FromRow, PartialEq, Eq)]
struct Withdrawal {
    #[sqlx(flatten)]
    intent: Intent,
    completed_at: Option<Time>,
}

impl Intent {
    fn matches_route(&self, m: &Mitigation) -> Option<bool> {
        match self.rule_kind.as_str() {
            "flowspec" => {
                let rule: FlowSpecRule = serde_json::from_str(&self.rule_json).ok()?;
                if rule.nlri_hash() != self.nlri_hash {
                    return None;
                }
                let expected =
                    MitigationRoute::new(m.action_type, &m.match_criteria, &m.action_params)
                        .into_flowspec()
                        .ok()?;
                Some(flow_rule_eq(&rule, &expected))
            }
            "blackhole" => {
                let rule: BlackholeRule = serde_json::from_str(&self.rule_json).ok()?;
                if rule.identity() != self.nlri_hash {
                    return None;
                }
                Some(m.action_params.blackhole.as_ref() == Some(&rule))
            }
            _ => None,
        }
    }
}

#[derive(sqlx::FromRow, PartialEq, Eq)]
struct DiversionRow {
    id: Uuid,
    customer_id: String,
    profile_id: String,
    profile_revision: String,
    pop: String,
    victim: String,
    bits: i32,
    admission_revision: i64,
    status: String,
    created_at: Time,
    snapshot_json: String,
}

fn is_outstanding_status(status: &str) -> bool {
    matches!(status, "pending" | "active" | "withdrawing")
}

fn parse_diversion(row: &DiversionRow) -> Option<Diversion> {
    let diversion: Diversion = serde_json::from_str(&row.snapshot_json).ok()?;
    diversion.validate().ok()?;
    if diversion.id != row.id
        || diversion.customer_id != row.customer_id
        || diversion.profile.id != row.profile_id
        || diversion.profile.revision != row.profile_revision
        || diversion.pop != row.pop
        || diversion.created_at.timestamp_micros() != row.created_at.timestamp_micros()
        || diversion.status.as_str() != row.status.as_str()
    {
        return None;
    }
    if diversion.dry_run != matches!(diversion.status, DiversionStatus::Simulated) {
        return None;
    }
    let revision = i64::try_from(diversion.rule.revision).ok()?;
    if revision != row.admission_revision {
        return None;
    }
    if let Some(return_rule) = &diversion.return_rule {
        let return_revision = i64::try_from(return_rule.revision).ok()?;
        if return_revision != row.admission_revision {
            return None;
        }
    }
    let victim = diversion
        .rule
        .nlri
        .dst_prefix
        .parse::<ipnet::IpNet>()
        .ok()?
        .addr();
    (row.bits == (if victim.is_ipv4() { 32 } else { 128 }) && row.victim == victim.to_string())
        .then_some(diversion)
}

fn diversion_identity_same(left: &Diversion, right: &Diversion) -> bool {
    matches!(
        (left.immutable_snapshot(), right.immutable_snapshot()),
        (Ok(a), Ok(b)) if a == b
    )
}

#[derive(Default)]
struct Inventory {
    mitigations: BTreeMap<Uuid, MitigationRow>,
    // UNIQUE(mitigation_id) and operation_id PRIMARY KEY are both checked.
    requests: BTreeMap<Uuid, Withdrawal>,
    diversions: BTreeMap<Uuid, DiversionRow>,
}

async fn inventory(db: &mut PgConnection, source: bool, out: &mut Report) -> Result<Inventory> {
    let mut inv = Inventory::default();
    let query = if source {
        SOURCE_MITIGATIONS
    } else {
        TARGET_MITIGATIONS
    };
    for row in sqlx::query_as::<_, MitigationRow>(query)
        .fetch_all(&mut *db)
        .await?
    {
        let id = row.mitigation_id;
        if row.deferred_unban_operation_id.is_some() {
            out.block(SOURCE_UNBANS_DEFERRED, Some(id));
        }
        inv.mitigations.insert(id, row);
    }
    for w in sqlx::query_as::<_, Withdrawal>(WITHDRAWALS)
        .fetch_all(&mut *db)
        .await?
    {
        let i = &w.intent;
        let id = i.mitigation_id;
        if source && w.completed_at.is_none() {
            out.block(SOURCE_WITHDRAWALS_PENDING, Some(i.operation_id));
        }
        if !inv.mitigations.contains_key(&id) {
            out.block(HISTORY_INCONSISTENT, Some(id));
        }
        inv.requests.insert(id, w);
    }
    for row in sqlx::query_as::<_, DiversionRow>(DIVERSIONS)
        .fetch_all(&mut *db)
        .await?
    {
        if source && is_outstanding_status(&row.status) {
            out.block(SOURCE_DIVERSIONS_UNDRAINED, Some(row.id));
        }
        inv.diversions.insert(row.id, row);
    }
    // Count the base tables independently of joins and keyed collection.
    let totals: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), count(DISTINCT mitigation_id),
                (SELECT count(*) FROM public.withdrawal_requests),
                (SELECT count(*) FROM public.scrubber_diversions)
         FROM public.mitigations",
    )
    .fetch_one(db)
    .await?;
    if totals.0 != totals.1
        || totals.0 != inv.mitigations.len() as i64
        || totals.2 != inv.requests.len() as i64
        || totals.3 != inv.diversions.len() as i64
    {
        out.block("rollback counts or postconditions differ", None);
    }
    Ok(inv)
}

fn validate(
    row: MitigationRow,
    request: Option<&Withdrawal>,
    bindings: &BTreeMap<String, Uuid>,
    out: &mut Report,
) -> Option<Mitigation> {
    let id = row.mitigation_id;
    let Some(m) = row.parse().filter(|m| bindings.contains_key(&m.pop)) else {
        out.block(INVALID_DATA, Some(id));
        return None;
    };
    if let Some(w) = request {
        let i = &w.intent;
        let route = i.matches_route(&m);
        if i.target_id.is_none() || i.target_id.as_ref() != bindings.get(&i.pop) || route.is_none()
        {
            out.block(INVALID_DATA, Some(i.operation_id));
        }
        let compatible = if w.completed_at.is_some() {
            m.status.as_str() == i.terminal_status
        } else {
            m.status.is_active() && i.mitigation_updated_at == m.updated_at
        };
        if !compatible || i.pop != m.pop || route != Some(true) {
            out.block(HISTORY_INCONSISTENT, Some(id));
        }
    }
    Some(m)
}

fn compare_diversions(
    mut source: BTreeMap<Uuid, DiversionRow>,
    target: BTreeMap<Uuid, DiversionRow>,
    bindings: &BTreeMap<String, Uuid>,
    out: &mut Report,
) {
    for (id, old) in target {
        let Some(new) = source.remove(&id) else {
            out.block(DIVERSION_IDENTITY, Some(id));
            if is_outstanding_status(&old.status)
                && (!bindings.contains_key(&old.pop) || parse_diversion(&old).is_none())
            {
                out.block(INVALID_DATA, Some(id));
            }
            continue;
        };
        if !is_outstanding_status(&old.status) && !is_outstanding_status(&new.status) {
            if new != old {
                out.block(DIVERSION_IDENTITY, Some(id));
            }
            continue;
        }
        let valid =
            |row: &DiversionRow| parse_diversion(row).filter(|d| bindings.contains_key(&d.pop));
        match (valid(&old), valid(&new)) {
            (Some(old), Some(new))
                if old.status.outstanding()
                    && new.status == DiversionStatus::Withdrawn
                    && diversion_identity_same(&old, &new) => {}
            (Some(_), Some(_)) => out.block(DIVERSION_IDENTITY, Some(id)),
            _ => out.block(INVALID_DATA, Some(id)),
        }
    }
    let mut absent = 0;
    for (id, row) in source {
        if !is_outstanding_status(&row.status) {
            absent += 1;
        } else if !bindings.contains_key(&row.pop) || parse_diversion(&row).is_none() {
            out.block(INVALID_DATA, Some(id));
        }
    }
    out.count("diversions_absent_on_restore", absent);
}

pub(super) async fn compare(
    s: &mut PgConnection,
    t: &mut PgConnection,
    bindings: &BTreeMap<String, Uuid>,
    now: Time,
    transaction: Time,
    out: &mut Report,
) -> Result<()> {
    let source = inventory(s, true, out).await?;
    let mut target = inventory(t, false, out).await?;
    compare_diversions(source.diversions, target.diversions, bindings, out);
    for key in [FORCED, SHORTENED, UNCHANGED, PENDING, ABSENT_ON_RESTORE] {
        out.count(key, 0);
    }
    let mut absent_requests = 0;
    let mut acknowledgments_lost = 0;
    for (id, mut new) in source.mitigations {
        let mut old = target.mitigations.remove(&id);
        // A first acknowledgment can land even after withdrawal or expiry.
        // Neither an extension nor completion can change an existing pair.
        let acknowledgment = new.take_acknowledgment();
        if let Some(row) = &mut old {
            let restored = row.take_acknowledgment();
            if acknowledgment != restored {
                if restored == (None, None)
                    && matches!(acknowledgment, (Some(_), Some(_)))
                    && row.status != "rejected"
                    && new.status != "rejected"
                {
                    acknowledgments_lost += 1;
                } else {
                    out.block(HISTORY_INCONSISTENT, Some(id));
                }
            }
        } else if acknowledgment.0.is_some() {
            acknowledgments_lost += 1;
        }
        let request = source.requests.get(&id);
        let restored = target.requests.get(&id);
        // A finished pair is evidence, not intent to replay. A pending
        // operation on either side still requires a valid, bound route.
        if new.finished()
            && old.as_ref().is_none_or(MitigationRow::finished)
            && request.is_none_or(|w| w.completed_at.is_some())
            && restored.is_none_or(|w| w.completed_at.is_some())
        {
            if let Some(old) = old {
                if new != old || request != restored {
                    out.block(HISTORY_INCONSISTENT, Some(id));
                }
            } else {
                absent_requests += usize::from(request.is_some());
                // Never echo an unchecked historical POP from a retired binding.
                let pop = if bindings.contains_key(&new.pop) {
                    &new.pop
                } else {
                    "(unbound)"
                };
                out.route(pop, ABSENT_ON_RESTORE);
            }
            continue;
        }
        if restored.is_some_and(|old| {
            !request.is_some_and(|new| {
                new.intent == old.intent
                    && new.completed_at.is_some()
                    && (old.completed_at.is_none() || old.completed_at == new.completed_at)
            })
        }) {
            out.block(HISTORY_INCONSISTENT, Some(id));
        }
        if old.as_ref().is_some_and(|row| !new.same_admission(row)) {
            out.block(HISTORY_INCONSISTENT, Some(id));
        }
        let new = validate(new, request, bindings, out);
        let old = old.and_then(|row| validate(row, restored, bindings, out));
        let Some(new) = new else { continue };
        if new.status.is_active() && !old.as_ref().is_some_and(|m| m.status.is_active()) {
            out.block(SOURCE_LIVE_ABSENT, Some(id));
        }
        let Some(old) = old else { continue };
        if !new.same_immutable(&old)
            || (old.status != new.status && (!old.status.is_active() || new.status.is_active()))
        {
            out.block(HISTORY_INCONSISTENT, Some(id));
        }
        if !old.status.is_active() {
            continue;
        }
        if restored.is_some_and(|w| w.completed_at.is_none()) {
            out.route(&old.pop, PENDING);
        }
        if !new.status.is_active() {
            let Some(w) = request.filter(|w| w.completed_at.is_some()) else {
                out.block(HISTORY_INCONSISTENT, Some(id));
                continue;
            };
            if !w.intent.speaker_delete_required && old.origin == Some(OperationMode::Enforced) {
                out.block(ENFORCED_RETIRED, Some(id));
            }
        }
        if !new.status.is_active() || new.expires_at <= now || old.expires_at <= now {
            out.route(&old.pop, FORCED);
            out.force(forced_deadline(old.expires_at, old.created_at, transaction));
        } else {
            out.route(
                &old.pop,
                if new.expires_at < old.expires_at {
                    SHORTENED
                } else {
                    UNCHANGED
                },
            );
            // The host adapter selects by victim. Alertmanager and total-hostgroup
            // resolve one episode. A missing event cannot rule that out.
            if old.last_event_id != new.last_event_id
                && old.last_event_source.as_deref() != Some("fastnetmon")
            {
                out.warn(&old.pop, id);
            }
        }
    }
    out.count("withdrawals_absent_on_restore", absent_requests);
    out.count("acknowledgments_lost", acknowledgments_lost);
    for (id, row) in target.mitigations {
        out.block(HISTORY_INCONSISTENT, Some(id));
        let request = target.requests.get(&id);
        if !row.finished() || request.is_some_and(|w| w.completed_at.is_none()) {
            validate(row, request, bindings, out);
        }
    }
    Ok(())
}
