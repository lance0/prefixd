use prefixd::config::OperationMode;
use std::collections::BTreeMap;

use chrono::Duration;
use sqlx::PgConnection;
use uuid::Uuid;

use prefixd::bgp::GuardedRule;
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
       deferred_unban_operation_id, NULL::text AS last_event_source
FROM public.mitigations
ORDER BY mitigation_id
"#;

const TARGET_MITIGATIONS: &str = r#"
SELECT m.mitigation_id, m.pop, m.created_at, m.updated_at, m.expires_at, m.status,
       m.origin_mode, m.scope_hash, m.victim_ip, m.vector, m.action_type,
       m.match_json, m.action_params_json, m.last_event_id,
       NULL::uuid AS deferred_unban_operation_id,
       e.source AS last_event_source
FROM public.mitigations m
LEFT JOIN public.events e ON e.event_id = m.last_event_id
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
SELECT id, pop, host(victim) AS victim, masklen(victim) AS bits, admission_revision, status, created_at, snapshot_json
FROM public.scrubber_diversions
ORDER BY id
"#;

/// The guarded expiry written for a forced row, also used to report the
/// latest forced deadline. It never moves a deadline later than any of its
/// three inputs and keeps the forced result past a skewed host clock.
pub(super) fn forced_deadline(expiry: Time, created: Time, transaction: Time) -> Time {
    expiry.min(created).min(transaction - Duration::hours(1))
}

#[derive(sqlx::FromRow)]
struct MitigationRow {
    mitigation_id: Uuid,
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

fn guarded_rule_eq(left: &GuardedRule, right: &GuardedRule) -> bool {
    nlri_eq(&left.nlri, &right.nlri)
        && left.route_targets == right.route_targets
        && left.target == right.target
        && left.redirect_route_target == right.redirect_route_target
        && left.owner == right.owner
        && left.revision == right.revision
        && left.export_community == right.export_community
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

#[derive(sqlx::FromRow)]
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

#[derive(sqlx::FromRow)]
struct DiversionRow {
    id: Uuid,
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
    left.pop == right.pop
        && left.created_at == right.created_at
        && left.controller_incarnation == right.controller_incarnation
        && left.controller_epoch == right.controller_epoch
        && left.customer_id == right.customer_id
        && left.profile == right.profile
        && left.expires_at == right.expires_at
        && left.dry_run == right.dry_run
        && guarded_rule_eq(&left.rule, &right.rule)
        && match (&left.return_rule, &right.return_rule) {
            (None, None) => true,
            (Some(left), Some(right)) => guarded_rule_eq(left, right),
            _ => false,
        }
}

#[derive(Default)]
struct Inventory {
    mitigations: BTreeMap<Uuid, Mitigation>,
    // UNIQUE(mitigation_id) and operation_id PRIMARY KEY are both checked.
    requests: BTreeMap<Uuid, Withdrawal>,
    diversions: BTreeMap<Uuid, Diversion>,
}

async fn inventory(
    db: &mut PgConnection,
    source: bool,
    bindings: &BTreeMap<String, Uuid>,
    out: &mut Report,
) -> Result<Inventory> {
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
        if row.deferred_unban_operation_id.is_some()
            && matches!(row.status.as_str(), "active" | "escalated")
        {
            out.block(SOURCE_UNBANS_DEFERRED, Some(id));
        }
        if let Some(m) = row.parse().filter(|m| bindings.contains_key(&m.pop)) {
            inv.mitigations.insert(id, m);
        } else {
            out.block(INVALID_DATA, Some(id));
        }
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
        let Some(m) = inv.mitigations.get(&id) else {
            out.block(HISTORY_INCONSISTENT, Some(id));
            continue;
        };
        let route = i.matches_route(m);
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
        inv.requests.insert(id, w);
    }
    for row in sqlx::query_as::<_, DiversionRow>(DIVERSIONS)
        .fetch_all(&mut *db)
        .await?
    {
        if source && is_outstanding_status(&row.status) {
            out.block(SOURCE_DIVERSIONS_UNDRAINED, Some(row.id));
        }
        if let Some(d) = parse_diversion(&row).filter(|d| bindings.contains_key(&d.pop)) {
            inv.diversions.insert(row.id, d);
        } else {
            out.block(INVALID_DATA, Some(row.id));
        }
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

pub(super) async fn compare(
    s: &mut PgConnection,
    t: &mut PgConnection,
    bindings: &BTreeMap<String, Uuid>,
    now: Time,
    transaction: Time,
    out: &mut Report,
) -> Result<()> {
    let source = inventory(s, true, bindings, out).await?;
    let target = inventory(t, false, bindings, out).await?;
    for (&id, old) in &target.diversions {
        let expected = if old.status.outstanding() {
            DiversionStatus::Withdrawn
        } else {
            old.status
        };
        if !source
            .diversions
            .get(&id)
            .is_some_and(|new| new.status == expected && diversion_identity_same(old, new))
        {
            out.block(DIVERSION_IDENTITY, Some(id));
        }
    }
    // A restored pending delete must have completed on S as the same operation.
    // Never compare its original revision with the source's terminal update.
    for (&id, old) in &target.requests {
        if !source.requests.get(&id).is_some_and(|new| {
            new.intent == old.intent
                && new.completed_at.is_some()
                && (old.completed_at.is_none() || old.completed_at == new.completed_at)
        }) {
            out.block(HISTORY_INCONSISTENT, Some(id));
        }
    }
    for key in [FORCED, SHORTENED, UNCHANGED, PENDING, ABSENT_ON_RESTORE] {
        out.count(key, 0);
    }
    for (&id, new) in &source.mitigations {
        let old = target.mitigations.get(&id);
        if new.status.is_active() && !old.is_some_and(|m| m.status.is_active()) {
            out.block(SOURCE_LIVE_ABSENT, Some(id));
        } else if old.is_none() {
            out.route(&new.pop, ABSENT_ON_RESTORE);
        }
    }
    for (&id, old) in &target.mitigations {
        let Some(new) = source.mitigations.get(&id) else {
            out.block(HISTORY_INCONSISTENT, Some(id));
            continue;
        };
        if !new.same_immutable(old)
            || (old.status != new.status && (!old.status.is_active() || new.status.is_active()))
        {
            out.block(HISTORY_INCONSISTENT, Some(id));
        }
        if !old.status.is_active() {
            continue;
        }
        if target
            .requests
            .get(&id)
            .is_some_and(|w| w.completed_at.is_none())
        {
            out.route(&old.pop, PENDING);
        }
        if !new.status.is_active() {
            let Some(w) = source
                .requests
                .get(&id)
                .filter(|w| w.completed_at.is_some())
            else {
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
    Ok(())
}
