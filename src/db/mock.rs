use async_trait::async_trait;
use jiff::Timestamp;
use std::collections::HashMap;
use std::sync::Mutex;
use uuid::Uuid;

use super::{
    GlobalStats, ListParams, MitigationListParams, MitigationListRow, MitigationSort,
    NotificationPreferences, PendingWithdrawal, PopInfo, PopStats, QuotaUsage, RepositoryTrait,
    SafelistEntry, TimeseriesBucket, WithdrawalBacklog,
};
use crate::correlation::engine::{
    CorroboratingSignal, EventDimensions, SignalGroup, SignalGroupEvent, SignalGroupFilter,
    SignalGroupStatus,
};
use crate::domain::{
    AccessWriter, ActingSession, ApiToken, AttackEvent, AutomationControl, AutomationGate,
    ClaimedOidcLogin, Mitigation, MitigationStatus, NewOidcGrant, NewOidcLogin, OidcGrant,
    Operator, OperatorRole, PausedEvent, Sha256Hash, SsoAccount, WithdrawalBatchOutcome,
    WithdrawalConflict, WithdrawalRequest,
};
use crate::error::{ConflictCause, PrefixdError, Result, UnauthorizedCause};
use crate::observability::AuditEntry;

mod renewal;

#[derive(Default)]
struct MockSpeakerBindings {
    targets: Vec<(Uuid, crate::domain::SpeakerTarget)>,
    pops: HashMap<String, Uuid>,
}

/// The attack columns of one ban event (ADR 045).
#[derive(Clone)]
struct StoredAttack {
    mode: crate::config::OperationMode,
    refused: i32,
    ended: Option<(Timestamp, crate::domain::AttackEnd)>,
    // Admission checks for any recorded unban, even if another end won.
    recorded_unban: bool,
}

/// The rules that an unban decides on, the open attacks that it ends and the rules
/// that stay for another one.
struct UnbanSelection {
    rules: Vec<Uuid>,
    ending: Vec<Uuid>,
    kept: Option<Vec<Uuid>>,
}

#[derive(Default)]
struct StoredUnban {
    pop: String,
    targets: Vec<Uuid>,
    deferred: Vec<Uuid>,
    kept: Option<Vec<Uuid>>,
    deferred_operations: Vec<Uuid>,
}

pub struct MockRepository {
    speaker_bindings: Mutex<MockSpeakerBindings>,
    events: Mutex<Vec<AttackEvent>>,
    attacks: Mutex<HashMap<Uuid, StoredAttack>>,
    /// Every read of open attacks fails, as an unavailable database does.
    pub fail_attack_reads: std::sync::atomic::AtomicBool,
    /// Every separate write of an attack's end fails.
    pub fail_attack_ends: std::sync::atomic::AtomicBool,
    /// Each stored unban's replay record: its POP and targets, by event ID.
    unban_replays: Mutex<HashMap<Uuid, StoredUnban>>,
    /// Every unban replay write fails, as an unavailable database does.
    pub fail_unban_records: std::sync::atomic::AtomicBool,
    pub observed_rules: Mutex<Vec<crate::domain::ObservedRule>>,
    pub observed_totals: Mutex<crate::domain::ObservedTotals>,
    /// The next writes of observed rules fail, this many of them.
    pub fail_observed_writes: Mutex<usize>,
    /// Runs before the next live read for an observation.
    #[cfg(test)]
    pub before_observation: Mutex<Option<std::sync::Arc<MockPause>>>,
    #[cfg(test)]
    pub before_upstream_change: Mutex<Option<std::sync::Arc<MockPause>>>,
    #[cfg(test)]
    pub fail_upstream_commit: std::sync::atomic::AtomicBool,
    /// Every event outcome write fails.
    pub fail_event_outcomes: std::sync::atomic::AtomicBool,
    /// Runs after an unban plan committed and before its acknowledgement.
    #[cfg(test)]
    pub after_unban_commit: Mutex<Option<std::sync::Arc<MockPause>>>,
    /// Runs after an unban's replay lookup was read and before it returns.
    #[cfg(test)]
    pub after_unban_lookup: Mutex<Option<std::sync::Arc<MockPause>>>,
    /// Runs after an unban plan's writes, before its last fence check.
    #[cfg(test)]
    pub before_unban_commit: MockHook,
    /// Runs before an unban selects its rules, as a writer that PostgreSQL's
    /// row locks make it wait for.
    #[cfg(test)]
    pub before_unban_selection: MockHook,
    /// Runs after a withdrawal's checks, before its last fence check.
    #[cfg(test)]
    pub before_withdrawal_commit: MockHook,
    /// Runs right before a withdrawal completion's last fence check.
    #[cfg(test)]
    pub before_withdrawal_finish: MockHook,
    /// Runs once the next withdrawal completion committed, before it returns.
    #[cfg(test)]
    pub after_withdrawal_finish: MockHook,
    /// Runs inside the next read of a POP's FlowSpec count.
    #[cfg(test)]
    pub on_quota_read: MockHook,
    /// Runs as the next read of one pending withdrawal starts.
    #[cfg(test)]
    pub on_pending_read: MockHook,
    /// Runs as the next due-expiry read for the on-time tick starts.
    #[cfg(test)]
    pub on_expiry_read: MockHook,
    #[cfg(test)]
    pub before_expiry_read: Mutex<Option<std::sync::Arc<MockPause>>>,
    /// Runs as the next admission starts, before its checks.
    #[cfg(test)]
    pub before_admission: MockHook,
    /// Runs right before the last fence check of the next admission, of a
    /// mitigation or a diversion.
    #[cfg(test)]
    pub before_admission_commit: MockHook,
    /// Runs right before the last fence check of a detector extension.
    #[cfg(test)]
    pub before_extension_commit: MockHook,
    /// Runs right before the last fence check of the next diversion save with
    /// its audit action. An error fails that save, as a lost database does.
    #[cfg(test)]
    pub before_diversion_commit: MockSaveHook,
    /// Runs once the next diversion save with its audit action committed, before
    /// it returns.
    #[cfg(test)]
    pub after_diversion_commit: MockSaveHook,
    /// Runs inside the next read of one diversion or of all, before the rows are read.
    #[cfg(test)]
    pub on_diversion_read: MockHook,
    /// Runs once the next admission, of a mitigation or a diversion, committed,
    /// before it returns.
    #[cfg(test)]
    pub after_admission: MockHook,
    /// Runs inside the next read of one address's mitigations.
    #[cfg(test)]
    pub on_history_read: MockHook,
    /// Runs inside the next ban lookup by external ID.
    #[cfg(test)]
    pub on_ban_lookup: MockHook,
    /// Runs inside the next direct audit write.
    #[cfg(test)]
    pub on_audit: MockHook,
    /// COMMIT was sent, rolled back, and the caller saw only an error.
    #[cfg(test)]
    pub fail_unban_commit: std::sync::atomic::AtomicBool,
    /// Runs inside the next safelist lookup, as time or the fence moves on.
    #[cfg(test)]
    pub on_safelist_read: MockHook,
    /// Runs after the next read of a POP's owners, before it returns.
    #[cfg(test)]
    pub on_owner_read: MockHook,
    /// The next POP active-mitigation read pauses before reading its snapshot.
    #[cfg(test)]
    pub before_active_read: Mutex<Option<std::sync::Arc<MockPause>>>,
    /// The next POP active-mitigation read pauses after reading its snapshot,
    /// before returning it.
    #[cfg(test)]
    pub after_active_read: Mutex<Option<std::sync::Arc<MockPause>>>,
    /// Completed POP active-mitigation reads, for controlled tests.
    #[cfg(test)]
    pub active_pop_reads: std::sync::atomic::AtomicUsize,
    /// An unban plan commits, but its acknowledgement is lost.
    #[cfg(test)]
    pub lose_unban_ack: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub after_event_insert: Mutex<Option<std::sync::Arc<MockPause>>>,
    #[cfg(test)]
    pub before_attack_read: Mutex<Option<std::sync::Arc<MockPause>>>,
    /// Between the read of attacks and its answer.
    #[cfg(test)]
    pub after_attack_read: Mutex<Option<std::sync::Arc<MockPause>>>,
    #[cfg(test)]
    pub before_event_outcome: Mutex<Option<std::sync::Arc<MockPause>>>,
    #[cfg(test)]
    pub fail_ban_reads: std::sync::atomic::AtomicBool,
    /// Every unban replay lookup and live-by-victim read fails.
    pub fail_unban_reads: std::sync::atomic::AtomicBool,
    /// Recording withdrawal intent for this mitigation fails, as a storage
    /// error does.
    pub fail_withdrawal_begin: Mutex<Option<Uuid>>,
    /// Reading this mitigation row fails, as a storage error does.
    #[cfg(test)]
    pub fail_mitigation_read: Mutex<Option<Uuid>>,
    /// Every account change fails before it changes anything, as a failed
    /// audit write does.
    pub fail_account_audit: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    mitigation_reads: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    pending_reads: std::sync::atomic::AtomicUsize,
    /// Due-expiry reads made by the on-time tick, for controlled tests.
    #[cfg(test)]
    pub expiry_reads: std::sync::atomic::AtomicUsize,
    /// Count ban-path writes at entry, before any seeded failure or fence check.
    #[cfg(test)]
    ban_writes: std::sync::atomic::AtomicUsize,
    /// Withdrawal intent write attempts, including seeded failures.
    #[cfg(test)]
    pub withdrawal_begin_attempts: std::sync::atomic::AtomicUsize,
    /// Every bounded expiry-window read fails, as an unavailable database does.
    #[cfg(test)]
    pub fail_expiry_reads: std::sync::atomic::AtomicBool,
    /// How many times expired sign-ins were cleaned up, and how many of the
    /// first of those fail.
    #[cfg(test)]
    pub oidc_cleanups: std::sync::atomic::AtomicUsize,
    /// Pending sign-ins, so tests can start and claim one. They never expire.
    #[cfg(test)]
    pub oidc_logins: Mutex<Vec<NewOidcLogin>>,
    #[cfg(test)]
    pub failing_oidc_cleanups: std::sync::atomic::AtomicUsize,
    /// Every safelist lookup fails, as an unavailable database does.
    #[cfg(test)]
    pub fail_safelist: std::sync::atomic::AtomicBool,
    /// Every FlowSpec quota/rate snapshot read fails.
    #[cfg(test)]
    pub fail_quota_reads: std::sync::atomic::AtomicBool,
    /// The creation-rate snapshot fails independently of active quota reads.
    #[cfg(test)]
    pub fail_creation_rate_reads: std::sync::atomic::AtomicBool,
    /// Every active-mitigation inventory read fails.
    #[cfg(test)]
    pub fail_active_reads: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) stall_active_count: std::sync::atomic::AtomicBool,
    /// Every operations-incident read fails, as an unavailable database does.
    #[cfg(test)]
    pub fail_operations_reads: std::sync::atomic::AtomicBool,
    /// Every operations-incident read waits forever.
    #[cfg(test)]
    pub stall_operations_reads: std::sync::atomic::AtomicBool,
    /// The next operations-incident read pauses before it answers.
    #[cfg(test)]
    pub during_operations_read: Mutex<Option<std::sync::Arc<MockPause>>>,
    /// The next active-quota usage snapshot pauses before it answers.
    #[cfg(test)]
    pub during_quota_usage: Mutex<Option<std::sync::Arc<MockPause>>>,
    #[cfg(test)]
    pub during_token_expiry: Mutex<Option<std::sync::Arc<MockPause>>>,
    /// The next health active-mitigation count pauses before it answers.
    #[cfg(test)]
    pub during_health_count: Mutex<Option<std::sync::Arc<MockPause>>>,
    /// Every operations-incident write fails before COMMIT.
    #[cfg(test)]
    pub fail_operations_writes: std::sync::atomic::AtomicBool,
    /// Writes for this incident class fail before COMMIT; the sibling class still commits.
    #[cfg(test)]
    pub fail_operations_write_kind: Mutex<Option<crate::domain::OperationsIncidentKind>>,
    /// One-shot callback executed during `record_operations_degraded` for the matching class
    /// right after the write commits and before the call returns.
    #[cfg(test)]
    pub on_operations_write: MockKindHook,
    /// The next degraded upsert commits, then reports an error, as a lost COMMIT
    /// acknowledgement does.
    #[cfg(test)]
    pub lose_operations_upsert_ack: std::sync::atomic::AtomicBool,
    /// The next resolve commits, then reports an error, as a lost COMMIT
    /// acknowledgement does.
    #[cfg(test)]
    pub lose_operations_resolve_ack: std::sync::atomic::AtomicBool,
    /// Highest migration the health read reports.
    #[cfg(test)]
    pub applied_schema: Mutex<Option<i32>>,
    /// Delay the health active-mitigation count read for a peer-time test.
    #[cfg(test)]
    pub health_count_delay: Mutex<std::time::Duration>,
    #[cfg(test)]
    pub health_count_started: tokio::sync::Notify,
    /// Every withdrawal-ledger read fails, as an unavailable database does.
    #[cfg(test)]
    pub fail_pending_reads: std::sync::atomic::AtomicBool,
    /// Simulate transactional audit failure before committing an expiry change.
    #[cfg(test)]
    pub fail_extension_audit: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub fail_diversion_reads: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub fail_diversion_saves: std::sync::atomic::AtomicBool,
    /// Every API token read fails, as an unavailable database does.
    #[cfg(test)]
    pub fail_token_reads: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub token_reads: std::sync::atomic::AtomicUsize,
    /// How long a session or token lookup takes, as with a slow database.
    #[cfg(test)]
    pub lookup_delay: Mutex<std::time::Duration>,
    /// Every `last_used_at` stamp fails.
    #[cfg(test)]
    pub fail_token_touches: std::sync::atomic::AtomicBool,
    mitigations: Mutex<Vec<Mitigation>>,
    diversions: Mutex<Vec<crate::scrubber::Diversion>>,
    diversion_revision: std::sync::atomic::AtomicU64,
    withdrawals: Mutex<Vec<WithdrawalRequest>>,
    #[cfg(test)]
    pub history_reads: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    pub fail_history: std::sync::atomic::AtomicBool,
    pub(crate) safelist: Mutex<Vec<SafelistEntry>>,
    audit: Mutex<Vec<AuditEntry>>,
    operators: Mutex<Vec<Operator>>,
    api_tokens: Mutex<Vec<(ApiToken, [u8; 32])>>,
    notification_prefs: Mutex<HashMap<Uuid, NotificationPreferences>>,
    signal_groups: Mutex<Vec<SignalGroup>>,
    signal_group_events: Mutex<Vec<MockGroupEventLink>>,
    corroborating_signals: Mutex<Vec<CorroboratingSignal>>,
    automation: Mutex<HashMap<String, AutomationControl>>,
    /// POP, pause revision and event of each ban a pause refused.
    paused_events: Mutex<Vec<(String, i64, Uuid)>>,
    operations_incidents: Mutex<Vec<crate::domain::OperationsIncident>>,
    router_session_peers:
        Mutex<std::collections::BTreeMap<(String, Uuid, String), crate::domain::RouterSessionPeer>>,
    #[cfg(test)]
    pub operations_write_count: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
#[derive(Default)]
pub struct MockPause {
    pub entered: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

#[cfg(test)]
pub type MockHook = Mutex<Option<Box<dyn FnOnce() + Send>>>;

#[cfg(test)]
pub type MockKindHook = Mutex<
    Option<(
        crate::domain::OperationsIncidentKind,
        Box<dyn FnOnce() + Send>,
    )>,
>;

/// A diversion save's audit action and what happens around its commit.
#[cfg(test)]
pub type MockSaveHook = Mutex<Option<(&'static str, Box<dyn FnOnce() -> Result<()> + Send>)>>;

#[cfg(test)]
fn run_save_hook(hook: &MockSaveHook, action: &str) -> Result<()> {
    let due = hook
        .lock()
        .unwrap()
        .take_if(|(expected, _)| *expected == action);
    due.map_or(Ok(()), |(_, hook)| hook())
}

/// Takes the hook out first, so it may call back into the repository.
#[cfg(test)]
fn run_once(hook: &MockHook) {
    let hook = hook.lock().unwrap().take();
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
async fn pause_once(pause: &Mutex<Option<std::sync::Arc<MockPause>>>) {
    let pause = pause.lock().unwrap().take();
    if let Some(pause) = pause {
        pause.entered.notify_one();
        pause.release.notified().await;
    }
}

/// Mock-only junction-table row:
/// (group_id, event_id, source_weight, is_corroborating,
///  denorm_source, denorm_confidence, denorm_ingested_at).
type MockGroupEventLink = (
    Uuid,
    Uuid,
    f32,
    bool,
    Option<String>,
    Option<f32>,
    Option<jiff::Timestamp>,
);

/// PostgreSQL's `inet &&`.
fn safelist_overlaps(prefix: &str, target: &str) -> Result<bool> {
    use ipnet::IpNet;
    let parse = |text: &str| -> Result<IpNet> {
        text.parse::<IpNet>()
            .or_else(|_| text.parse::<std::net::IpAddr>().map(IpNet::from))
            .map(|prefix| prefix.trunc())
            .map_err(|_| PrefixdError::InvalidRequest("invalid safelist address or prefix".into()))
    };
    let (prefix, target) = (parse(prefix)?, parse(target)?);
    Ok(target.contains(&prefix) || prefix.contains(&target))
}

/// `live_rule_sql!` of the PostgreSQL repository.
fn is_live(rule: &Mitigation, withdrawals: &[WithdrawalRequest], now: Timestamp) -> bool {
    rule.is_active()
        && rule.expires_at > now
        && !withdrawals.iter().any(|request| {
            request.mitigation_id == rule.mitigation_id && request.completed_at.is_none()
        })
}

fn is_incoming(event: &AttackEvent) -> bool {
    event
        .raw_details
        .as_ref()
        .and_then(|v| v.pointer("/_prefixd/direction"))
        .is_some_and(|d| d == "incoming")
}

fn record_ban_mitigation(events: &mut [AttackEvent], event_id: Uuid, mitigation_id: Uuid) {
    if let Some(event) = events.iter_mut().find(|event| {
        event.event_id == event_id
            && event.action == "ban"
            && matches!(
                event.outcome.outcome,
                crate::domain::EventOutcome::NotRecorded | crate::domain::EventOutcome::Failed
            )
    }) && !event
        .outcome
        .outcome_mitigation_ids
        .contains(&mitigation_id)
    {
        event.outcome.outcome_mitigation_ids.push(mitigation_id);
    }
}

impl MockRepository {
    /// Match the event read's ORDER BY at, cause, including a paired unban
    /// received before the ban itself.
    fn attack_end(
        attack: &StoredAttack,
        ban: &AttackEvent,
        events: &[AttackEvent],
        unbans: &HashMap<Uuid, StoredUnban>,
    ) -> Option<(Timestamp, crate::domain::AttackEnd)> {
        let paired = Self::own_unban(ban, events, unbans)
            .map(|unban| (unban.ingested_at, crate::domain::AttackEnd::Unban));
        attack
            .ended
            .into_iter()
            .chain(paired)
            .min_by_key(|(at, by)| (*at, by.as_str()))
    }

    fn own_unban<'a>(
        ban: &AttackEvent,
        events: &'a [AttackEvent],
        unbans: &HashMap<Uuid, StoredUnban>,
    ) -> Option<&'a AttackEvent> {
        // An empty ID is none.
        ban.external_event_id
            .as_deref()
            .filter(|id| !id.is_empty())?;
        events
            .iter()
            .filter(|unban| {
                unban.source == ban.source
                    && unban.external_event_id == ban.external_event_id
                    && unban.victim_ip == ban.victim_ip
                    && unban.ingested_at >= ban.ingested_at - crate::domain::MAX_ATTACK_AGE
                    && (unbans.get(&unban.event_id))
                        .is_some_and(|stored| Some(&stored.pop) == ban.ban_admission_pop.as_ref())
            })
            .min_by_key(|unban| unban.ingested_at)
    }

    /// The body of `list_live_by_victim_and_source`.
    fn live_rules_of_source(
        &self,
        victim_ip: &str,
        pop: &str,
        source: &str,
        selection: super::LiveRules,
    ) -> Vec<Mitigation> {
        // Take the rule snapshot first. Every referenced event already exists.
        let mut found: Vec<_> = self
            .mitigations
            .lock()
            .unwrap()
            .iter()
            .filter(|m| {
                crate::domain::same_victim(&m.victim_ip, victim_ip) && m.pop == pop && m.is_active()
            })
            .cloned()
            .collect();
        let from_source: HashMap<Uuid, _> = self
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.source == source)
            .map(|e| {
                let incoming = selection == super::LiveRules::OutgoingUnban && is_incoming(e);
                (
                    e.event_id,
                    (e.attack_vector(), e.external_event_id.clone(), incoming),
                )
            })
            .collect();
        found.retain(|m| from_source.contains_key(&m.triggering_event_id));
        if selection == super::LiveRules::OutgoingUnban {
            found.retain(|m| {
                let (_, _, incoming) = from_source
                    .get(&m.last_event_id)
                    .unwrap_or_else(|| &from_source[&m.triggering_event_id]);
                !incoming
            });
        } else if selection == super::LiveRules::Resolvable {
            found.retain(|m| {
                from_source
                    .get(&m.last_event_id)
                    .is_some_and(|(vector, id, _)| {
                        vector.unban_selects(m.vector)
                            && id
                                .as_deref()
                                .filter(|id| !id.is_empty())
                                .is_none_or(|id| self.stored_unban(pop, source, id).is_none())
                    })
            });
            let attacks = self.attacks.lock().unwrap();
            found.retain(|m| {
                attacks
                    .get(&m.last_event_id)
                    .is_none_or(|attack| attack.ended.is_none())
            });
        }
        found.sort_by_key(|m| (m.created_at, m.mitigation_id));
        found
    }

    fn latest_ban(&self, source: &str, external_id: &str) -> Option<AttackEvent> {
        let events = self.events.lock().unwrap();
        events
            .iter()
            .rev() // Most recent first
            .find(|e| {
                e.source == source
                    && e.external_event_id.as_deref() == Some(external_id)
                    && e.action == "ban"
            })
            .cloned()
    }

    /// `unban_selection_on` of the PostgreSQL repository.
    fn unban_selection(
        &self,
        event: &AttackEvent,
        terms: &crate::domain::UnbanTerms<'_>,
        policy: Option<&crate::domain::AttackPolicy>,
        now: Timestamp,
    ) -> UnbanSelection {
        let unban = &terms.ends;
        let filter = if unban.outgoing {
            super::LiveRules::OutgoingUnban
        } else {
            super::LiveRules::All
        };
        let mut rules =
            self.live_rules_of_source(&unban.victim_ip, &unban.pop, &unban.source, filter);
        rules.retain(|rule| unban.vector.unban_selects(rule.vector));
        let episode_ban = unban
            .episode
            .as_deref()
            .and_then(|id| self.latest_ban(&unban.source, id))
            .map(|ban| ban.event_id);
        let matches_fingerprint = |ban: &AttackEvent| {
            unban
                .fingerprint_end
                .as_ref()
                .is_some_and(|fp| fp.matches(ban.external_event_id.as_deref()))
        };
        if unban.episode.is_some() {
            let events = self.events.lock().unwrap();
            rules.retain(|rule| {
                Some(rule.last_event_id) == episode_ban
                    || events.iter().any(|ban| {
                        ban.event_id == rule.last_event_id
                            && ban.action == "ban"
                            && ban.source == unban.source
                            && (ban.ban_admission_pop.as_deref() == Some(&unban.pop)
                                || ban.ban_admission_pop.is_none())
                            && matches_fingerprint(ban)
                    })
            });
        }
        let mut rules: Vec<_> = rules.into_iter().map(|rule| rule.mitigation_id).collect();
        let vectors = unban.vectors(true);
        let ends = |ban: &AttackEvent| {
            ban.ban_admission_pop.as_deref() == Some(&unban.pop)
                && ban.source == unban.source
                && ban.victim_ip == unban.victim_ip
                && match &unban.episode {
                    Some(id) => {
                        ban.external_event_id.as_ref() == Some(id) || matches_fingerprint(ban)
                    }
                    None => {
                        vectors.contains(&ban.vector.as_str())
                            && !(unban.outgoing && is_incoming(ban))
                    }
                }
        };
        let mitigations = self.mitigations.lock().unwrap();
        let withdrawals = self.withdrawals.lock().unwrap();
        let events = self.events.lock().unwrap();
        let attacks = self.attacks.lock().unwrap();
        let unbans = self.unban_replays.lock().unwrap();
        let ending: Vec<_> = (events.iter())
            .filter(|ban| {
                ends(ban)
                    && ban.ingested_at > unban.at - crate::domain::MAX_ATTACK_AGE
                    && (attacks.get(&ban.event_id)).is_some_and(|a| a.ended.is_none())
            })
            .map(|ban| ban.event_id)
            .collect();
        let providers: Vec<_> = (mitigations.iter())
            .filter(|rule| {
                rule.pop == unban.pop
                    && rule.upstreams.is_some()
                    && crate::domain::same_victim(&rule.victim_ip, &unban.victim_ip)
                    && is_live(rule, &withdrawals, now)
            })
            .map(|rule| rule.mitigation_id)
            .collect();
        let Some(policy) = policy else {
            let mut kept = None;
            crate::domain::keep_provider_rules(&mut kept, &providers);
            return UnbanSelection {
                rules,
                ending,
                kept,
            };
        };
        let ban =
            |id: Uuid| (events.iter()).find(|event| event.event_id == id && event.action == "ban");
        let creator = |rule: &Mitigation| {
            (events.iter()).find(|event| event.event_id == rule.triggering_event_id)
        };
        // Storing this unban ends the attack of its own ID too.
        let paired = |ban: &AttackEvent| {
            ban.source == unban.source
                && (ban.external_event_id.as_deref()).is_some_and(|id| !id.is_empty())
                && ban.external_event_id == event.external_event_id
                && ban.victim_ip == unban.victim_ip
                && ban.ban_admission_pop.as_deref() == Some(&unban.pop)
        };
        let current = |ban: &&AttackEvent| {
            (attacks.get(&ban.event_id)).is_some_and(|attack| attack.mode == policy.mode)
                && ban.ban_admission_pop.as_deref() == Some(&unban.pop)
                && policy.sources.contains(&ban.source)
                && ban.ingested_at > now - policy.max_age
        };
        let is_open = |ban: &AttackEvent| {
            Self::attack_end(&attacks[&ban.event_id], ban, &events, &unbans).is_none()
        };
        let current: Vec<_> = events.iter().filter(current).collect();
        let over = |ban: &AttackEvent| ending.contains(&ban.event_id) || paired(ban);
        let lists = |ban: &AttackEvent, id: &Uuid| ban.outcome.outcome_mitigation_ids.contains(id);
        let pending = |id: Uuid| {
            let mut requests = withdrawals.iter();
            requests.any(|w| w.mitigation_id == id && w.completed_at.is_none())
        };
        let selected = rules.len();
        let added = mitigations.iter().filter(|rule| {
            let id = rule.mitigation_id;
            let retry = rule.is_active() && pending(id);
            rule.pop == unban.pop
                && (retry || is_live(rule, &withdrawals, now))
                && creator(rule).is_some_and(|creator| creator.source == unban.source)
                && !rules.contains(&id)
                && current.iter().any(|ban| {
                    over(ban)
                        && ban.outcome.outcome.holds_rules()
                        && lists(ban, &id)
                        && (retry || is_open(ban))
                })
        });
        let added: Vec<_> = added.map(|rule| rule.mitigation_id).collect();
        rules.extend(added);
        let listed_by_another =
            |id: &Uuid| (current.iter()).any(|ban| !over(ban) && lists(ban, id) && is_open(ban));
        let last_writer_ended = |id: &Uuid| {
            let rule = (mitigations.iter()).find(|rule| rule.mitigation_id == *id);
            rule.is_some_and(|rule| {
                let last = rule.last_event_id;
                ending.contains(&last)
                    || attacks.get(&last).is_some_and(|a| a.ended.is_some())
                    || ban(last).is_some_and(|ban| {
                        paired(ban) || Self::own_unban(ban, &events, &unbans).is_some()
                    })
            })
        };
        let kept = (rules.iter().enumerate())
            .filter(|(index, id)| {
                !pending(**id)
                    && (listed_by_another(id) || (*index >= selected && !last_writer_ended(id)))
            })
            .map(|(_, id)| *id)
            .collect();
        let mut kept = Some(kept);
        crate::domain::keep_provider_rules(&mut kept, &providers);
        UnbanSelection {
            rules,
            ending,
            kept,
        }
    }

    /// End every open attack that `ends` selects.
    fn end_matching(
        &self,
        end: crate::domain::AttackEnd,
        at: Timestamp,
        ends: impl Fn(&AttackEvent) -> bool,
    ) {
        let events = self.events.lock().unwrap();
        for (id, attack) in self.attacks.lock().unwrap().iter_mut() {
            if attack.ended.is_none()
                && (events.iter()).any(|event| event.event_id == *id && ends(event))
            {
                attack.ended = Some((at, end));
                attack.recorded_unban = end == crate::domain::AttackEnd::Unban;
            }
        }
    }

    fn observed_write(&self, fence: Option<crate::fence::HeldEpoch<'_>>) -> Result<()> {
        let mut fail = self.fail_observed_writes.lock().unwrap();
        if *fail > 0 {
            *fail -= 1;
            return Err(PrefixdError::StorageUnavailable);
        }
        fence.map_or(Ok(()), |(fence, epoch)| fence.ensure_epoch(epoch))
    }

    #[cfg(test)]
    pub fn write_attempts(&self) -> usize {
        use std::sync::atomic::Ordering::Relaxed;
        self.ban_writes.load(Relaxed) + self.withdrawal_begin_attempts.load(Relaxed)
    }

    #[cfg(test)]
    fn attempted_write(&self) {
        self.ban_writes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Outstanding diversion rules, a return-leg pair counting two, as the
    /// repository's quota SQL counts them.
    fn diversion_rules(&self, keep: impl Fn(&crate::scrubber::Diversion) -> bool) -> u32 {
        let rules: usize = self
            .diversions
            .lock()
            .unwrap()
            .iter()
            .filter(|row| row.status.outstanding() && keep(row))
            .map(|row| row.legs().count())
            .sum();
        u32::try_from(rules).unwrap_or(u32::MAX)
    }

    fn active_flowspec_usage(&self, pop: Option<&str>, customer_id: Option<&str>) -> u32 {
        let mitigations = self.mitigations.lock().unwrap();
        let count = mitigations
            .iter()
            .filter(|m| {
                m.action_type != crate::domain::ActionType::Blackhole
                    && m.is_active()
                    && pop.is_none_or(|pop| m.pop == pop)
                    && customer_id.is_none_or(|id| m.customer_id.as_deref() == Some(id))
            })
            .count();
        let rules = self.diversion_rules(|row| {
            pop.is_none_or(|pop| row.pop == pop)
                && customer_id.is_none_or(|id| row.customer_id == id)
        });
        u32::try_from(count)
            .unwrap_or(u32::MAX)
            .saturating_add(rules)
    }

    fn active_blackhole_usage(&self, pop: Option<&str>) -> u32 {
        let mitigations = self.mitigations.lock().unwrap();
        u32::try_from(
            mitigations
                .iter()
                .filter(|m| {
                    m.action_type == crate::domain::ActionType::Blackhole
                        && m.is_active()
                        && pop.is_none_or(|pop| m.pop == pop)
                })
                .count(),
        )
        .unwrap_or(u32::MAX)
    }

    #[cfg(test)]
    pub fn lifecycle_read_counts(&self) -> (usize, usize) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.mitigation_reads.load(Relaxed),
            self.pending_reads.load(Relaxed),
        )
    }

    fn stored_unban(
        &self,
        pop: &str,
        source: &str,
        external_id: &str,
    ) -> Option<super::UnbanReplay> {
        let events = self.events.lock().unwrap();
        let replays = self.unban_replays.lock().unwrap();
        events.iter().find_map(|e| {
            let stored = replays.get(&e.event_id)?;
            (e.source == source
                && e.external_event_id.as_deref() == Some(external_id)
                && e.action == "unban"
                && stored.pop == pop)
                .then(|| super::UnbanReplay {
                    event_id: e.event_id,
                    external_event_id: e.external_event_id.clone(),
                    victim_ip: e.victim_ip.clone(),
                    target_ids: stored.targets.clone(),
                    deferred_ids: stored.deferred.clone(),
                    kept_ids: stored.kept.clone(),
                    deferred_operation_ids: stored.deferred_operations.clone(),
                })
        })
    }

    /// Store a token with the given secret and no audit entry, so fixtures
    /// that count audit rows are unaffected. The secret must have the token
    /// format to verify.
    pub fn insert_token(
        &self,
        secret: &str,
        name: &str,
        scope: crate::domain::TokenScope,
        source: Option<&str>,
    ) {
        let token = ApiToken {
            token_id: Uuid::new_v4(),
            name: name.into(),
            scope,
            source: source.map(Into::into),
            pop: None,
            created_at: Timestamp::now(),
            created_by: "fixture".into(),
            expires_at: None,
            last_used_at: None,
            revoked_at: None,
            revoked_by: None,
        };
        self.api_tokens
            .lock()
            .unwrap()
            .push((token, crate::auth::token::hash(secret)));
    }

    #[cfg(test)]
    async fn wait_for_lookup(&self) {
        let delay = *self.lookup_delay.lock().unwrap();
        tokio::time::sleep(delay).await;
    }

    /// Delete a safelist entry with no fence and no audit, for test setup.
    /// The repository trait has only the fenced, audited delete.
    pub async fn remove_safelist(&self, prefix: &str) -> Result<bool> {
        let mut safelist = self.safelist.lock().unwrap();
        let len_before = safelist.len();
        safelist.retain(|e| e.prefix != prefix);
        Ok(safelist.len() < len_before)
    }

    /// [`MockRepository::insert_token`] with a fresh secret, which it returns.
    pub fn mint_token_for_test(
        &self,
        name: &str,
        scope: crate::domain::TokenScope,
        source: Option<&str>,
    ) -> String {
        let (secret, _) = crate::auth::token::generate().unwrap();
        self.insert_token(&secret, name, scope, source);
        secret
    }

    #[cfg(test)]
    pub fn insert_withdrawal_for_test(&self, request: crate::domain::WithdrawalRequest) {
        self.withdrawals.lock().unwrap().push(request);
    }

    #[cfg(test)]
    pub fn insert_diversion_for_test(&self, row: crate::scrubber::Diversion) {
        self.diversions.lock().unwrap().push(row);
    }

    fn pending_ledger_available(&self) -> Result<()> {
        #[cfg(test)]
        if self
            .fail_pending_reads
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(PrefixdError::Internal(
                "withdrawal ledger unavailable".into(),
            ));
        }
        Ok(())
    }

    pub fn new() -> Self {
        Self {
            speaker_bindings: Mutex::new(MockSpeakerBindings::default()),
            events: Mutex::new(Vec::new()),
            unban_replays: Mutex::new(HashMap::new()),
            attacks: Default::default(),
            fail_attack_reads: Default::default(),
            fail_attack_ends: Default::default(),
            fail_unban_records: Default::default(),
            fail_event_outcomes: Default::default(),
            observed_rules: Default::default(),
            observed_totals: Default::default(),
            fail_observed_writes: Default::default(),
            #[cfg(test)]
            before_observation: Default::default(),
            #[cfg(test)]
            before_upstream_change: Default::default(),
            #[cfg(test)]
            fail_upstream_commit: Default::default(),
            #[cfg(test)]
            after_event_insert: Default::default(),
            #[cfg(test)]
            before_attack_read: Default::default(),
            #[cfg(test)]
            after_attack_read: Default::default(),
            #[cfg(test)]
            before_event_outcome: Default::default(),
            #[cfg(test)]
            fail_ban_reads: Default::default(),
            fail_unban_reads: Default::default(),
            fail_withdrawal_begin: Mutex::new(None),
            #[cfg(test)]
            fail_mitigation_read: Mutex::new(None),
            fail_account_audit: Default::default(),
            #[cfg(test)]
            mitigation_reads: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            pending_reads: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            expiry_reads: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            withdrawal_begin_attempts: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            ban_writes: Default::default(),
            #[cfg(test)]
            fail_expiry_reads: Default::default(),
            #[cfg(test)]
            oidc_cleanups: Default::default(),
            #[cfg(test)]
            oidc_logins: Default::default(),
            #[cfg(test)]
            failing_oidc_cleanups: Default::default(),
            #[cfg(test)]
            fail_safelist: Default::default(),
            #[cfg(test)]
            fail_quota_reads: Default::default(),
            #[cfg(test)]
            fail_creation_rate_reads: Default::default(),
            #[cfg(test)]
            after_unban_commit: Default::default(),
            #[cfg(test)]
            after_unban_lookup: Default::default(),
            #[cfg(test)]
            before_unban_commit: Default::default(),
            #[cfg(test)]
            before_unban_selection: Default::default(),
            #[cfg(test)]
            before_withdrawal_commit: Default::default(),
            #[cfg(test)]
            on_audit: Default::default(),
            #[cfg(test)]
            fail_unban_commit: Default::default(),
            #[cfg(test)]
            on_safelist_read: Default::default(),
            #[cfg(test)]
            before_withdrawal_finish: Default::default(),
            #[cfg(test)]
            after_withdrawal_finish: Default::default(),
            #[cfg(test)]
            on_quota_read: Default::default(),
            #[cfg(test)]
            on_pending_read: Default::default(),
            #[cfg(test)]
            on_expiry_read: Default::default(),
            #[cfg(test)]
            before_expiry_read: Default::default(),
            #[cfg(test)]
            before_admission: Default::default(),
            #[cfg(test)]
            before_admission_commit: Default::default(),
            #[cfg(test)]
            before_extension_commit: Default::default(),
            #[cfg(test)]
            before_diversion_commit: Default::default(),
            #[cfg(test)]
            after_diversion_commit: Default::default(),
            #[cfg(test)]
            on_diversion_read: Default::default(),
            #[cfg(test)]
            after_admission: Default::default(),
            #[cfg(test)]
            on_history_read: Default::default(),
            #[cfg(test)]
            on_ban_lookup: Default::default(),
            #[cfg(test)]
            on_owner_read: Default::default(),
            #[cfg(test)]
            before_active_read: Default::default(),
            #[cfg(test)]
            after_active_read: Default::default(),
            #[cfg(test)]
            active_pop_reads: Default::default(),
            #[cfg(test)]
            lose_unban_ack: Default::default(),
            #[cfg(test)]
            fail_active_reads: Default::default(),
            #[cfg(test)]
            stall_active_count: Default::default(),
            #[cfg(test)]
            fail_operations_reads: Default::default(),
            #[cfg(test)]
            stall_operations_reads: Default::default(),
            #[cfg(test)]
            during_operations_read: Default::default(),
            #[cfg(test)]
            during_quota_usage: Default::default(),
            #[cfg(test)]
            during_token_expiry: Default::default(),
            #[cfg(test)]
            during_health_count: Default::default(),
            #[cfg(test)]
            fail_operations_writes: Default::default(),
            #[cfg(test)]
            fail_operations_write_kind: Default::default(),
            #[cfg(test)]
            on_operations_write: Default::default(),
            #[cfg(test)]
            lose_operations_upsert_ack: Default::default(),
            #[cfg(test)]
            lose_operations_resolve_ack: Default::default(),
            #[cfg(test)]
            fail_pending_reads: Default::default(),
            #[cfg(test)]
            fail_extension_audit: Default::default(),
            #[cfg(test)]
            fail_diversion_reads: Default::default(),
            #[cfg(test)]
            fail_diversion_saves: Default::default(),
            #[cfg(test)]
            fail_token_reads: Default::default(),
            #[cfg(test)]
            token_reads: Default::default(),
            #[cfg(test)]
            lookup_delay: Default::default(),
            #[cfg(test)]
            applied_schema: Mutex::new(Some(super::migrate::LATEST_VERSION)),
            #[cfg(test)]
            health_count_delay: Default::default(),
            #[cfg(test)]
            health_count_started: Default::default(),
            #[cfg(test)]
            fail_token_touches: Default::default(),
            mitigations: Mutex::new(Vec::new()),
            diversions: Mutex::new(Vec::new()),
            diversion_revision: std::sync::atomic::AtomicU64::new(1),
            withdrawals: Mutex::new(Vec::new()),
            #[cfg(test)]
            history_reads: Default::default(),
            #[cfg(test)]
            fail_history: Default::default(),
            safelist: Mutex::new(Vec::new()),
            audit: Mutex::new(Vec::new()),
            operators: Mutex::new(Vec::new()),
            api_tokens: Mutex::new(Vec::new()),
            notification_prefs: Mutex::new(HashMap::new()),
            signal_groups: Mutex::new(Vec::new()),
            signal_group_events: Mutex::new(Vec::new()),
            corroborating_signals: Mutex::new(Vec::new()),
            automation: Default::default(),
            paused_events: Default::default(),
            operations_incidents: Mutex::new(Vec::new()),
            router_session_peers: Mutex::new(std::collections::BTreeMap::new()),
            #[cfg(test)]
            operations_write_count: Default::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn age_events(&self, seconds: i64) {
        for event in self.events.lock().unwrap().iter_mut() {
            event.ingested_at -= jiff::SignedDuration::from_secs(seconds);
        }
    }

    fn automation_row(&self, pop: &str) -> AutomationControl {
        self.automation
            .lock()
            .unwrap()
            .get(pop)
            .cloned()
            .unwrap_or_else(|| AutomationControl::never_paused(pop))
    }

    /// Stands in for PostgreSQL's row lock; the mock's writes do not interleave.
    fn hold_automation(&self, gates: &[AutomationGate<'_>]) -> Result<()> {
        gates
            .iter()
            .try_for_each(|gate| gate.check(&self.automation_row(gate.pop)))
    }

    fn hold_automation_for(
        &self,
        pop: &str,
        actor: &crate::observability::CreationActor,
    ) -> Result<()> {
        let crate::observability::CreationActor::Detector {
            automation_revision,
            ..
        } = actor
        else {
            return Ok(());
        };
        self.hold_automation(&[AutomationGate {
            pop,
            revision: Some(*automation_revision),
        }])
    }
}

impl Default for MockRepository {
    fn default() -> Self {
        Self::new()
    }
}

/// Mirrors PostgreSQL's detector prefix budget: an active non-host FlowSpec row
/// whose triggering event was persisted. Manual CIDRs have no event row.
fn is_detector_prefix(
    m: &Mitigation,
    customer_id: &String,
    detector_events: &std::collections::HashSet<Uuid>,
) -> bool {
    m.is_active()
        && m.action_type != crate::domain::ActionType::Blackhole
        && m.customer_id.as_ref() == Some(customer_id)
        && crate::domain::is_prefix_destination(&m.match_criteria.dst_prefix)
        && detector_events.contains(&m.triggering_event_id)
}

impl MockRepository {
    /// Every operations incident ever opened for `pop`, open or resolved.
    #[cfg(test)]
    pub fn operations_incident_count(&self, pop: &str) -> usize {
        self.operations_incidents
            .lock()
            .unwrap()
            .iter()
            .filter(|row| row.pop == pop)
            .count()
    }

    /// Seed or overwrite one persisted `router_session_peers` row directly.
    #[cfg(test)]
    pub fn seed_router_session_peer(
        &self,
        pop: &str,
        target_id: Uuid,
        peer: crate::domain::RouterSessionPeer,
    ) {
        self.router_session_peers.lock().unwrap().insert(
            (pop.to_string(), target_id, peer.peer_address.clone()),
            peer,
        );
    }

    fn detector_event_ids(&self) -> std::collections::HashSet<Uuid> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|event| event.event_id)
            .collect()
    }
}

/// The repository's acting session check, without its locks. This mock holds no
/// directory accounts, so a directory session has always ended.
fn session_actor(operators: &[Operator], session: &ActingSession) -> String {
    match session {
        ActingSession::Local { operator_id, .. } => operators
            .iter()
            .find(|op| op.operator_id == *operator_id)
            .map(|op| op.username.clone())
            .unwrap_or_default(),
        ActingSession::Directory { identity_id, .. } => {
            crate::domain::directory_actor(*identity_id)
        }
    }
}

fn writer_actor(operators: &[Operator], writer: &AccessWriter) -> String {
    match writer {
        AccessWriter::LocalCli => "prefixdctl".to_string(),
        AccessWriter::Session(session) => session_actor(operators, session),
    }
}

fn check_access_writer(
    operators: &[Operator],
    writer: &AccessWriter,
    required: &OperatorRole,
) -> Result<()> {
    let live = match writer {
        AccessWriter::LocalCli => true,
        AccessWriter::Session(ActingSession::Directory { .. }) => false,
        AccessWriter::Session(ActingSession::Local {
            operator_id,
            password_hash,
        }) => operators.iter().any(|op| {
            op.operator_id == *operator_id
                && op.password_hash.expose_secret() == password_hash.expose_secret()
                && op.role.has_permission(required)
        }),
    };
    if live {
        Ok(())
    } else {
        Err(PrefixdError::unauthorized(
            UnauthorizedCause::SessionEnded,
            "the session has ended; sign in again",
        ))
    }
}

fn insert_api_token(
    tokens: &mut Vec<(ApiToken, [u8; 32])>,
    token: &ApiToken,
    token_hash: &[u8; 32],
) -> Result<()> {
    if tokens.iter().any(|(stored, _)| stored.name == token.name) {
        return Err(PrefixdError::conflict(
            ConflictCause::ResourceExists,
            format!(
                "token name {:?} is already used; names are never reused",
                token.name
            ),
        ));
    }
    if tokens.iter().any(|(_, hash)| hash == token_hash) {
        return Err(PrefixdError::Internal("duplicate token hash".into()));
    }
    tokens.push((token.clone(), *token_hash));
    Ok(())
}

impl MockRepository {
    fn group_members(&self, group_id: Uuid) -> Vec<SignalGroupEvent> {
        let links = self.signal_group_events.lock().unwrap();
        let events = self.events.lock().unwrap();

        links
            .iter()
            .filter(|(gid, _, _, _, _, _, _)| *gid == group_id)
            .map(
                |(gid, eid, weight, is_corroborating, dsource, dconf, dts)| {
                    let event = events
                        .iter()
                        .find(|e| e.event_id == *eid && !*is_corroborating);
                    SignalGroupEvent {
                        group_id: *gid,
                        event_id: *eid,
                        source_weight: *weight,
                        is_corroborating: *is_corroborating,
                        source: event.map(|e| e.source.clone()).or_else(|| dsource.clone()),
                        confidence: event.and_then(|e| e.confidence).or(*dconf),
                        ingested_at: event.map(|e| e.ingested_at).or(*dts),
                    }
                },
            )
            .collect()
    }

    fn merge_group(
        &self,
        group: &SignalGroup,
        refresh: super::GroupRefresh,
        fingerprint: Option<&[u8; 32]>,
        gates: Option<&[AutomationGate<'_>]>,
    ) -> Result<()> {
        let mut groups = self.signal_groups.lock().unwrap();
        let Some(existing) = groups.iter_mut().find(|g| g.group_id == group.group_id) else {
            return Ok(());
        };
        if matches!(refresh, super::GroupRefresh::Members(_))
            && group.status == SignalGroupStatus::Resolved
        {
            existing.status = SignalGroupStatus::Resolved;
        } else if existing.status == SignalGroupStatus::Open {
            if let Some(gates) = gates
                && existing
                    .primary_dimensions
                    .pops
                    .iter()
                    .any(|pop| !gates.iter().any(|gate| gate.pop == pop))
            {
                return Err(PrefixdError::AutomationChanged);
            }
            let members = self.group_members(group.group_id);
            let (confidence, count) = refresh.aggregate(&members);
            let Some(count) = count else {
                if !members.is_empty() && (existing.derived_confidence - confidence).abs() >= 0.0005
                {
                    existing.derived_confidence = confidence;
                }
                return Ok(());
            };
            if !existing.corroboration_met && existing.playbook_name.is_none() {
                existing.playbook_name.clone_from(&group.playbook_name);
            }
            if let Some(key) = fingerprint
                && existing.playbook_name == group.playbook_name
                && existing.pass_stamp == group.pass_stamp
            {
                existing.corroboration_met = true;
                existing.pass_stamp = Some(SignalGroup::stamp(key));
            }
            existing.source_count = count;
            existing.derived_confidence = confidence;
            existing.status = group.status;
            let union = |stored: &mut Vec<String>, incoming: &[String]| {
                stored.extend_from_slice(incoming);
                stored.sort();
                stored.dedup();
            };
            let stored = &mut existing.primary_dimensions;
            let incoming = &group.primary_dimensions;
            union(&mut stored.customer_ids, &incoming.customer_ids);
            union(&mut stored.pops, &incoming.pops);
            union(&mut stored.service_ids, &incoming.service_ids);
            union(&mut stored.interfaces, &incoming.interfaces);
        }
        Ok(())
    }
}

// Match the database's oldest-first limit without reordering the stored rows.
fn expiry_cutoff<T: Ord + Copy>(keys: impl Iterator<Item = T>) -> Option<T> {
    let batch = super::EXPIRY_BATCH as usize;
    if keys.size_hint().1.is_some_and(|n| n <= batch) {
        return None;
    }
    let mut keys = keys.collect::<Vec<_>>();
    (keys.len() > batch).then(|| *keys.select_nth_unstable(batch).1)
}

#[async_trait]
impl RepositoryTrait for MockRepository {
    async fn list_diversions(&self, pop: &str) -> Result<Vec<crate::scrubber::Diversion>> {
        #[cfg(test)]
        run_once(&self.on_diversion_read);
        #[cfg(test)]
        if self
            .fail_diversion_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::Internal(
                "durable diversion read unavailable".into(),
            ));
        }
        Ok(self
            .diversions
            .lock()
            .unwrap()
            .iter()
            .filter(|row| row.pop == pop && row.status.outstanding())
            .cloned()
            .collect())
    }
    async fn get_diversion(&self, id: Uuid) -> Result<Option<crate::scrubber::Diversion>> {
        #[cfg(test)]
        run_once(&self.on_diversion_read);
        Ok(self
            .diversions
            .lock()
            .unwrap()
            .iter()
            .find(|row| row.id == id)
            .cloned())
    }
    async fn admit_diversion(
        &self,
        intent: &crate::scrubber::Diversion,
        profile: &crate::scrubber::ScrubberProfile,
        quotas: &crate::config::QuotasConfig,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<crate::scrubber::Diversion> {
        use crate::error::PrefixdError;
        let mitigations = self.mitigations.lock().unwrap();
        let pending = self.withdrawals.lock().unwrap();
        let mut diversions = self.diversions.lock().unwrap();
        let address = intent
            .rule
            .nlri
            .dst_prefix
            .parse::<ipnet::IpNet>()
            .map_err(|_| PrefixdError::InvalidRequest("invalid diversion".into()))?
            .addr();
        if mitigations.iter().any(|row| {
            row.pop == intent.pop
                && (row.is_active()
                    || pending
                        .iter()
                        .any(|w| w.mitigation_id == row.mitigation_id && w.completed_at.is_none()))
                && if row.match_criteria.dst_prefix.is_empty() {
                    if crate::domain::FlowSpecNlri::from(&row.match_criteria)
                        .validate()
                        .is_err()
                    {
                        true
                    } else {
                        row.match_criteria.scope.as_ref().is_none_or(|scope| {
                            match scope.identity.family {
                                crate::domain::VpnFlowSpecFamily::Ipv4 => address.is_ipv4(),
                                crate::domain::VpnFlowSpecFamily::Ipv6 => address.is_ipv6(),
                            }
                        })
                    }
                } else {
                    row.match_criteria
                        .dst_prefix
                        .parse::<ipnet::IpNet>()
                        .map_or(true, |net| net.contains(&address))
                }
        }) || diversions.iter().any(|row| {
            row.pop == intent.pop && row.status.outstanding() && row.victim() == intent.victim()
        }) {
            return Err(PrefixdError::conflict(
                ConflictCause::PairOverlap,
                "victim has live or pending mitigation intent",
            ));
        }
        // Mirrors the repository's victim-as-source checks (ADR 030 R5).
        let contains = |source: Option<&String>, victim: std::net::IpAddr| {
            source
                .and_then(|source| source.parse::<ipnet::IpNet>().ok())
                .is_some_and(|source| source.contains(&victim))
        };
        let source_conflict = if intent.return_rule.is_some() {
            mitigations.iter().any(|row| {
                row.pop == intent.pop
                    && (row.is_active()
                        || pending.iter().any(|w| {
                            w.mitigation_id == row.mitigation_id && w.completed_at.is_none()
                        }))
                    && contains(row.match_criteria.src_prefix.as_ref(), address)
            }) || diversions.iter().any(|row| {
                row.pop == intent.pop
                    && row.status.outstanding()
                    && contains(row.rule.nlri.src_prefix.as_ref(), address)
            })
        } else {
            diversions.iter().any(|row| {
                row.pop == intent.pop
                    && row.status.outstanding()
                    && row.return_rule.is_some()
                    && row.rule.victim().is_some_and(|victim| {
                        contains(intent.rule.nlri.src_prefix.as_ref(), victim)
                    })
            })
        };
        if source_conflict {
            return Err(PrefixdError::conflict(
                ConflictCause::PairOverlap,
                "victim is the source of live or pending mitigation intent",
            ));
        }
        let rules = |rows: &mut dyn Iterator<Item = &&crate::scrubber::Diversion>| {
            u32::try_from(rows.map(|row| row.legs().count()).sum::<usize>()).unwrap_or(u32::MAX)
        };
        let weight = u32::try_from(intent.legs().count()).unwrap_or(u32::MAX);
        let active = diversions
            .iter()
            .filter(|row| row.status.outstanding())
            .collect::<Vec<_>>();
        super::repository::check_active_quota(
            "scrubber_inventory",
            active
                .iter()
                .filter(|row| row.pop == intent.pop)
                .count()
                .try_into()
                .unwrap_or(u32::MAX),
            1000,
        )?;
        super::repository::check_room(
            "scrubber_profile",
            rules(
                &mut active
                    .iter()
                    .filter(|row| row.pop == intent.pop && row.profile.id == profile.id),
            ),
            weight,
            profile.max_active,
        )?;
        for (scope, limit) in [
            ("customer", quotas.max_active_per_customer),
            ("pop", quotas.max_active_per_pop),
            ("global", quotas.max_active_global),
        ] {
            let count = rules(&mut active.iter().filter(|row| match scope {
                "customer" => row.customer_id == intent.customer_id,
                "pop" => row.pop == intent.pop,
                _ => true,
            })) as usize
                + mitigations
                    .iter()
                    .filter(|row| {
                        row.is_active()
                            && row.action_type != crate::domain::ActionType::Blackhole
                            && match scope {
                                "customer" => row.customer_id.as_ref() == Some(&intent.customer_id),
                                "pop" => row.pop == intent.pop,
                                _ => true,
                            }
                    })
                    .count();
            super::repository::check_room(
                scope,
                count.try_into().unwrap_or(u32::MAX),
                weight,
                limit,
            )?;
        }
        let since = Timestamp::now() - super::repository::NEW_MITIGATION_WINDOW;
        let new_profile = diversions
            .iter()
            .filter(|row| {
                row.pop == intent.pop && row.profile.id == profile.id && row.created_at > since
            })
            .count();
        super::repository::check_new_mitigation_rate(
            new_profile.try_into().unwrap_or(u32::MAX),
            profile.max_new_per_minute,
        )?;
        let total = diversions
            .iter()
            .filter(|row| row.pop == intent.pop && row.created_at > since)
            .count()
            + mitigations
                .iter()
                .filter(|row| row.pop == intent.pop && row.created_at > since)
                .count();
        super::repository::check_new_mitigation_rate(
            total.try_into().unwrap_or(u32::MAX),
            quotas.max_new_per_minute,
        )?;
        let mut intent = intent.clone();
        intent.rule.revision = self
            .diversion_revision
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(leg) = &mut intent.return_rule {
            leg.revision = intent.rule.revision;
        }
        intent.validate()?;
        let mut audit = self.audit.lock().unwrap();
        #[cfg(test)]
        run_once(&self.before_admission_commit);
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        audit.push(intent.audit("scrubber_admit"));
        diversions.push(intent.clone());
        #[cfg(test)]
        run_once(&self.after_admission);
        Ok(intent)
    }
    async fn save_diversion(
        &self,
        intent: &crate::scrubber::Diversion,
        action: &str,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        #[cfg(test)]
        if self
            .fail_diversion_saves
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::Internal(
                "durable diversion write unavailable".into(),
            ));
        }
        let mut rows = self.diversions.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|row| {
                row.id == intent.id
                    && row.rule.revision == intent.rule.revision
                    && row.pop == intent.pop
            })
            .ok_or_else(|| {
                PrefixdError::conflict(ConflictCause::ScrubberState, "scrubber intent changed")
            })?;
        if row.immutable_snapshot()? != intent.immutable_snapshot()? || !intent.may_replace(row) {
            return Err(crate::error::PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "diversion action snapshot is immutable",
            ));
        }
        let mut audit = self.audit.lock().unwrap();
        #[cfg(test)]
        run_save_hook(&self.before_diversion_commit, action)?;
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        *row = intent.clone();
        audit.push(intent.audit(action));
        #[cfg(test)]
        {
            // Mirror the repository: only the first withdrawal save maps a
            // failed COMMIT reply to the unknown-outcome variant.
            let hooked = run_save_hook(&self.after_diversion_commit, action);
            if action == "scrubber_withdraw_requested" {
                hooked.map_err(super::repository::withdrawal_commit)?;
            } else {
                hooked?;
            }
        }
        Ok(())
    }
    // The covered operations on this in-memory store have no database waits.
    fn for_lifecycle(
        self: std::sync::Arc<Self>,
        _budget: super::DbBudget,
    ) -> Result<std::sync::Arc<dyn RepositoryTrait>> {
        Ok(self)
    }

    fn for_bounded_reads(
        self: std::sync::Arc<Self>,
        _deadline: tokio::time::Instant,
    ) -> Result<std::sync::Arc<dyn RepositoryTrait>> {
        // These synchronous in-memory reads leave no server work or pooled
        // connection behind when the enclosing preparation future is cancelled.
        Ok(self)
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
        let mut bindings = self.speaker_bindings.lock().unwrap();
        let mitigations = self.mitigations.lock().unwrap();
        let mut withdrawals = self.withdrawals.lock().unwrap();
        let known = bindings
            .targets
            .iter()
            .find(|(_, known)| known == target)
            .map(|(id, _)| *id);
        let target_id = known.unwrap_or_else(Uuid::new_v4);
        let assigned = bindings.pops.get(pop).copied();
        if assigned.is_some_and(|id| id != target_id)
            || bindings
                .pops
                .iter()
                .any(|(owner, id)| *id == target_id && owner != pop)
            || withdrawals.iter().any(|request| {
                request.pop == pop
                    && request.completed_at.is_none()
                    && request.target_id.is_some_and(|id| id != target_id)
            })
        {
            return Err(binding_mismatch());
        }
        let legacy =
            mitigations.iter().any(|m| m.pop == pop) || withdrawals.iter().any(|r| r.pop == pop);
        let unbound = withdrawals
            .iter()
            .any(|r| r.pop == pop && r.target_id.is_none());
        if !adopt_legacy && ((assigned.is_none() && legacy) || unbound) {
            return Err(crate::error::PrefixdError::conflict(
                ConflictCause::SpeakerTarget,
                "legacy speaker state requires explicit original-target adoption with --adopt-legacy-speaker",
            ));
        }
        if known.is_none() {
            bindings.targets.push((target_id, target.clone()));
        }
        bindings.pops.insert(pop.into(), target_id);
        let mut attached = 0;
        if adopt_legacy {
            for request in withdrawals
                .iter_mut()
                .filter(|r| r.pop == pop && r.target_id.is_none())
            {
                request.target_id = Some(target_id);
                attached += 1;
            }
            if (assigned.is_none() && legacy) || attached > 0 {
                self.audit.lock().unwrap().push(AuditEntry::new(
                    crate::observability::ActorType::System,
                    Some("adopt-legacy-speaker".into()),
                    "adopt_speaker_target",
                    Some("speaker_target"),
                    Some(target_id.to_string()),
                    serde_json::json!({"pop": pop, "attached_withdrawals": attached}),
                ));
            }
        }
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
        let bindings = self.speaker_bindings.lock().unwrap();
        Ok(bindings
            .targets
            .iter()
            .find(|(_, known)| known == target)
            .map(|(id, _)| *id))
    }

    async fn tag_unknown_origin(
        &self,
        pop: &str,
        mode: crate::config::OperationMode,
    ) -> Result<u64> {
        let mut tagged = 0;
        for m in self
            .mitigations
            .lock()
            .unwrap()
            .iter_mut()
            .filter(|m| m.pop == pop && m.origin_mode.is_none() && m.is_active())
        {
            m.origin_mode = Some(mode);
            tagged += 1;
        }
        if tagged > 0 {
            self.audit
                .lock()
                .unwrap()
                .push(super::repository::unknown_origin_audit(pop, mode, tagged));
        }
        Ok(tagged)
    }

    async fn insert_event(&self, event: &AttackEvent) -> Result<()> {
        self.insert_event_fenced(event, None).await
    }

    async fn insert_event_fenced(
        &self,
        event: &AttackEvent,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        #[cfg(test)]
        self.attempted_write();
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        self.events.lock().unwrap().push(event.clone());
        if let Some(mode) = event.attack_mode {
            let attack = StoredAttack {
                mode,
                refused: 0,
                ended: None,
                recorded_unban: false,
            };
            self.attacks.lock().unwrap().insert(event.event_id, attack);
        }
        #[cfg(test)]
        pause_once(&self.after_event_insert).await;
        Ok(())
    }

    #[cfg(any(test, feature = "test-utils"))]
    async fn insert_legacy_unban_for_test(
        &self,
        event: &AttackEvent,
        pop: &str,
        targets: &[Uuid],
    ) -> Result<()> {
        if self
            .fail_unban_records
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("seeded unban record failure".into()));
        }
        let mut events = self.events.lock().unwrap();
        self.unban_replays.lock().unwrap().insert(
            event.event_id,
            StoredUnban {
                pop: pop.to_string(),
                targets: targets.to_vec(),
                ..Default::default()
            },
        );
        events.push(event.clone());
        Ok(())
    }

    async fn begin_unban_plan(
        &self,
        event: &AttackEvent,
        terms: &crate::domain::UnbanTerms<'_>,
        guard: Option<&crate::domain::UnbanCommitGuard<'_>>,
    ) -> Result<crate::domain::UnbanPlanOutcome> {
        let pop = terms.ends.pop.as_str();
        // An unban without an ID makes no lookup: this is its first read.
        if self
            .fail_unban_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("seeded unban read failure".into()));
        }
        if self
            .fail_unban_records
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("seeded unban record failure".into()));
        }
        if let Some(external_id) = event
            .external_event_id
            .as_deref()
            .filter(|id| !id.is_empty())
            && let Some(original) = self.stored_unban(pop, &event.source, external_id)
        {
            if let Some(guard) = guard {
                guard.ensure_held()?;
            }
            return Ok(crate::domain::UnbanPlanOutcome::AlreadyRecorded(original));
        }
        #[cfg(test)]
        run_once(&self.before_unban_selection);
        let attacks = terms.attack_policy().await;
        let policy = attacks.as_ref().map(|(_, policy)| policy);
        let now = terms.clock.now();
        let selection = self.unban_selection(event, terms, policy, now);
        drop(attacks);
        let kept = selection.kept.as_deref().unwrap_or_default();
        // The block drops every guard before the test hooks below await.
        let commit = {
            let bindings = self.speaker_bindings.lock().unwrap();
            let mut mitigations = self.mitigations.lock().unwrap();
            let mut withdrawals = self.withdrawals.lock().unwrap();
            let mut prepared = withdrawals.clone();
            // Work on a copy so a lost fence or a later refusal commits nothing.
            let owners = mitigations.clone();
            let mut next_mitigations = owners.clone();
            let mut staged_audit = Vec::new();
            let binding = bindings.pops.get(pop).copied();
            // The same checks in the same order as the PostgreSQL transaction.
            let rules = (owners
                .iter()
                .filter(|rule| rule.pop == pop && rule.is_active()))
            .filter(|rule| selection.rules.contains(&rule.mitigation_id))
            .filter(|rule| !kept.contains(&rule.mitigation_id));
            let mut rules: Vec<_> = rules.collect();
            rules.sort_by_key(|rule| (rule.created_at, rule.mitigation_id));
            let crate::domain::UnbanDecision {
                targets,
                withdrawals: decided,
                deferrals,
                refusal,
            } = terms.decide(event.event_id, rules, &owners, now)?;
            if decided.iter().any(|request| request.target_id != binding) {
                return Err(crate::domain::binding_mismatch());
            }
            let mut pending = std::collections::HashMap::new();
            for existing in prepared.iter().filter(|request| {
                request.pop == pop
                    && request.completed_at.is_none()
                    && deferrals
                        .iter()
                        .any(|deferral| deferral.mitigation_id == request.mitigation_id)
            }) {
                if existing.target_id != binding {
                    return Err(crate::domain::binding_mismatch());
                }
                pending.insert(existing.mitigation_id, existing.clone());
            }
            let mut requests = Vec::with_capacity(targets.len());
            for request in &decided {
                if *self.fail_withdrawal_begin.lock().unwrap() == Some(request.mitigation_id) {
                    return Err(PrefixdError::Internal("seeded intent write failure".into()));
                }
                if let Some(existing) = prepared
                    .iter()
                    .find(|r| r.mitigation_id == request.mitigation_id)
                {
                    if existing.completed_at.is_some()
                        || existing.pop != pop
                        || existing.target_id != request.target_id
                    {
                        return Err(PrefixdError::conflict(
                            ConflictCause::WithdrawalState,
                            "withdrawal already completed",
                        ));
                    }
                    requests.push(existing.clone());
                } else {
                    prepared.push(request.clone());
                    requests.push(request.clone());
                }
            }
            let mut deferred_ids = Vec::with_capacity(deferrals.len());
            let mut deferred_operations = Vec::with_capacity(deferrals.len());
            let mut updated_rows = Vec::with_capacity(deferrals.len());
            for deferral in &deferrals {
                // Immutable withdrawal intent wins: only retry the request that
                // already exists, and leave the row it was prepared from alone.
                if let Some(existing) = pending.remove(&deferral.mitigation_id) {
                    requests.push(existing);
                    continue;
                }
                deferred_ids.push(deferral.mitigation_id);
                deferred_operations.push(deferral.deferred.operation_id);
                if deferral.already_deferred {
                    continue;
                }
                let current = next_mitigations
                    .iter_mut()
                    .find(|m| m.mitigation_id == deferral.mitigation_id)
                    .expect("deferral target just checked");
                current.expires_at = current.expires_at.min(deferral.hold_until);
                current.updated_at = now;
                current.deferred_by = Some(deferral.deferred.clone());
                let mut entry = crate::observability::AuditEntry::unban_deferred(
                    current,
                    &deferral.deferred,
                    deferral.hold_until,
                );
                entry.timestamp = now;
                staged_audit.push(entry);
                updated_rows.push(current.clone());
            }
            #[cfg(test)]
            run_once(&self.before_unban_commit);
            // A controller that lost the fence since preparation, or is late, must not
            // persist intent, an audit entry or a replay record.
            if let Some(guard) = guard {
                let active = next_mitigations.iter();
                let active = active.filter(|rule| rule.pop == pop && rule.is_active());
                guard.enter_commit(active.cloned().collect(), terms.deadline)?;
            }
            #[cfg(test)]
            if self
                .fail_unban_commit
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(PrefixdError::Internal("seeded COMMIT failure".into()));
            }
            let mut events = self.events.lock().unwrap();
            self.unban_replays.lock().unwrap().insert(
                event.event_id,
                StoredUnban {
                    pop: pop.into(),
                    targets: targets.clone(),
                    deferred: deferred_ids.clone(),
                    deferred_operations: match selection.kept {
                        Some(_) => deferred_operations,
                        None => Vec::new(),
                    },
                    kept: selection.kept.clone(),
                },
            );
            let mut stored = event.clone();
            stored.outcome.kept_mitigation_ids = kept.to_vec();
            events.push(stored);
            *mitigations = next_mitigations;
            *withdrawals = prepared;
            self.audit.lock().unwrap().extend(staged_audit);
            drop(events);
            self.end_matching(crate::domain::AttackEnd::Unban, now, |event| {
                selection.ending.contains(&event.event_id)
            });
            crate::domain::UnbanCommit {
                updated: updated_rows,
                requests,
                targets,
                deferred_ids,
                kept_ids: kept.to_vec(),
                refusal,
            }
        };
        #[cfg(test)]
        {
            pause_once(&self.after_unban_commit).await;
            if self
                .lose_unban_ack
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(PrefixdError::Internal(
                    "seeded lost commit acknowledgement".into(),
                ));
            }
        }
        Ok(crate::domain::UnbanPlanOutcome::Committed(commit))
    }

    async fn find_unban_replay(
        &self,
        pop: &str,
        source: &str,
        external_id: &str,
    ) -> Result<Option<super::UnbanReplay>> {
        if self
            .fail_unban_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("seeded unban read failure".into()));
        }
        let replay = self.stored_unban(pop, source, external_id);
        #[cfg(test)]
        pause_once(&self.after_unban_lookup).await;
        Ok(replay)
    }

    async fn record_event_outcome(
        &self,
        event_id: Uuid,
        record: &crate::domain::EventOutcomeRecord,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        #[cfg(test)]
        self.attempted_write();
        // Stands in for PostgreSQL's limit on preparing this write.
        #[cfg(test)]
        if tokio::time::timeout(
            std::time::Duration::from_secs(5),
            pause_once(&self.before_event_outcome),
        )
        .await
        .is_err()
        {
            return Err(PrefixdError::DatabaseBudgetExceeded);
        }
        if self
            .fail_event_outcomes
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("seeded outcome failure".into()));
        }
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let mut events = self.events.lock().unwrap();
        if let Some(event) = events.iter_mut().find(|e| e.event_id == event_id)
            && (event.outcome.outcome == crate::domain::EventOutcome::NotRecorded
                || (event.action == "ban"
                    && event.outcome.outcome == crate::domain::EventOutcome::Failed))
        {
            for id in &record.outcome_mitigation_ids {
                if !event.outcome.outcome_mitigation_ids.contains(id) {
                    event.outcome.outcome_mitigation_ids.push(*id);
                }
            }
            event.outcome.outcome = record.outcome;
            event
                .outcome
                .port_coverage
                .clone_from(&record.port_coverage);
            event
                .outcome
                .outcome_reason
                .clone_from(&record.outcome_reason);
            if record.outcome != crate::domain::EventOutcome::Failed
                && let Some(attack) = self.attacks.lock().unwrap().get_mut(&event_id)
            {
                attack.refused = i32::from(record.rules_refused);
            }
        }
        Ok(())
    }

    async fn renewal_bans(
        &self,
        settings: &crate::config::Settings,
        now: Timestamp,
        windows: &crate::domain::RenewalWindows,
        selected: Option<&[Uuid]>,
    ) -> Result<(Timestamp, Vec<AttackEvent>)> {
        let bans = self.read_renewal_bans(settings, now, windows, selected)?;
        #[cfg(test)]
        if selected.is_some() {
            pause_once(&self.after_attack_read).await;
        }
        Ok(bans)
    }

    async fn renewal_inputs(
        &self,
        settings: &crate::config::Settings,
        now: Timestamp,
        ids: &[Uuid],
    ) -> Result<(Vec<AttackEvent>, Vec<Mitigation>)> {
        if self
            .fail_attack_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::StorageUnavailable);
        }
        let active = self
            .active_mitigation_inventory(Some(&settings.pop))
            .await?;
        let ids = ids.iter().copied().collect();
        Ok((self.linked_bans(settings, now, &ids, None), active))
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
        scope: crate::domain::AttackScope<'_>,
        now: Timestamp,
    ) -> Result<Vec<crate::domain::AttackRow>> {
        #[cfg(test)]
        pause_once(&self.before_attack_read).await;
        if self
            .fail_attack_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("seeded attack read failure".into()));
        }
        let mut rows: Vec<_> = {
            let mitigations = self.mitigations.lock().unwrap();
            let withdrawals = self.withdrawals.lock().unwrap();
            let stored = self.events.lock().unwrap();
            let attacks = self.attacks.lock().unwrap();
            let unbans = self.unban_replays.lock().unwrap();
            stored
                .iter()
                .filter(|event| event.ban_admission_pop.as_deref() == Some(pop))
                .filter_map(|event| {
                    let attack = attacks.get(&event.event_id)?;
                    let ended = Self::attack_end(attack, event, &stored, &unbans);
                    Some((event, attack, ended))
                })
                .filter(|(event, _, ended)| match scope {
                    crate::domain::AttackScope::OpenAfter(time) => {
                        ended.is_none() && event.ingested_at > time
                    }
                    crate::domain::AttackScope::OpenOf(time, sources) => {
                        ended.is_none()
                            && event.ingested_at > time
                            && sources.contains(&event.source)
                    }
                    crate::domain::AttackScope::Events(ids) => ids.contains(&event.event_id),
                })
                .map(|(event, attack, ended)| {
                    let linked = &event.outcome.outcome_mitigation_ids;
                    let mut rules: Vec<_> = (mitigations.iter())
                        .filter(|m| linked.contains(&m.mitigation_id))
                        .filter(|m| is_live(m, &withdrawals, now))
                        .map(|m| crate::domain::AttackRule {
                            mitigation_id: m.mitigation_id,
                            action_type: m.action_type,
                            expires_at: m.expires_at,
                        })
                        .collect();
                    rules.sort_unstable_by_key(|r| (r.expires_at, r.mitigation_id));
                    let rules_live = rules.len() as i64;
                    crate::domain::AttackRow {
                        event_id: event.event_id,
                        source: event.source.clone(),
                        victim_ip: event.victim_ip.clone(),
                        vector: event.vector.clone(),
                        ingested_at: event.ingested_at,
                        outcome: event.outcome.outcome,
                        outcome_reason: event.outcome.outcome_reason.clone(),
                        attack_mode: attack.mode.as_str().into(),
                        rules_refused: attack.refused,
                        ended_at: ended.map(|(at, _)| at),
                        ended_by: ended.map(|(_, by)| by.as_str().into()),
                        rules_linked: linked.len() as i64,
                        rules_live,
                        live_until: rules.first().map(|r| r.expires_at),
                        rules,
                    }
                })
                .collect()
        };
        #[cfg(test)]
        pause_once(&self.after_attack_read).await;
        rows.sort_by_key(|row| (row.ingested_at, row.event_id));
        Ok(rows)
    }

    async fn end_attacks(
        &self,
        ends: &[crate::domain::AttackEnding],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        if ends.is_empty() {
            return Ok(());
        }
        if self
            .fail_attack_ends
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("seeded attack end failure".into()));
        }
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        // Unlike a fresh selection, a delayed batch can add another end.
        let mut attacks = self.attacks.lock().unwrap();
        for &(id, end, at) in ends {
            if let Some(attack) = attacks.get_mut(&id) {
                attack.recorded_unban |= end == crate::domain::AttackEnd::Unban;
                if attack
                    .ended
                    .is_none_or(|(time, cause)| (at, end.as_str()) < (time, cause.as_str()))
                {
                    attack.ended = Some((at, end));
                }
            }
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
        let old = self
            .attacks(
                pop,
                crate::domain::AttackScope::OpenAfter(Timestamp::UNIX_EPOCH),
                now,
            )
            .await?;
        let ends: Vec<_> = (old.iter())
            .filter_map(|row| {
                let end = row.ingested_at.checked_add(max_age).ok()?;
                (end <= now).then_some((row.event_id, crate::domain::AttackEnd::MaxAge, end))
            })
            .collect();
        self.end_attacks(&ends, fence).await
    }

    async fn lost_rules(
        &self,
        pop: &str,
        policy: &crate::domain::AttackPolicy,
        since: Timestamp,
        now: Timestamp,
        limit: u32,
    ) -> Result<(u64, Vec<crate::domain::LostRule>)> {
        let mitigations = self.mitigations.lock().unwrap();
        let withdrawals = self.withdrawals.lock().unwrap();
        let events = self.events.lock().unwrap();
        let attacks = self.attacks.lock().unwrap();
        let unbans = self.unban_replays.lock().unwrap();
        let mut lost = Vec::new();
        for event in events.iter().filter(|event| {
            event.ban_admission_pop.as_deref() == Some(pop)
                && event.ingested_at > now - policy.max_age
                && policy.sources.contains(&event.source)
                && event.outcome.outcome.holds_rules()
                && (attacks.get(&event.event_id)).is_some_and(|attack| {
                    attack.mode == policy.mode
                        && Self::attack_end(attack, event, &events, &unbans).is_none()
                })
        }) {
            for rule in mitigations.iter().filter(|m| {
                (event.outcome.outcome_mitigation_ids).contains(&m.mitigation_id)
                    && !is_live(m, &withdrawals, now)
            }) {
                let ended = withdrawals
                    .iter()
                    .find(|request| request.mitigation_id == rule.mitigation_id)
                    .map(|request| request.requested_at)
                    .or(rule.withdrawn_at)
                    .unwrap_or(rule.expires_at)
                    .min(rule.expires_at);
                if ended >= since {
                    lost.push(crate::domain::LostRule {
                        event_id: event.event_id,
                        source: event.source.clone(),
                        vector: event.vector.clone(),
                        opened_at: event.ingested_at,
                        rule_ended_at: ended,
                        rule: rule.clone(),
                    });
                }
            }
        }
        lost.sort_by_key(|lost| {
            (
                std::cmp::Reverse(lost.rule_ended_at),
                lost.rule.mitigation_id,
                lost.event_id,
            )
        });
        let total = lost.len() as u64;
        lost.truncate(limit as usize);
        Ok((total, lost))
    }

    async fn find_ban_event_by_external_id(
        &self,
        source: &str,
        external_id: &str,
    ) -> Result<Option<AttackEvent>> {
        #[cfg(test)]
        if self
            .fail_ban_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("seeded ban read failure".into()));
        }
        #[cfg(test)]
        run_once(&self.on_ban_lookup);
        Ok(self.latest_ban(source, external_id))
    }

    async fn begin_ban_admission(
        &self,
        pop: &str,
        input: &AttackEvent,
    ) -> Result<super::BanAdmission> {
        use super::DetectorEnd;
        let previous = match input.external_event_id.as_deref() {
            Some(id) => {
                self.find_ban_event_by_external_id(&input.source, id)
                    .await?
            }
            None => None,
        };
        let outgoing = previous.is_none().then(|| input.outgoing_only()).flatten();
        let mut admission = super::BanAdmission {
            control: self.automation_row(pop),
            previous,
            outgoing,
            end: None,
        };
        if let Some(event) = admission.candidate(input) {
            let events = self.events.lock().unwrap();
            let unban = Self::own_unban(event, &events, &self.unban_replays.lock().unwrap())
                .map(|row| row.event_id);
            admission.end = if let Some(id) = unban {
                Some(DetectorEnd::Paired(id))
            } else {
                self.attacks
                    .lock()
                    .unwrap()
                    .get(&event.event_id)
                    .and_then(|attack| attack.recorded_unban.then_some(DetectorEnd::Recorded))
            };
        }
        Ok(admission)
    }

    async fn store_ended_ban(
        &self,
        event: &AttackEvent,
        stored: bool,
        audit: &AuditEntry,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let mut events = self.events.lock().unwrap();
        if stored {
            let row = events
                .iter_mut()
                .find(|row| row.event_id == event.event_id && row.recoverable())
                .ok_or(PrefixdError::BanAdmissionChanged)?;
            row.outcome = event.outcome.clone();
            row.attack_mode = None;
            self.attacks.lock().unwrap().remove(&event.event_id);
        } else {
            events.push(event.clone());
        }
        self.audit.lock().unwrap().push(audit.clone());
        Ok(())
    }

    async fn store_paused_ban(
        &self,
        event: &AttackEvent,
        stored: bool,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        use crate::domain::{EventOutcome, EventOutcomeRecord};
        #[cfg(test)]
        self.attempted_write();
        let pop = event
            .ban_admission_pop
            .as_deref()
            .ok_or_else(|| PrefixdError::Internal("a paused ban needs its admission POP".into()))?;
        let control = self.automation_row(pop);
        if !control.paused {
            return Err(PrefixdError::AutomationChanged);
        }
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let mut events = self.events.lock().unwrap();
        let record = EventOutcomeRecord::new(
            EventOutcome::Paused,
            Some(super::repository::paused_reason(&control)),
            Vec::new(),
        );
        if stored {
            let row = events
                .iter_mut()
                .find(|row| {
                    row.event_id == event.event_id
                        && matches!(
                            row.outcome.outcome,
                            EventOutcome::NotRecorded | EventOutcome::Failed
                        )
                        && row.outcome.outcome_mitigation_ids.is_empty()
                })
                .ok_or(PrefixdError::BanAdmissionChanged)?;
            row.outcome = record;
            self.attacks.lock().unwrap().remove(&event.event_id);
        } else {
            let mut row = event.clone();
            row.outcome = record;
            events.push(row);
        }
        self.paused_events
            .lock()
            .unwrap()
            .push((pop.into(), control.revision, event.event_id));
        Ok(())
    }

    async fn automation_control(&self, pop: &str) -> Result<AutomationControl> {
        Ok(self.automation_row(pop))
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
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let mut automation = self.automation.lock().unwrap();
        let before = automation
            .get(pop)
            .cloned()
            .unwrap_or_else(|| AutomationControl::never_paused(pop));
        before.check_expected_revision(expected_revision)?;
        if before.paused == paused {
            return Ok((before, false));
        }
        let after = AutomationControl {
            pop: pop.into(),
            paused,
            revision: before.revision + 1,
            paused_at: paused.then(Timestamp::now),
            paused_by: paused.then(|| actor.into()),
            reason: reason.filter(|_| paused).map(Into::into),
        };
        automation.insert(pop.into(), after.clone());
        drop(automation);
        self.audit
            .lock()
            .unwrap()
            .push(AuditEntry::automation_changed(
                &before, &after, actor, reason,
            ));
        Ok((after, true))
    }

    async fn paused_events(
        &self,
        pop: &str,
        revision: i64,
        limit: u32,
    ) -> Result<(u64, Vec<PausedEvent>)> {
        let ids: Vec<Uuid> = self
            .paused_events
            .lock()
            .unwrap()
            .iter()
            .filter(|(at, during, _)| at == pop && *during == revision)
            .map(|(_, _, id)| *id)
            .collect();
        let mut events: Vec<PausedEvent> = self
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| ids.contains(&event.event_id))
            .map(|event| PausedEvent {
                event_id: event.event_id,
                external_event_id: event.external_event_id.clone(),
                source: event.source.clone(),
                victim_ip: event.victim_ip.clone(),
                vector: event.vector.clone(),
                ingested_at: event.ingested_at,
            })
            .collect();
        events.sort_by_key(|event| std::cmp::Reverse((event.ingested_at, event.event_id)));
        events.truncate(limit as usize);
        Ok((ids.len() as u64, events))
    }

    async fn list_events_filtered(
        &self,
        filters: &super::EventListParams,
    ) -> Result<Vec<AttackEvent>> {
        let params = &filters.pagination;
        let query = filters.query.as_ref().map(|q| q.to_lowercase());
        let events = self.events.lock().unwrap();
        let mut matching: Vec<_> = events
            .iter()
            .filter(|e| {
                params
                    .cursor
                    .is_none_or(|c| (e.ingested_at, e.event_id) < (c.timestamp, c.id))
            })
            .filter(|e| params.start.is_none_or(|s| e.ingested_at >= s))
            .filter(|e| params.end.is_none_or(|end| e.ingested_at < end))
            .filter(|e| {
                filters
                    .source
                    .as_ref()
                    .is_none_or(|source| &e.source == source)
            })
            .filter(|e| {
                filters
                    .vector
                    .as_ref()
                    .is_none_or(|vector| &e.vector == vector)
            })
            .filter(|e| {
                filters
                    .outcomes
                    .as_ref()
                    .is_none_or(|outcomes| outcomes.contains(&e.outcome.outcome))
            })
            .filter(|e| {
                filters
                    .ids
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&e.event_id))
            })
            .filter(|e| {
                filters.mitigation_id.is_none_or(|id| {
                    e.action == "ban" && e.outcome.outcome_mitigation_ids.contains(&id)
                })
            })
            .filter(|e| {
                query.as_ref().is_none_or(|q| {
                    [&e.victim_ip, &e.event_id.to_string()]
                        .iter()
                        .any(|value| value.to_lowercase().contains(q))
                })
            })
            .collect();
        matching.sort_unstable_by_key(|e| std::cmp::Reverse((e.ingested_at, e.event_id)));
        let unbans = self.unban_replays.lock().unwrap();
        Ok(matching
            .into_iter()
            .take(params.limit as usize)
            .cloned()
            .map(|mut event| {
                if let Some(unban) = unbans.get(&event.event_id) {
                    event.ban_admission_pop = Some(unban.pop.clone());
                }
                event
            })
            .collect())
    }

    async fn reported_rates(
        &self,
        first: jiff::Timestamp,
        now: jiff::Timestamp,
        step: jiff::SignedDuration,
    ) -> Result<Vec<crate::domain::StepRates>> {
        let events = self.events.lock().unwrap();
        let mut groups = HashMap::new();
        for event in events.iter() {
            let ban = event.action == "ban";
            if event.ingested_at < first
                || event.ingested_at >= now
                || ban && event.bps.or(event.pps).is_none()
            {
                continue;
            }
            let steps = (event.ingested_at - first).as_secs() / step.as_secs();
            let group = groups
                .entry((&event.source, &event.victim_ip, &event.vector, steps))
                .or_insert_with(|| crate::domain::StepRates {
                    source: event.source.clone(),
                    victim_ip: event.victim_ip.clone(),
                    vector: event.vector.parse().unwrap(),
                    step: first + step * steps as i32,
                    bps: None,
                    pps: None,
                    reported_at: None,
                    unban_at: None,
                });
            if ban {
                group.bps = group.bps.max(event.bps);
                group.pps = group.pps.max(event.pps);
                group.reported_at = group.reported_at.max(Some(event.ingested_at));
            } else {
                group.unban_at = group.unban_at.max(Some(event.ingested_at));
            }
        }
        Ok(groups.into_values().collect())
    }

    async fn insert_scrubber_audit(
        &self,
        entry: &AuditEntry,
        (fence, epoch): crate::fence::HeldEpoch<'_>,
    ) -> Result<()> {
        #[cfg(test)]
        run_once(&self.on_audit);
        let mut audit = self.audit.lock().unwrap();
        fence.ensure_epoch(epoch)?;
        audit.push(entry.clone());
        Ok(())
    }

    async fn insert_speaker_audit(
        &self,
        entry: &AuditEntry,
        _mitigation_id: Uuid,
        _fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<()> {
        self.insert_audit(entry).await
    }

    async fn insert_audit(&self, entry: &AuditEntry) -> Result<()> {
        #[cfg(test)]
        self.attempted_write();
        #[cfg(test)]
        run_once(&self.on_audit);
        self.audit.lock().unwrap().push(entry.clone());
        Ok(())
    }

    async fn observation_snapshot(
        &self,
        scope: crate::domain::ObservationScope<'_>,
    ) -> Result<crate::domain::ObservationSnapshot> {
        #[cfg(test)]
        pause_once(&self.before_observation).await;
        let read_at = Timestamp::now();
        let since = read_at - super::repository::NEW_MITIGATION_WINDOW;
        let (mut customer, mut prefix) = (None, None);
        if let Some(id) = scope.customer_id {
            customer = Some(self.count_active_flowspec_by_customer(id).await?);
            prefix = Some(self.count_active_detector_prefix_by_customer(id).await?);
        }
        let recent = self
            .mitigations
            .lock()
            .unwrap()
            .iter()
            .filter(|rule| {
                rule.pop == scope.pop
                    && rule.created_at > since
                    && rule.triggering_event_id != scope.event_id
            })
            .count() as u32;
        Ok(crate::domain::ObservationSnapshot {
            read_at,
            pending: self.pending_withdrawals(Some(scope.pop)).await?,
            active: self.active_mitigations_for_pop(scope.pop).await?,
            safelisted: self.is_safelisted(scope.victim_ip).await?,
            customer,
            pop: self.count_active_flowspec_by_pop(scope.pop).await?,
            global: self.count_active_flowspec_global().await?,
            prefix,
            recent,
        })
    }

    async fn insert_observed_rules(
        &self,
        rows: &[crate::domain::ObservedRule],
        _: Option<i64>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<i64> {
        self.observed_write(fence)?;
        let mut stored = self.observed_rules.lock().unwrap();
        let Some(first) = rows.first() else {
            return Err(PrefixdError::Internal("no observed rules to store".into()));
        };
        let of_pop = |stored: &[crate::domain::ObservedRule]| {
            stored.iter().filter(|row| row.pop == first.pop).count()
        };
        if stored
            .iter()
            .any(|old| old.observation_id == first.observation_id)
        {
            return Ok(of_pop(&stored) as i64);
        }
        let room = crate::domain::MAX_OBSERVED_RULES as usize - rows.len();
        let mut excess = of_pop(&stored).saturating_sub(room);
        stored.retain(|row| {
            let goes = row.pop == first.pop && excess > 0;
            excess -= usize::from(goes);
            !goes
        });
        for row in rows {
            let sequence = stored.last().map_or(1, |last| last.sequence + 1);
            stored.push(crate::domain::ObservedRule {
                sequence,
                ..row.clone()
            });
        }
        Ok(of_pop(&stored) as i64)
    }

    async fn mark_observed_unban(
        &self,
        unban: &crate::domain::ObservedUnban,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        self.observed_write(fence)?;
        let mut stored = self.observed_rules.lock().unwrap();
        let mut events = None;
        for row in stored.iter_mut().filter(|row| unban.selects(row)) {
            if unban.outgoing
                && match row.direction {
                    Some(direction) => direction == crate::domain::Direction::Incoming,
                    None => events
                        .get_or_insert_with(|| self.events.lock().unwrap())
                        .iter()
                        .any(|e| e.event_id == row.event_id && is_incoming(e)),
                }
            {
                continue;
            }
            row.unban_reported_at = Some(unban.at);
        }
        Ok(())
    }

    async fn prune_observed_rules(
        &self,
        pop: &str,
        cutoff: Timestamp,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<u64> {
        self.observed_write(fence)?;
        let mut stored = self.observed_rules.lock().unwrap();
        let old = |row: &crate::domain::ObservedRule| row.pop == pop && row.observed_at < cutoff;
        let mut times: Vec<_> = (stored.iter().filter(|row| old(row)))
            .map(|row| (row.observed_at, row.sequence))
            .collect();
        times.sort_unstable();
        times.truncate(crate::domain::OBSERVED_BATCH as usize);
        stored.retain(|row| (times.binary_search(&(row.observed_at, row.sequence))).is_err());
        Ok(times.len() as u64)
    }

    async fn observed_totals(
        &self,
        _pop: &str,
        _start: jiff::Timestamp,
        _end: jiff::Timestamp,
        _playbook: Option<&str>,
        _now: jiff::Timestamp,
        _observing: &std::collections::BTreeMap<String, String>,
    ) -> Result<crate::domain::ObservedTotals> {
        Ok(self.observed_totals.lock().unwrap().clone())
    }

    async fn attack_senders(
        &self,
        start: jiff::Timestamp,
        end: jiff::Timestamp,
    ) -> Result<crate::domain::AttackSenders> {
        let mut events = self.events.lock().unwrap().clone();
        events.retain(|event| (start..end).contains(&event.ingested_at));
        events.sort_by_key(|event| std::cmp::Reverse((event.ingested_at, event.event_id)));
        let reports = events.into_iter().filter_map(|event| {
            Some(Ok(crate::domain::SentReport {
                sent_bps: event.sent_bps?,
                sent_pps: event.sent_pps?,
                victim_ip: event.victim_ip,
                customer_id: event.customer_id,
                ingested_at: event.ingested_at,
                vector: event.vector,
                source: event.source,
                ban_admission_pop: event.ban_admission_pop,
            }))
        });
        crate::domain::attack_senders(futures_util::stream::iter(reports)).await
    }

    async fn list_observed_rules(
        &self,
        filters: &super::ObservedListParams,
    ) -> Result<super::ObservedPage> {
        let mut rows = self.observed_rules.lock().unwrap().clone();
        rows.retain(|row| row.pop == filters.pop);
        let oldest_kept = rows.first().map(|row| row.observed_at);
        rows.retain(|row| {
            filters.before.is_none_or(|before| row.sequence < before)
                && filters.start.is_none_or(|start| row.observed_at >= start)
                && filters.end.is_none_or(|end| row.observed_at < end)
                && filters.playbook.as_ref().is_none_or(|p| row.playbook == *p)
                && filters.event_id.is_none_or(|id| row.event_id == id)
                && filters.result.is_none_or(|result| row.result == result)
        });
        rows.reverse();
        rows.truncate(filters.limit as usize);
        Ok(super::ObservedPage { rows, oldest_kept })
    }

    async fn audit_actions(&self) -> Result<Vec<String>> {
        let audit = self.audit.lock().unwrap();
        Ok(audit
            .iter()
            .map(|entry| &entry.action)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .cloned()
            .collect())
    }

    async fn list_audit_filtered(
        &self,
        filters: &super::AuditListParams,
    ) -> Result<Vec<super::AuditListEntry>> {
        let params = &filters.pagination;
        let mitigations = self.mitigations.lock().unwrap();
        let addresses: std::collections::HashMap<_, _> = mitigations
            .iter()
            .map(|m| (m.mitigation_id, m.victim_ip.as_str()))
            .collect();
        let mitigation_ip = |e: &AuditEntry| {
            if e.target_type.as_deref() != Some("mitigation") {
                return None;
            }
            addresses
                .get(&Uuid::parse_str(e.target_id.as_deref()?).ok()?)
                .copied()
        };
        let audit = self.audit.lock().unwrap();
        let mut matching: Vec<_> = audit
            .iter()
            .filter(|e| filters.action.as_ref().is_none_or(|v| v == &e.action))
            .filter(|e| {
                filters
                    .actor_type
                    .as_deref()
                    .is_none_or(|v| v == e.actor_type.as_str())
            })
            .filter(|e| {
                filters
                    .actor_id
                    .as_ref()
                    .is_none_or(|v| Some(v) == e.actor_id.as_ref())
            })
            .filter(|e| {
                filters
                    .operation_id
                    .as_deref()
                    .is_none_or(|v| e.details["operation_id"] == v)
            })
            .filter(|e| {
                filters.victim_ip.as_deref().is_none_or(|v| {
                    let matches = |stored: &str| crate::domain::same_victim(stored, v);
                    e.details["victim_ip"].as_str().is_some_and(matches)
                        || mitigation_ip(e).is_some_and(matches)
                })
            })
            .filter(|e| {
                filters.query.as_deref().is_none_or(|q| {
                    if q.is_empty() {
                        return true;
                    }
                    let mut id = uuid::Uuid::encode_buffer();
                    [
                        Some(&*e.audit_id.as_hyphenated().encode_lower(&mut id)),
                        Some(e.action.as_str()),
                        Some(e.actor_type.as_str()),
                        e.actor_id.as_deref(),
                        e.target_type.as_deref(),
                        e.target_id.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                    .any(|s| {
                        s.as_bytes()
                            .windows(q.len())
                            .any(|w| w.eq_ignore_ascii_case(q.as_bytes()))
                    })
                })
            })
            .filter(|e| {
                filters
                    .target_type
                    .as_ref()
                    .is_none_or(|t| e.target_type.as_ref() == Some(t))
                    && filters
                        .target_id
                        .as_ref()
                        .is_none_or(|id| e.target_id.as_ref() == Some(id))
                    && (filters.targets.is_empty()
                        || filters.targets.iter().any(|(target_type, target_id)| {
                            e.target_type.as_deref() == Some(target_type.as_str())
                                && e.target_id.as_deref() == Some(target_id.as_str())
                        }))
            })
            .filter(|e| {
                params
                    .cursor
                    .is_none_or(|c| (e.timestamp, e.audit_id) < (c.timestamp, c.id))
            })
            .filter(|e| params.start.is_none_or(|s| e.timestamp >= s))
            .filter(|e| params.end.is_none_or(|end| e.timestamp < end))
            .collect();
        matching.sort_unstable_by_key(|e| std::cmp::Reverse((e.timestamp, e.audit_id)));
        Ok(matching
            .into_iter()
            .take(params.limit as usize)
            .map(|e| super::AuditListEntry {
                entry: e.clone(),
                victim_ip: e.details["victim_ip"]
                    .as_str()
                    .or_else(|| mitigation_ip(e))
                    .map(str::to_owned),
            })
            .collect())
    }

    async fn active_mitigations_for_pop(&self, pop: &str) -> Result<Vec<Mitigation>> {
        #[cfg(test)]
        pause_once(&self.before_active_read).await;
        let owners = self.active_mitigation_inventory(Some(pop)).await;
        #[cfg(test)]
        {
            self.active_pop_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            pause_once(&self.after_active_read).await;
            run_once(&self.on_owner_read);
        }
        owners
    }

    async fn active_mitigation_inventory(&self, pop: Option<&str>) -> Result<Vec<Mitigation>> {
        #[cfg(test)]
        if self
            .fail_active_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::Internal(
                "mitigation inventory unavailable".into(),
            ));
        }
        Ok(self
            .mitigations
            .lock()
            .unwrap()
            .iter()
            .rev()
            .filter(|m| pop.is_none_or(|pop| m.pop == pop) && m.is_active())
            .cloned()
            .collect())
    }

    async fn begin_withdrawal(
        &self,
        request: &WithdrawalRequest,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<WithdrawalRequest> {
        #[cfg(test)]
        self.withdrawal_begin_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if *self.fail_withdrawal_begin.lock().unwrap() == Some(request.mitigation_id) {
            return Err(PrefixdError::Internal("seeded intent write failure".into()));
        }
        let bindings = self.speaker_bindings.lock().unwrap();
        if bindings.pops.get(&request.pop).copied() != request.target_id {
            return Err(crate::domain::binding_mismatch());
        }
        let mitigations = self.mitigations.lock().unwrap();
        let mut withdrawals = self.withdrawals.lock().unwrap();
        // PostgreSQL checks the fence last, after its lock waits.
        let commit = || {
            #[cfg(test)]
            run_once(&self.before_withdrawal_commit);
            fence.map_or(Ok(()), |(fence, epoch)| fence.ensure_epoch(epoch))
        };
        if let Some(existing) = withdrawals
            .iter()
            .find(|r| r.mitigation_id == request.mitigation_id)
        {
            return if existing.completed_at.is_none()
                && existing.pop == request.pop
                && existing.target_id == request.target_id
            {
                commit()?;
                Ok(existing.clone())
            } else {
                Err(crate::error::PrefixdError::conflict(
                    ConflictCause::WithdrawalState,
                    "withdrawal already completed",
                ))
            };
        }
        if !mitigations.iter().any(|m| {
            m.mitigation_id == request.mitigation_id
                && m.is_active()
                && m.updated_at == request.mitigation_updated_at
                && m.pop == request.pop
        }) {
            return Err(crate::error::PrefixdError::conflict(
                ConflictCause::WithdrawalState,
                "mitigation changed before withdrawal was persisted",
            ));
        }
        commit()?;
        withdrawals.push(request.clone());
        if request.actor_type == "operator" {
            let at = request.requested_at;
            self.end_matching(crate::domain::AttackEnd::Withdrawal, at, |event| {
                let linked = &event.outcome.outcome_mitigation_ids;
                event.ban_admission_pop.as_deref() == Some(&request.pop)
                    && linked.contains(&request.mitigation_id)
                    && !mitigations.iter().any(|m| {
                        linked.contains(&m.mitigation_id)
                            && m.mitigation_id != request.mitigation_id
                            && is_live(m, &withdrawals, at)
                    })
            });
        }
        Ok(request.clone())
    }

    async fn begin_safelisted_withdrawals(
        &self,
        requests: &[WithdrawalRequest],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<WithdrawalBatchOutcome> {
        if requests.is_empty() {
            return Ok(WithdrawalBatchOutcome::default());
        }
        let failed = *self.fail_withdrawal_begin.lock().unwrap();
        if requests
            .iter()
            .any(|request| Some(request.mitigation_id) == failed)
        {
            return Err(PrefixdError::Internal("seeded intent write failure".into()));
        }
        let bindings = self.speaker_bindings.lock().unwrap();
        let mitigations = self.mitigations.lock().unwrap();
        let mut withdrawals = self.withdrawals.lock().unwrap();
        let mut stored = Vec::new();
        let mut conflicts = Vec::new();
        for request in requests {
            let message = if withdrawals
                .iter()
                .any(|row| row.mitigation_id == request.mitigation_id && row.completed_at.is_none())
            {
                "mitigation already has a pending withdrawal"
            } else if bindings.pops.get(&request.pop).copied() != request.target_id
                || withdrawals
                    .iter()
                    .any(|row| row.mitigation_id == request.mitigation_id)
                || !mitigations.iter().any(|m| {
                    m.mitigation_id == request.mitigation_id
                        && m.is_active()
                        && m.updated_at.as_microsecond()
                            == request.mitigation_updated_at.as_microsecond()
                        && m.pop == request.pop
                })
            {
                "mitigation or speaker target changed before withdrawal was persisted"
            } else {
                stored.push(request.clone());
                continue;
            };
            conflicts.push(WithdrawalConflict {
                mitigation_id: request.mitigation_id,
                message: message.into(),
            });
        }
        #[cfg(test)]
        run_once(&self.before_withdrawal_commit);
        fence.map_or(Ok(()), |(fence, epoch)| fence.ensure_epoch(epoch))?;
        withdrawals.extend(stored.iter().cloned());
        Ok(WithdrawalBatchOutcome { stored, conflicts })
    }

    async fn completed_flowspec(
        &self,
        target: Uuid,
        pop: &str,
        hashes: &[String],
    ) -> Result<Vec<super::CompletedFlowSpec>> {
        #[cfg(test)]
        {
            use std::sync::atomic::Ordering::SeqCst;
            self.history_reads.fetch_add(1, SeqCst);
            if self.fail_history.load(SeqCst) {
                return Err(PrefixdError::DatabaseBudgetExceeded);
            }
        }
        let rows = self.mitigations.lock().unwrap();
        let requests = self.withdrawals.lock().unwrap();
        let mut found = Vec::new();
        for hash in hashes {
            let mut history: Vec<_> = requests
                .iter()
                .filter(|r| {
                    r.target_id == Some(target)
                        && r.pop == pop
                        && r.nlri_hash == *hash
                        && r.completed_at.is_some()
                        && r.rule_kind == "flowspec"
                        && r.speaker_delete_required
                })
                .collect();
            history.sort_unstable_by_key(|r| std::cmp::Reverse((r.completed_at, r.operation_id)));
            for (index, r) in history.into_iter().take(9).enumerate() {
                if let Some(m) = rows.iter().find(|m| m.mitigation_id == r.mitigation_id) {
                    found.push(super::CompletedFlowSpec {
                        operation_id: r.operation_id,
                        mitigation_id: r.mitigation_id,
                        nlri_hash: hash.clone(),
                        rule_json: r.rule_json.clone(),
                        terminal_status: r.terminal_status.clone(),
                        position: index as i64 + 1,
                        pop: m.pop.clone(),
                        status: m.status.as_str().into(),
                        origin_mode: m.origin_mode.map(|mode| mode.as_str().into()),
                    });
                }
            }
        }
        Ok(found)
    }

    async fn pending_withdrawals(&self, pop: Option<&str>) -> Result<Vec<WithdrawalRequest>> {
        self.pending_ledger_available()?;
        #[cfg(test)]
        self.pending_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(self
            .withdrawals
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.completed_at.is_none() && pop.is_none_or(|p| p == r.pop))
            .cloned()
            .collect())
    }

    async fn pending_withdrawal(
        &self,
        operation_id: Uuid,
        pop: &str,
    ) -> Result<Option<WithdrawalRequest>> {
        self.pending_ledger_available()?;
        #[cfg(test)]
        run_once(&self.on_pending_read);
        Ok(self
            .withdrawals
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.operation_id == operation_id && r.completed_at.is_none() && r.pop == pop)
            .cloned())
    }

    async fn record_operations_degraded(
        &self,
        pop: &str,
        kind: crate::domain::OperationsIncidentKind,
        causes: &[String],
        expected: Option<(Uuid, &[String])>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<crate::domain::OperationsIncidentTransition> {
        #[cfg(test)]
        if self
            .fail_operations_writes
            .load(std::sync::atomic::Ordering::SeqCst)
            || *self.fail_operations_write_kind.lock().unwrap() == Some(kind)
        {
            return Err(crate::error::PrefixdError::StorageUnavailable);
        }
        if stop.is_some_and(|stop| *stop.borrow()) {
            return Err(crate::error::PrefixdError::ShuttingDown);
        }
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let raw: Vec<&str> = causes.iter().map(String::as_str).collect();
        let causes =
            crate::domain::normalize_operations_causes_for_kind(kind, &raw).ok_or_else(|| {
                crate::error::PrefixdError::Config("invalid operations incident cause".into())
            })?;
        let mut incidents = self.operations_incidents.lock().unwrap();
        let now = Timestamp::now();
        if let Some(row) = incidents
            .iter_mut()
            .find(|row| row.pop == pop && row.kind == kind && row.is_open())
        {
            if !crate::domain::operations_episode_matches(row, expected) {
                return Ok(crate::domain::OperationsIncidentTransition {
                    incident: row.clone(),
                    opened: false,
                    updated: false,
                    detail_updated: false,
                    stale: true,
                });
            }
            let updated = row.causes != causes;
            if updated {
                row.causes = causes;
                row.updated_at = now;
            }
            let incident = row.clone();
            drop(incidents);
            #[cfg(test)]
            if updated
                && self
                    .lose_operations_upsert_ack
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(crate::error::PrefixdError::StorageUnavailable);
            }
            return Ok(crate::domain::OperationsIncidentTransition {
                incident,
                opened: false,
                updated,
                detail_updated: false,
                stale: false,
            });
        }
        if let Some((closed, _)) = expected {
            let row = incidents
                .iter()
                .find(|row| row.pop == pop && row.kind == kind && row.incident_id == closed)
                .cloned()
                .ok_or_else(|| {
                    crate::error::PrefixdError::conflict(
                        crate::error::ConflictCause::OperationsIncident,
                        "operations incident episode not found",
                    )
                })?;
            return Ok(crate::domain::OperationsIncidentTransition {
                incident: row,
                opened: false,
                updated: false,
                detail_updated: false,
                stale: true,
            });
        }
        let row = crate::domain::OperationsIncident {
            incident_id: Uuid::new_v4(),
            pop: pop.into(),
            kind,
            causes,
            detail: None,
            opened_at: now,
            updated_at: now,
            resolved_at: None,
        };
        incidents.push(row.clone());
        drop(incidents);
        #[cfg(test)]
        if let Some((_, hook)) = self
            .on_operations_write
            .lock()
            .unwrap()
            .take_if(|(expected, _)| *expected == kind)
        {
            hook();
        }
        #[cfg(test)]
        if self
            .lose_operations_upsert_ack
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::StorageUnavailable);
        }
        Ok(crate::domain::OperationsIncidentTransition {
            incident: row,
            opened: true,
            updated: false,
            detail_updated: false,
            stale: false,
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
    ) -> Result<Option<crate::domain::OperationsIncident>> {
        #[cfg(test)]
        if self
            .fail_operations_writes
            .load(std::sync::atomic::Ordering::SeqCst)
            || *self.fail_operations_write_kind.lock().unwrap() == Some(kind)
        {
            return Err(crate::error::PrefixdError::StorageUnavailable);
        }
        if stop.is_some_and(|stop| *stop.borrow()) {
            return Err(crate::error::PrefixdError::ShuttingDown);
        }
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let mut incidents = self.operations_incidents.lock().unwrap();
        let Some(row) = incidents.iter_mut().find(|row| {
            row.pop == pop
                && row.kind == kind
                && row.is_open()
                && crate::domain::operations_episode_matches(row, Some((incident_id, causes)))
        }) else {
            return Ok(None);
        };
        let now = Timestamp::now();
        row.resolved_at = Some(now);
        row.updated_at = now;
        #[cfg(test)]
        if self
            .lose_operations_resolve_ack
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::StorageUnavailable);
        }
        Ok(Some(row.clone()))
    }

    async fn open_operations_incidents(
        &self,
        pop: &str,
    ) -> Result<Vec<crate::domain::OperationsIncident>> {
        #[cfg(test)]
        if self
            .fail_operations_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::StorageUnavailable);
        }
        #[cfg(test)]
        if self
            .stall_operations_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            std::future::pending::<()>().await;
        }
        #[cfg(test)]
        pause_once(&self.during_operations_read).await;
        let mut open: Vec<_> = self
            .operations_incidents
            .lock()
            .unwrap()
            .iter()
            .filter(|row| row.pop == pop && row.is_open())
            .cloned()
            .collect();
        open.sort_by(|left, right| {
            left.kind
                .cmp(&right.kind)
                .then_with(|| left.opened_at.cmp(&right.opened_at))
                .then_with(|| left.incident_id.cmp(&right.incident_id))
        });
        Ok(open)
    }

    async fn operations_state(
        &self,
        pop: &str,
        target_id: Option<Uuid>,
    ) -> Result<(
        Vec<crate::domain::OperationsIncident>,
        Option<Vec<crate::domain::RouterSessionPeer>>,
    )> {
        let open = self.open_operations_incidents(pop).await?;
        let peers = target_id.map(|target_id| {
            self.router_session_peers
                .lock()
                .unwrap()
                .iter()
                .filter(|((row_pop, row_target, _), _)| row_pop == pop && *row_target == target_id)
                .map(|(_, peer)| peer.clone())
                .collect()
        });
        Ok((open, peers))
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
        #[cfg(test)]
        self.operations_write_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        #[cfg(test)]
        if self
            .fail_operations_writes
            .load(std::sync::atomic::Ordering::SeqCst)
            || *self.fail_operations_write_kind.lock().unwrap()
                == Some(OperationsIncidentKind::Controller)
        {
            return Err(crate::error::PrefixdError::StorageUnavailable);
        }
        if stop.is_some_and(|stop| *stop.borrow()) {
            return Err(crate::error::PrefixdError::ShuttingDown);
        }
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let apply_peers = |changes: Option<&crate::domain::RouterSessionPeerChanges>| {
            let Some(changes) = changes.filter(|changes| !changes.is_empty()) else {
                return;
            };
            let mut peers = self.router_session_peers.lock().unwrap();
            for peer in &changes.upserts {
                peers.insert(
                    (
                        pop.to_string(),
                        changes.target_id,
                        peer.peer_address.clone(),
                    ),
                    peer.clone(),
                );
            }
            for address in &changes.deletes {
                peers.remove(&(pop.to_string(), changes.target_id, address.clone()));
            }
        };
        match &commit.incident {
            ControllerIncidentWrite::None => {
                apply_peers(commit.peer_changes);
                #[cfg(test)]
                if self
                    .lose_operations_upsert_ack
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(crate::error::PrefixdError::StorageUnavailable);
                }
                Ok(ControllerOperationsCommitResult::PeersOnly)
            }
            ControllerIncidentWrite::Upsert {
                causes,
                detail,
                expected,
            } => {
                let raw: Vec<&str> = causes.iter().map(String::as_str).collect();
                let causes = crate::domain::normalize_operations_causes_for_kind(
                    OperationsIncidentKind::Controller,
                    &raw,
                )
                .ok_or_else(|| {
                    crate::error::PrefixdError::Config("invalid operations incident cause".into())
                })?;
                let mut incidents = self.operations_incidents.lock().unwrap();
                let now = Timestamp::now();
                if let Some(row) = incidents.iter_mut().find(|row| {
                    row.pop == pop
                        && row.kind == OperationsIncidentKind::Controller
                        && row.is_open()
                }) {
                    if !crate::domain::operations_episode_matches(row, *expected) {
                        return Ok(ControllerOperationsCommitResult::Upsert(
                            crate::domain::OperationsIncidentTransition {
                                incident: row.clone(),
                                opened: false,
                                updated: false,
                                detail_updated: false,
                                stale: true,
                            },
                        ));
                    }
                    apply_peers(commit.peer_changes);
                    let causes_changed = row.causes != causes;
                    let detail_changed = row.detail.as_deref() != *detail;
                    if causes_changed || detail_changed {
                        row.causes = causes;
                        row.detail = detail.map(str::to_owned);
                        row.updated_at = now;
                    }
                    let incident = row.clone();
                    drop(incidents);
                    #[cfg(test)]
                    if (causes_changed || detail_changed)
                        && self
                            .lose_operations_upsert_ack
                            .swap(false, std::sync::atomic::Ordering::SeqCst)
                    {
                        return Err(crate::error::PrefixdError::StorageUnavailable);
                    }
                    return Ok(ControllerOperationsCommitResult::Upsert(
                        crate::domain::OperationsIncidentTransition {
                            incident,
                            opened: false,
                            updated: causes_changed,
                            detail_updated: !causes_changed && detail_changed,
                            stale: false,
                        },
                    ));
                }
                if let Some((closed, _)) = expected {
                    let row = incidents
                        .iter()
                        .find(|row| {
                            row.pop == pop
                                && row.kind == OperationsIncidentKind::Controller
                                && row.incident_id == *closed
                        })
                        .cloned()
                        .ok_or_else(|| {
                            crate::error::PrefixdError::conflict(
                                crate::error::ConflictCause::OperationsIncident,
                                "operations incident episode not found",
                            )
                        })?;
                    return Ok(ControllerOperationsCommitResult::Upsert(
                        crate::domain::OperationsIncidentTransition {
                            incident: row,
                            opened: false,
                            updated: false,
                            detail_updated: false,
                            stale: true,
                        },
                    ));
                }
                apply_peers(commit.peer_changes);
                let row = crate::domain::OperationsIncident {
                    incident_id: Uuid::new_v4(),
                    pop: pop.into(),
                    kind: OperationsIncidentKind::Controller,
                    causes,
                    detail: detail.map(str::to_owned),
                    opened_at: now,
                    updated_at: now,
                    resolved_at: None,
                };
                incidents.push(row.clone());
                drop(incidents);
                #[cfg(test)]
                if let Some((_, hook)) = self
                    .on_operations_write
                    .lock()
                    .unwrap()
                    .take_if(|(expected, _)| *expected == OperationsIncidentKind::Controller)
                {
                    hook();
                }
                #[cfg(test)]
                if self
                    .lose_operations_upsert_ack
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(crate::error::PrefixdError::StorageUnavailable);
                }
                Ok(ControllerOperationsCommitResult::Upsert(
                    crate::domain::OperationsIncidentTransition {
                        incident: row,
                        opened: true,
                        updated: false,
                        detail_updated: false,
                        stale: false,
                    },
                ))
            }
            ControllerIncidentWrite::Resolve {
                incident_id,
                causes,
                detail,
            } => {
                let mut incidents = self.operations_incidents.lock().unwrap();
                let Some(row) = incidents.iter_mut().find(|row| {
                    row.pop == pop
                        && row.kind == OperationsIncidentKind::Controller
                        && row.is_open()
                        && crate::domain::operations_episode_matches(
                            row,
                            Some((*incident_id, causes)),
                        )
                }) else {
                    return Ok(ControllerOperationsCommitResult::Resolved(None));
                };
                apply_peers(commit.peer_changes);
                let now = Timestamp::now();
                row.resolved_at = Some(now);
                row.updated_at = now;
                if let Some(detail) = detail {
                    row.detail = Some((*detail).to_owned());
                }
                let incident = row.clone();
                drop(incidents);
                #[cfg(test)]
                if self
                    .lose_operations_resolve_ack
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(crate::error::PrefixdError::StorageUnavailable);
                }
                Ok(ControllerOperationsCommitResult::Resolved(Some(incident)))
            }
        }
    }

    async fn delete_resolved_operations_incidents(
        &self,
        pop: &str,
        cutoff: jiff::Timestamp,
        limit: i64,
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<u64> {
        #[cfg(test)]
        if self
            .fail_operations_writes
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::StorageUnavailable);
        }
        if stop.is_some_and(|stop| *stop.borrow()) {
            return Err(crate::error::PrefixdError::ShuttingDown);
        }
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let mut incidents = self.operations_incidents.lock().unwrap();
        let mut deleted = 0u64;
        let mut index = 0;
        while index < incidents.len() && (deleted as i64) < limit.max(0) {
            if incidents[index].pop == pop
                && incidents[index].resolved_at.is_some_and(|at| at < cutoff)
            {
                incidents.remove(index);
                deleted += 1;
            } else {
                index += 1;
            }
        }
        Ok(deleted)
    }

    async fn withdrawal_backlog(
        &self,
        pop: &str,
        target_id: Option<Uuid>,
    ) -> Result<WithdrawalBacklog> {
        self.pending_ledger_available()?;
        let withdrawals = self.withdrawals.lock().unwrap();
        let now = Timestamp::now();
        let mut pending = 0i64;
        let mut oldest: Option<jiff::SignedDuration> = None;
        let mut clock_skew = false;
        for request in withdrawals
            .iter()
            .filter(|request| request.pop == pop && request.completed_at.is_none())
        {
            if request.target_id != target_id {
                return Err(crate::domain::binding_mismatch());
            }
            pending += 1;
            let age = now - request.requested_at;
            oldest = Some(oldest.map_or(age, |current| current.max(age)));
            clock_skew |= request.requested_at > now;
        }
        let oldest_seconds =
            oldest.map_or(0.0, |age| (age.as_micros().max(0) as f64) / 1_000_000.0);
        Ok(WithdrawalBacklog {
            pending,
            oldest_seconds,
            clock_skew,
        })
    }

    async fn finish_withdrawal(
        &self,
        request: &WithdrawalRequest,
        unreached: &[crate::domain::UnreachedRouter],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<Option<Mitigation>> {
        let mut mitigations = self.mitigations.lock().unwrap();
        let mut withdrawals = self.withdrawals.lock().unwrap();
        let Some(pending) = withdrawals.iter_mut().find(|r| {
            r.operation_id == request.operation_id
                && r.mitigation_id == request.mitigation_id
                && r.pop == request.pop
                && r.target_id == request.target_id
                && r.completed_at.is_none()
        }) else {
            return Ok(None);
        };
        let Some(mitigation) = mitigations.iter_mut().find(|m| {
            m.mitigation_id == pending.mitigation_id
                && m.updated_at == pending.mitigation_updated_at
                && m.pop == pending.pop
                && m.is_active()
        }) else {
            return Ok(None);
        };
        let mut audit = self.audit.lock().unwrap();
        #[cfg(test)]
        run_once(&self.before_withdrawal_finish);
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        if pending.is_expiry() {
            mitigation.expire();
        } else {
            mitigation.withdraw(Some(pending.reason.clone()));
        }
        if let Some(upstreams) = &mut mitigation.upstreams
            && !unreached.is_empty()
        {
            upstreams.withdrawn_not_established = unreached.to_vec();
        }
        audit.push(pending.audit_entry(mitigation));
        pending.completed_at = Some(Timestamp::now());
        #[cfg(test)]
        run_once(&self.after_withdrawal_finish);
        Ok(Some(mitigation.clone()))
    }

    async fn insert_mitigation(&self, m: &Mitigation) -> Result<()> {
        #[cfg(test)]
        self.attempted_write();
        self.mitigations.lock().unwrap().push(m.clone());
        Ok(())
    }

    async fn check_new_mitigation_rate(&self, pop: &str, max: u32) -> Result<()> {
        #[cfg(test)]
        if self
            .fail_quota_reads
            .load(std::sync::atomic::Ordering::SeqCst)
            || self
                .fail_creation_rate_reads
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::Internal(
                "sensitive storage diagnostic".into(),
            ));
        }

        let since = Timestamp::now() - super::repository::NEW_MITIGATION_WINDOW;
        let count = self
            .mitigations
            .lock()
            .unwrap()
            .iter()
            .filter(|existing| existing.pop == pop && existing.created_at > since)
            .count();
        super::repository::check_new_mitigation_rate(u32::try_from(count).unwrap_or(u32::MAX), max)
    }

    async fn admit_mitigation(
        &self,
        m: &Mitigation,
        quotas: &crate::config::QuotasConfig,
        blackhole: &crate::config::BlackholeConfig,
        actor: &crate::observability::CreationActor,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        #[cfg(test)]
        self.attempted_write();
        if !m.is_active() {
            return Err(crate::error::PrefixdError::Internal(format!(
                "admission requires live intent; mitigation status is {}",
                m.status
            )));
        }
        #[cfg(test)]
        run_once(&self.before_admission);
        self.hold_automation_for(&m.pop, actor)?;
        // Snapshot before the admission locks, as PostgreSQL reads events inside its lock.
        let detector_events = self.detector_event_ids();
        let mut mitigations = self.mitigations.lock().unwrap();
        let diversion_rows = self.diversions.lock().unwrap();
        let destination = if m.match_criteria.dst_prefix.is_empty() {
            let scope = m.match_criteria.scope.as_ref().ok_or_else(|| {
                crate::error::PrefixdError::InvalidRequest(
                    "source-only admission requires VPN scope".into(),
                )
            })?;
            let max = quotas.source_only_limit.ok_or_else(|| {
                crate::error::PrefixdError::InvalidRequest(
                    "source-only admission requires its scope quota".into(),
                )
            })?;
            crate::domain::FlowSpecNlri::from(&m.match_criteria)
                .validate()
                .map_err(|error| crate::error::PrefixdError::InvalidRequest(error.to_string()))?;
            let count = mitigations
                .iter()
                .filter(|existing| {
                    existing.is_active()
                        && existing.pop == m.pop
                        && existing.match_criteria.dst_prefix.is_empty()
                        && existing
                            .match_criteria
                            .scope
                            .as_ref()
                            .is_some_and(|other| other.identity == scope.identity)
                })
                .count();
            super::repository::check_active_quota(
                "source_only",
                u32::try_from(count).unwrap_or(u32::MAX),
                max,
            )?;
            match scope.identity.family {
                crate::domain::VpnFlowSpecFamily::Ipv4 => "0.0.0.0/0",
                crate::domain::VpnFlowSpecFamily::Ipv6 => "::/0",
            }
        } else {
            &m.match_criteria.dst_prefix
        };
        let prefix: ipnet::IpNet = destination.parse().map_err(|_| {
            crate::error::PrefixdError::InvalidRequest("invalid mitigation prefix".into())
        })?;
        if diversion_rows.iter().any(|row| {
            row.pop == m.pop
                && row.status.outstanding()
                && prefix.contains(
                    &row.rule
                        .nlri
                        .dst_prefix
                        .parse::<ipnet::IpNet>()
                        .expect("validated diversion")
                        .addr(),
                )
        }) {
            return Err(crate::error::PrefixdError::conflict(
                ConflictCause::PairOverlap,
                "victim has live or pending scrubber diversion",
            ));
        }
        // A pair's return leg selects its victim as source (ADR 030 R5).
        if let Some(source) = m
            .match_criteria
            .src_prefix
            .as_deref()
            .and_then(|source| source.parse::<ipnet::IpNet>().ok())
            && diversion_rows.iter().any(|row| {
                row.pop == m.pop
                    && row.status.outstanding()
                    && row.return_rule.is_some()
                    && row
                        .rule
                        .victim()
                        .is_some_and(|victim| source.contains(&victim))
            })
        {
            return Err(crate::error::PrefixdError::conflict(
                ConflictCause::PairOverlap,
                "source contains the victim of a live or pending scrubber return leg",
            ));
        }
        if m.action_type != crate::domain::ActionType::Blackhole {
            if let Some(customer_id) = &m.customer_id {
                let count = mitigations
                    .iter()
                    .filter(|existing| {
                        existing.is_active()
                            && existing.action_type != crate::domain::ActionType::Blackhole
                            && existing.customer_id.as_ref() == Some(customer_id)
                    })
                    .count();
                super::repository::check_active_quota(
                    "customer",
                    u32::try_from(
                        count
                            + diversion_rows
                                .iter()
                                .filter(|existing| {
                                    existing.status.outstanding()
                                        && existing.customer_id
                                            == m.customer_id.clone().unwrap_or_default()
                                })
                                .map(|existing| existing.legs().count())
                                .sum::<usize>(),
                    )
                    .unwrap_or(u32::MAX),
                    quotas.max_active_per_customer,
                )?;
                // The detector prefix budget never caps manual CIDRs.
                if matches!(actor, crate::observability::CreationActor::Detector { .. })
                    && crate::domain::is_prefix_destination(&m.match_criteria.dst_prefix)
                {
                    let prefix_count = mitigations
                        .iter()
                        .filter(|existing| {
                            is_detector_prefix(existing, customer_id, &detector_events)
                        })
                        .count();
                    super::repository::check_active_quota(
                        "prefix_customer",
                        u32::try_from(prefix_count).unwrap_or(u32::MAX),
                        quotas.max_active_prefix_per_customer,
                    )?;
                }
            }
            let count = mitigations
                .iter()
                .filter(|existing| {
                    existing.is_active()
                        && existing.action_type != crate::domain::ActionType::Blackhole
                        && existing.pop == m.pop
                })
                .count();
            super::repository::check_active_quota(
                "pop",
                u32::try_from(
                    count
                        + diversion_rows
                            .iter()
                            .filter(|existing| {
                                existing.status.outstanding() && existing.pop == m.pop
                            })
                            .map(|existing| existing.legs().count())
                            .sum::<usize>(),
                )
                .unwrap_or(u32::MAX),
                quotas.max_active_per_pop,
            )?;
            let count = mitigations
                .iter()
                .filter(|existing| {
                    existing.is_active()
                        && existing.action_type != crate::domain::ActionType::Blackhole
                })
                .count();
            super::repository::check_active_quota(
                "global",
                u32::try_from(
                    count
                        + diversion_rows
                            .iter()
                            .filter(|existing| existing.status.outstanding())
                            .map(|existing| existing.legs().count())
                            .sum::<usize>(),
                )
                .unwrap_or(u32::MAX),
                quotas.max_active_global,
            )?;
        }
        if m.action_type == crate::domain::ActionType::Blackhole {
            let blackholes = || {
                mitigations.iter().filter(|existing| {
                    existing.is_active()
                        && existing.action_type == crate::domain::ActionType::Blackhole
                })
            };
            for (quota_type, count, max) in [
                (
                    "blackhole_pop",
                    blackholes()
                        .filter(|existing| existing.pop == m.pop)
                        .count(),
                    blackhole.max_active_per_pop,
                ),
                (
                    "blackhole_global",
                    blackholes().count(),
                    blackhole.max_active_global,
                ),
            ] {
                super::repository::check_active_quota(
                    quota_type,
                    u32::try_from(count).unwrap_or(u32::MAX),
                    max,
                )?;
            }
        }
        let since = Timestamp::now() - super::repository::NEW_MITIGATION_WINDOW;
        let count = mitigations
            .iter()
            .filter(|existing| existing.pop == m.pop && existing.created_at > since)
            .count();
        super::repository::check_new_mitigation_rate(
            u32::try_from(
                count
                    + diversion_rows
                        .iter()
                        .filter(|existing| existing.pop == m.pop && existing.created_at > since)
                        .count(),
            )
            .unwrap_or(u32::MAX),
            quotas.max_new_per_minute,
        )?;
        let mut events = self.events.lock().unwrap();
        let mut audit = self.audit.lock().unwrap();
        #[cfg(test)]
        run_once(&self.before_admission_commit);
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        mitigations.push(m.clone());
        record_ban_mitigation(&mut events, m.last_event_id, m.mitigation_id);
        audit.push(AuditEntry::mitigation_created(m, actor));
        #[cfg(test)]
        run_once(&self.after_admission);
        Ok(())
    }

    async fn change_upstreams(
        &self,
        change: &crate::domain::UpstreamChange<'_>,
        guard: &crate::domain::UnbanCommitGuard<'_>,
    ) -> Result<Option<Mitigation>> {
        #[cfg(test)]
        pause_once(&self.before_upstream_change).await;
        let bindings = self.speaker_bindings.lock().unwrap();
        let mut rows = self.mitigations.lock().unwrap();
        let withdrawals = self.withdrawals.lock().unwrap();
        let safelist = self.safelist.lock().unwrap();
        let mut audit = self.audit.lock().unwrap();
        let expected = change.expected;
        if bindings.pops.get(&expected.pop).copied() != change.target_id {
            return Err(crate::domain::binding_mismatch());
        }
        let index = rows
            .iter()
            .position(|m| m.mitigation_id == expected.mitigation_id)
            .ok_or_else(crate::domain::upstream_conflict)?;
        if withdrawals
            .iter()
            .any(|w| w.mitigation_id == expected.mitigation_id && w.completed_at.is_none())
        {
            return Err(crate::domain::upstream_conflict());
        }
        for entry in safelist.iter() {
            if safelist_overlaps(&entry.prefix, &expected.victim_ip)? {
                return Err(crate::domain::extension_safelisted(&expected.victim_ip));
            }
        }
        let mut updated = rows[index].clone();
        if !change.apply(&mut updated, change.clock.now())? {
            guard.ensure_held()?;
            return Ok(None);
        }
        #[cfg(test)]
        if self
            .fail_extension_audit
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(PrefixdError::StorageUnavailable);
        }
        let active = if updated.expires_at < expected.expires_at {
            rows.iter()
                .filter(|m| m.pop == expected.pop && m.is_active())
                .map(|m| {
                    if m.mitigation_id == expected.mitigation_id {
                        &updated
                    } else {
                        m
                    }
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        guard.enter_commit(active, change.deadline)?;
        #[cfg(test)]
        if self
            .fail_upstream_commit
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(PrefixdError::CreationCommitUnknown(sqlx::Error::Io(
                std::io::ErrorKind::ConnectionReset.into(),
            )));
        }
        audit.extend(change.audits(&updated));
        rows[index] = updated.clone();
        Ok(Some(updated))
    }

    async fn extend_flowspec_lifetime(
        &self,
        request: &crate::domain::LifetimeExtension,
        fence: &crate::fence::ControllerFence,
    ) -> Result<crate::domain::LifetimeExtensionOutcome> {
        use crate::domain::LifetimeExtensionOutcome;
        use crate::error::PrefixdError;

        let bindings = self.speaker_bindings.lock().unwrap();
        let mut mitigations = self.mitigations.lock().unwrap();
        let withdrawals = self.withdrawals.lock().unwrap();
        let safelist = self.safelist.lock().unwrap();
        let mut audit = self.audit.lock().unwrap();
        if bindings.pops.get(&request.expected.pop).copied() != request.target_id {
            return Err(crate::domain::binding_mismatch());
        }
        let current = mitigations
            .iter_mut()
            .find(|m| m.mitigation_id == request.expected.mitigation_id)
            .ok_or(PrefixdError::MitigationNotFound(
                request.expected.mitigation_id,
            ))?;
        let now = Timestamp::now();
        request.validate_current(current, now)?;
        if withdrawals.iter().any(|withdrawal| {
            withdrawal.mitigation_id == current.mitigation_id && withdrawal.completed_at.is_none()
        }) {
            return Err(PrefixdError::conflict(
                ConflictCause::PendingWithdrawal,
                "mitigation has a pending withdrawal",
            ));
        }
        let protection_prefix = if current.match_criteria.dst_prefix.is_empty() {
            current
                .match_criteria
                .src_prefix
                .as_deref()
                .ok_or_else(|| {
                    PrefixdError::InvalidRequest("source-only rule has no source prefix".into())
                })?
        } else {
            &current.match_criteria.dst_prefix
        };
        let destination = crate::domain::parse_flowspec_destination(protection_prefix)
            .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))?;
        for protected in safelist.iter() {
            let prefix = protected
                .prefix
                .parse::<ipnet::IpNet>()
                .or_else(|_| {
                    protected
                        .prefix
                        .parse::<std::net::IpAddr>()
                        .map(ipnet::IpNet::from)
                })
                .map_err(|_| PrefixdError::Internal("invalid stored safelist prefix".into()))?;
            if prefix.contains(&destination) || destination.contains(&prefix) {
                return Err(crate::domain::extension_safelisted(
                    &destination.to_string(),
                ));
            }
        }
        let previous_expires_at = current.expires_at;
        let proposed = now
            .checked_add(jiff::SignedDuration::from_secs(request.ttl_seconds.into()))
            .map_err(|_| PrefixdError::InvalidRequest("lifetime horizon is out of range".into()))?;
        let extended = proposed > current.expires_at;
        if extended {
            crate::guardrails::validate_total_lifetime(
                proposed - current.created_at,
                request.max_lifetime_seconds,
            )?;
        }
        request.ensure_fence(fence)?;
        #[cfg(test)]
        if extended
            && self
                .fail_extension_audit
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(PrefixdError::Internal("extension audit unavailable".into()));
        }
        if extended {
            let mut updated = current.clone();
            updated.expires_at = proposed;
            updated.updated_at = now;
            let cleared = updated.deferred_by.take();
            audit.push(request.audit(&updated));
            // Like PostgreSQL, the extension that raises expiry clears a
            // deferral and leaves `unban_hold_requested_until` alone (ADR 036 §3).
            if let Some(deferred) = &cleared {
                audit.push(AuditEntry::unban_deferral_cleared(
                    &updated,
                    deferred,
                    crate::observability::ActorType::Operator,
                    &request.actor,
                    "operator_extend",
                ));
            }
            *current = updated;
        }
        Ok(LifetimeExtensionOutcome {
            mitigation: current.clone(),
            previous_expires_at,
            extended,
        })
    }

    async fn update_mitigation(&self, m: &Mitigation) -> Result<()> {
        #[cfg(test)]
        self.attempted_write();
        let mut mitigations = self.mitigations.lock().unwrap();
        if let Some(existing) = mitigations
            .iter_mut()
            .find(|x| x.mitigation_id == m.mitigation_id)
        {
            // Like PostgreSQL, updates never rewrite the admitting mode or the
            // recorded policy decision.
            let origin_mode = existing.origin_mode;
            let policy_decision = existing.policy_decision.take();
            *existing = m.clone();
            existing.origin_mode = origin_mode;
            existing.policy_decision = policy_decision;
        }
        Ok(())
    }

    async fn extend_mitigation_for_event(
        &self,
        expected: &Mitigation,
        m: &Mitigation,
        waiting_event: Option<Uuid>,
        actor: &crate::observability::CreationActor,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        #[cfg(test)]
        self.attempted_write();
        self.hold_automation_for(&expected.pop, actor)?;
        let target = &expected.match_criteria.dst_prefix;
        let safelisted = self.is_safelisted(target).await?;
        let ended = waiting_event.is_some()
            && (expected.expires_at <= Timestamp::now()
                || expected.deferred_by.is_some()
                || safelisted);
        let mut mitigations = self.mitigations.lock().unwrap();
        let withdrawals = self.withdrawals.lock().unwrap();
        let existing = mitigations
            .iter_mut()
            .find(|row| row.mitigation_id == expected.mitigation_id)
            .ok_or(PrefixdError::MitigationNotFound(expected.mitigation_id))?;
        if existing != expected || !existing.is_active() || ended {
            return Err(PrefixdError::BanAdmissionChanged);
        }
        if withdrawals.iter().any(|request| {
            request.mitigation_id == existing.mitigation_id && request.completed_at.is_none()
        }) {
            return Err(PrefixdError::BanAdmissionChanged);
        }
        if safelisted {
            return Err(crate::domain::extension_safelisted(target));
        }
        let mut events = self.events.lock().unwrap();
        let mut audit = self.audit.lock().unwrap();
        #[cfg(test)]
        run_once(&self.before_extension_commit);
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let origin_mode = existing.origin_mode;
        let policy_decision = existing.policy_decision.take();
        let cleared = expected.deferred_by.clone();
        *existing = m.clone();
        existing.origin_mode = origin_mode;
        existing.policy_decision = policy_decision;
        if let Some(deferred) = &cleared {
            let (actor_type, actor_id) = match actor {
                crate::observability::CreationActor::Operator(id) => {
                    (crate::observability::ActorType::Operator, id.clone())
                }
                crate::observability::CreationActor::Detector {
                    actor_type,
                    actor_id,
                    ..
                } => (*actor_type, actor_id.clone()),
            };
            audit.push(crate::observability::AuditEntry::unban_deferral_cleared(
                m, deferred, actor_type, &actor_id, "ban",
            ));
        }
        let event_id = waiting_event.unwrap_or(m.last_event_id);
        record_ban_mitigation(&mut events, event_id, m.mitigation_id);
        Ok(())
    }

    async fn get_mitigation(&self, id: Uuid) -> Result<Option<Mitigation>> {
        #[cfg(test)]
        if *self.fail_mitigation_read.lock().unwrap() == Some(id) {
            return Err(PrefixdError::Internal("seeded row read failure".into()));
        }
        #[cfg(test)]
        self.mitigation_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mitigations = self.mitigations.lock().unwrap();
        Ok(mitigations.iter().find(|m| m.mitigation_id == id).cloned())
    }

    async fn automatic_withdrawals(&self, ids: &[Uuid]) -> Result<Vec<Uuid>> {
        use crate::observability::ActorType;
        self.pending_ledger_available()?;
        let requests = self.withdrawals.lock().unwrap();
        let audit = self.audit.lock().unwrap();
        Ok(ids
            .iter()
            .copied()
            .filter(|id| {
                if let Some(w) = requests.iter().find(|w| w.mitigation_id == *id) {
                    return w.completed_at.is_some()
                        && w.terminal_status == "withdrawn"
                        && (matches!(w.actor_type.as_str(), "system" | "detector")
                            || w.detector_source.is_some());
                }
                let target = id.to_string();
                let mut entries = audit
                    .iter()
                    .filter(|a| {
                        a.target_type.as_deref() == Some("mitigation")
                            && a.target_id.as_deref() == Some(&target)
                            && a.action == "withdraw"
                    })
                    .peekable();
                entries.peek().is_some()
                    && entries
                        .all(|a| matches!(a.actor_type, ActorType::System | ActorType::Detector))
            })
            .collect())
    }

    async fn get_mitigation_with_pending(&self, id: Uuid) -> Result<Option<MitigationListRow>> {
        let mitigation = self
            .mitigations
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.mitigation_id == id)
            .cloned();
        let Some(mitigation) = mitigation else {
            return Ok(None);
        };
        self.pending_ledger_available()?;
        let withdrawal_pending = self
            .withdrawals
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.mitigation_id == id && r.completed_at.is_none())
            .map(PendingWithdrawal::from);
        Ok(Some(MitigationListRow {
            mitigation,
            withdrawal_pending,
        }))
    }

    async fn find_active_by_scope(
        &self,
        scope_hash: &str,
        pop: &str,
    ) -> Result<Option<Mitigation>> {
        let mitigations = self.mitigations.lock().unwrap();
        Ok(mitigations
            .iter()
            .find(|m| m.scope_hash == scope_hash && m.pop == pop && m.is_active())
            .cloned())
    }

    async fn list_live_by_victim_and_source(
        &self,
        victim_ip: &str,
        pop: &str,
        source: &str,
        selection: super::LiveRules,
    ) -> Result<Vec<Mitigation>> {
        if self
            .fail_unban_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("seeded unban read failure".into()));
        }
        Ok(self.live_rules_of_source(victim_ip, pop, source, selection))
    }

    async fn list_mitigations_with_pending(
        &self,
        status_filter: Option<&[MitigationStatus]>,
        customer_id: Option<&str>,
        victim_ip: Option<&str>,
        acknowledged: Option<bool>,
        params: &MitigationListParams,
    ) -> Result<Vec<MitigationListRow>> {
        self.pending_ledger_available()?;
        let mitigations = self.mitigations.lock().unwrap();
        let withdrawals = self.withdrawals.lock().unwrap();
        let mut matching: Vec<_> = mitigations
            .iter()
            .filter(|m| {
                let has_pending = withdrawals
                    .iter()
                    .any(|r| r.completed_at.is_none() && r.mitigation_id == m.mitigation_id);
                let status_ok = match (status_filter, params.withdrawing) {
                    (None, false) => true,
                    (Some(statuses), false) => statuses.contains(&m.status),
                    (None, true) => has_pending,
                    (Some(statuses), true) => statuses.contains(&m.status) || has_pending,
                };
                let customer_ok = customer_id
                    .map(|cid| m.customer_id.as_deref() == Some(cid))
                    .unwrap_or(true);
                let ip_ok = victim_ip
                    .map(|ip| crate::domain::same_victim(&m.victim_ip, ip))
                    .unwrap_or(true);
                let ack_ok = acknowledged.is_none_or(|ack| {
                    if ack {
                        m.acknowledged_at.is_some()
                    } else {
                        m.acknowledged_at.is_none()
                    }
                });
                let pop_ok = params.pop.as_deref().is_none_or(|pop| m.pop == pop);
                let query_ok = params.query.as_deref().is_none_or(|query| {
                    let query = query.to_lowercase();
                    m.victim_ip.to_lowercase().contains(&query)
                        || m.vector.as_str().to_lowercase().contains(&query)
                        || m.customer_id
                            .as_deref()
                            .is_some_and(|customer| customer.to_lowercase().contains(&query))
                        || m.mitigation_id.to_string().contains(&query)
                });
                let cursor_ok = params.cursor.is_none_or(|cursor| {
                    let position = (cursor.timestamp, cursor.id);
                    match params.sort {
                        MitigationSort::CreatedAt => (m.created_at, m.mitigation_id) < position,
                        MitigationSort::ExpiresAt => (m.expires_at, m.mitigation_id) > position,
                    }
                });
                let start_ok = params.start.is_none_or(|s| m.created_at >= s);
                let end_ok = params.end.is_none_or(|e| m.created_at < e);
                status_ok
                    && customer_ok
                    && ip_ok
                    && ack_ok
                    && pop_ok
                    && query_ok
                    && cursor_ok
                    && start_ok
                    && end_ok
            })
            .collect();
        match params.sort {
            MitigationSort::CreatedAt => matching
                .sort_unstable_by_key(|m| std::cmp::Reverse((m.created_at, m.mitigation_id))),
            MitigationSort::ExpiresAt => {
                matching.sort_unstable_by_key(|m| (m.expires_at, m.mitigation_id));
            }
        }
        Ok(matching
            .into_iter()
            .take(params.limit as usize)
            .map(|m| MitigationListRow {
                mitigation: m.clone(),
                withdrawal_pending: withdrawals
                    .iter()
                    .find(|r| r.completed_at.is_none() && r.mitigation_id == m.mitigation_id)
                    .map(PendingWithdrawal::from),
            })
            .collect())
    }

    async fn acknowledge_mitigations(&self, ids: &[Uuid], operator_id: &str) -> Result<Vec<Uuid>> {
        let mut mitigations = self.mitigations.lock().unwrap();
        let now = Timestamp::now();
        let mut acknowledged = Vec::new();
        for m in mitigations.iter_mut() {
            if ids.contains(&m.mitigation_id)
                && m.acknowledged_at.is_none()
                && !matches!(m.status, MitigationStatus::Rejected)
            {
                m.acknowledged_at = Some(now);
                m.acknowledged_by = Some(operator_id.to_string());
                acknowledged.push(m.mitigation_id);
            }
        }
        Ok(acknowledged)
    }

    async fn count_active_by_customer(&self, customer_id: &str) -> Result<u32> {
        let mitigations = self.mitigations.lock().unwrap();
        Ok(mitigations
            .iter()
            .filter(|m| m.customer_id.as_deref() == Some(customer_id) && m.is_active())
            .count() as u32)
    }

    async fn count_active_by_pop(&self, pop: &str) -> Result<u32> {
        let mitigations = self.mitigations.lock().unwrap();
        Ok(mitigations
            .iter()
            .filter(|m| m.pop == pop && m.is_active())
            .count() as u32)
    }

    async fn read_health(
        &self,
        pop: &str,
    ) -> Result<(Result<Option<i32>>, Result<super::ActiveMitigationCounts>)> {
        #[cfg(test)]
        if self
            .stall_active_count
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return std::future::pending().await;
        }
        #[cfg(test)]
        pause_once(&self.during_health_count).await;
        #[cfg(test)]
        {
            let delay = *self.health_count_delay.lock().unwrap();
            if !delay.is_zero() {
                self.health_count_started.notify_one();
                tokio::time::sleep(delay).await;
            }
        }
        let mitigations = self.mitigations.lock().unwrap();
        let total = mitigations.iter().filter(|m| m.is_active()).count();
        let non_dry_run = mitigations
            .iter()
            .filter(|m| m.is_active() && m.pop == pop && !m.is_dry_run_origin())
            .count();
        #[cfg(test)]
        let applied = *self.applied_schema.lock().unwrap();
        #[cfg(not(test))]
        let applied = Some(super::migrate::LATEST_VERSION);
        Ok((
            Ok(applied),
            Ok(super::ActiveMitigationCounts {
                total: u32::try_from(total).unwrap_or(u32::MAX),
                non_dry_run: u32::try_from(non_dry_run).unwrap_or(u32::MAX),
            }),
        ))
    }

    async fn count_active_global(&self) -> Result<u32> {
        #[cfg(test)]
        if self
            .stall_active_count
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return std::future::pending().await;
        }
        let mitigations = self.mitigations.lock().unwrap();
        Ok(mitigations.iter().filter(|m| m.is_active()).count() as u32)
    }

    async fn count_active_flowspec_by_customer(&self, customer_id: &str) -> Result<u32> {
        #[cfg(test)]
        if self
            .fail_quota_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::Internal(
                "sensitive storage diagnostic".into(),
            ));
        }

        Ok(self.active_flowspec_usage(None, Some(customer_id)))
    }

    async fn count_active_flowspec_by_pop(&self, pop: &str) -> Result<u32> {
        #[cfg(test)]
        run_once(&self.on_quota_read);
        #[cfg(test)]
        if self
            .fail_quota_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::Internal(
                "sensitive storage diagnostic".into(),
            ));
        }

        Ok(self.active_flowspec_usage(Some(pop), None))
    }

    async fn count_active_flowspec_global(&self) -> Result<u32> {
        #[cfg(test)]
        if self
            .fail_quota_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::Internal(
                "sensitive storage diagnostic".into(),
            ));
        }

        Ok(self.active_flowspec_usage(None, None))
    }

    async fn active_quota_usage(&self, pop: &str) -> Result<QuotaUsage> {
        #[cfg(test)]
        pause_once(&self.during_quota_usage).await;
        #[cfg(test)]
        if self
            .fail_quota_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::Internal(
                "sensitive storage diagnostic".into(),
            ));
        }

        Ok(QuotaUsage {
            flowspec_pop: self.active_flowspec_usage(Some(pop), None),
            flowspec_global: self.active_flowspec_usage(None, None),
            blackhole_pop: self.active_blackhole_usage(Some(pop)),
            blackhole_global: self.active_blackhole_usage(None),
        })
    }

    async fn count_active_detector_prefix_by_customer(&self, customer_id: &str) -> Result<u32> {
        #[cfg(test)]
        if self
            .fail_quota_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::Internal(
                "sensitive storage diagnostic".into(),
            ));
        }

        let detector_events = self.detector_event_ids();
        let customer_id = customer_id.to_string();
        Ok(self
            .mitigations
            .lock()
            .unwrap()
            .iter()
            .filter(|m| is_detector_prefix(m, &customer_id, &detector_events))
            .count() as u32)
    }

    async fn find_expired_mitigations(&self) -> Result<Vec<Mitigation>> {
        self.expired_mitigation_inventory(None, jiff::Timestamp::now())
            .await
    }

    async fn expired_mitigation_inventory(
        &self,
        pop: Option<&str>,
        now: jiff::Timestamp,
    ) -> Result<Vec<Mitigation>> {
        let mitigations = self.mitigations.lock().unwrap();
        Ok(mitigations
            .iter()
            .filter(|m| m.is_active() && m.expires_at <= now && pop.is_none_or(|pop| m.pop == pop))
            .cloned()
            .collect())
    }

    async fn due_mitigations(
        &self,
        pop: Option<&str>,
        now: jiff::Timestamp,
    ) -> Result<Vec<Mitigation>> {
        #[cfg(test)]
        run_once(&self.on_expiry_read);
        #[cfg(test)]
        pause_once(&self.before_expiry_read).await;
        #[cfg(test)]
        self.expiry_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(test)]
        if self
            .fail_expiry_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::Internal(
                "due-expiry read unavailable".into(),
            ));
        }
        let mitigations = self.mitigations.lock().unwrap();
        let withdrawals = self.withdrawals.lock().unwrap();
        Ok(mitigations
            .iter()
            .filter(|m| {
                m.is_active()
                    && m.expires_at <= now
                    && pop.is_none_or(|pop| m.pop == pop)
                    && !withdrawals
                        .iter()
                        .any(|r| r.mitigation_id == m.mitigation_id && r.completed_at.is_none())
            })
            .cloned()
            .collect())
    }

    async fn ending_upstream_blackholes(
        &self,
        pop: &str,
        until: jiff::Timestamp,
    ) -> Result<Vec<Mitigation>> {
        let mitigations = self.mitigations.lock().unwrap();
        let withdrawals = self.withdrawals.lock().unwrap();
        Ok(mitigations
            .iter()
            .filter(|m| {
                m.is_active()
                    && m.upstreams.is_some()
                    && m.expires_at <= until
                    && m.pop == pop
                    && !withdrawals
                        .iter()
                        .any(|r| r.mitigation_id == m.mitigation_id && r.completed_at.is_none())
            })
            .cloned()
            .collect())
    }

    async fn insert_safelist(
        &self,
        prefix: &str,
        added_by: &str,
        reason: Option<&str>,
    ) -> Result<()> {
        let mut safelist = self.safelist.lock().unwrap();
        safelist.retain(|e| e.prefix != prefix);
        safelist.push(SafelistEntry {
            prefix: prefix.to_string(),
            added_at: Timestamp::now(),
            added_by: added_by.to_string(),
            reason: reason.map(String::from),
            expires_at: None,
        });
        drop(safelist);
        self.end_matching(
            crate::domain::AttackEnd::Safelist,
            Timestamp::now(),
            |event| safelist_overlaps(prefix, &event.victim_ip).unwrap_or(false),
        );
        Ok(())
    }

    async fn insert_safelist_fenced(
        &self,
        prefix: &str,
        added_by: &str,
        reason: Option<&str>,
        fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<()> {
        fence.0.ensure_epoch(fence.1)?;
        self.insert_safelist(prefix, added_by, reason).await?;
        self.audit
            .lock()
            .unwrap()
            .push(AuditEntry::safelist_added(prefix, added_by, reason));
        Ok(())
    }

    async fn remove_safelist_fenced(
        &self,
        prefix: &str,
        operator_id: &str,
        fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<bool> {
        fence.0.ensure_epoch(fence.1)?;
        let removed = self.remove_safelist(prefix).await?;
        if removed {
            self.audit
                .lock()
                .unwrap()
                .push(AuditEntry::safelist_removed(prefix, operator_id, None));
        }
        Ok(removed)
    }

    async fn list_safelist(&self) -> Result<Vec<SafelistEntry>> {
        #[cfg(test)]
        run_once(&self.on_safelist_read);
        #[cfg(test)]
        if self.fail_safelist.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(PrefixdError::StorageUnavailable);
        }
        Ok(self.safelist.lock().unwrap().clone())
    }

    async fn is_safelisted(&self, target: &str) -> Result<bool> {
        #[cfg(test)]
        run_once(&self.on_safelist_read);
        #[cfg(test)]
        if self.fail_safelist.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(PrefixdError::StorageUnavailable);
        }
        safelist_overlaps(target, target)?;
        for entry in self.safelist.lock().unwrap().iter() {
            if safelist_overlaps(&entry.prefix, target)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn list_pops(&self) -> Result<Vec<PopInfo>> {
        let mitigations = self.mitigations.lock().unwrap();
        let mut pop_map = std::collections::HashMap::new();

        for m in mitigations.iter() {
            let entry = pop_map.entry(m.pop.clone()).or_insert((0u32, 0u32));
            entry.1 += 1;
            if matches!(m.status, MitigationStatus::Active) {
                entry.0 += 1;
            }
        }

        Ok(pop_map
            .into_iter()
            .map(|(pop, (active, total))| PopInfo {
                pop,
                active_mitigations: active,
                total_mitigations: total,
            })
            .collect())
    }

    async fn get_stats(&self) -> Result<GlobalStats> {
        let mitigations = self.mitigations.lock().unwrap();
        let events = self.events.lock().unwrap();

        let total_active = mitigations
            .iter()
            .filter(|m| matches!(m.status, MitigationStatus::Active))
            .count() as u32;

        let mut pop_map = std::collections::HashMap::new();
        for m in mitigations.iter() {
            let entry = pop_map.entry(m.pop.clone()).or_insert((0u32, 0u32));
            entry.1 += 1;
            if matches!(m.status, MitigationStatus::Active) {
                entry.0 += 1;
            }
        }

        let pops = pop_map
            .into_iter()
            .map(|(pop, (active, total))| PopStats { pop, active, total })
            .collect();

        Ok(GlobalStats {
            total_active,
            total_mitigations: mitigations.len() as u32,
            total_events: events.len() as u32,
            pops,
        })
    }

    // Timeseries (mock returns empty)
    async fn timeseries_mitigations(
        &self,
        _range_hours: u32,
        _bucket_minutes: u32,
    ) -> Result<Vec<TimeseriesBucket>> {
        Ok(vec![])
    }

    async fn timeseries_events(
        &self,
        _range_hours: u32,
        _bucket_minutes: u32,
    ) -> Result<Vec<TimeseriesBucket>> {
        Ok(vec![])
    }

    // IP history
    async fn list_events_by_ip(&self, ip: &str, limit: u32) -> Result<Vec<AttackEvent>> {
        let events = self.events.lock().unwrap();
        Ok(events
            .iter()
            .filter(|e| crate::domain::same_victim(&e.victim_ip, ip))
            .take(limit as usize)
            .cloned()
            .collect())
    }

    async fn list_mitigations_by_ip(&self, ip: &str, limit: u32) -> Result<Vec<Mitigation>> {
        #[cfg(test)]
        run_once(&self.on_history_read);
        let mitigations = self.mitigations.lock().unwrap();
        Ok(mitigations
            .iter()
            .filter(|m| crate::domain::same_victim(&m.victim_ip, ip))
            .take(limit as usize)
            .cloned()
            .collect())
    }

    async fn has_more_mitigations_by_ip(&self, ip: &str, count: u32) -> Result<bool> {
        let mitigations = self.mitigations.lock().unwrap();
        Ok(mitigations
            .iter()
            .filter(|m| crate::domain::same_victim(&m.victim_ip, ip))
            .nth(count as usize)
            .is_some())
    }

    // Operator methods
    async fn get_operator_by_username(&self, username: &str) -> Result<Option<Operator>> {
        let operators = self.operators.lock().unwrap();
        Ok(operators.iter().find(|o| o.username == username).cloned())
    }

    async fn get_operator_by_id(&self, id: Uuid) -> Result<Option<Operator>> {
        #[cfg(test)]
        self.wait_for_lookup().await;
        let operators = self.operators.lock().unwrap();
        Ok(operators.iter().find(|o| o.operator_id == id).cloned())
    }

    async fn create_operator(
        &self,
        username: &str,
        password_hash: &str,
        role: OperatorRole,
        created_by: Option<&str>,
        writer: &AccessWriter,
    ) -> Result<Operator> {
        let mut operators = self.operators.lock().unwrap();
        check_access_writer(&operators, writer, &OperatorRole::Admin)?;
        if operators.iter().any(|op| op.username == username) {
            return Err(PrefixdError::conflict(
                ConflictCause::ResourceExists,
                "username already exists",
            ));
        }
        if self
            .fail_account_audit
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("account audit unavailable".into()));
        }
        let actor = writer_actor(&operators, writer);
        let op = Operator {
            operator_id: Uuid::new_v4(),
            username: username.to_string(),
            password_hash: password_hash.into(),
            role,
            created_at: Timestamp::now(),
            created_by: created_by.map(String::from),
            last_login_at: None,
        };
        let audit = AuditEntry::operator_created(
            &actor,
            op.operator_id,
            &op.username,
            &op.role.to_string(),
        );
        operators.push(op.clone());
        self.audit.lock().unwrap().push(audit);
        Ok(op)
    }

    async fn update_operator_last_login(&self, id: Uuid) -> Result<()> {
        let mut operators = self.operators.lock().unwrap();
        if let Some(op) = operators.iter_mut().find(|o| o.operator_id == id) {
            op.last_login_at = Some(Timestamp::now());
        }
        Ok(())
    }

    async fn update_operator_password(
        &self,
        id: Uuid,
        password_hash: &str,
        session: &ActingSession,
    ) -> Result<Option<String>> {
        let mut operators = self.operators.lock().unwrap();
        let own = matches!(session, ActingSession::Local { operator_id, .. } if *operator_id == id);
        let required = if own {
            OperatorRole::Viewer
        } else {
            OperatorRole::Admin
        };
        let writer = AccessWriter::Session(session.clone());
        check_access_writer(&operators, &writer, &required)?;
        let actor = session_actor(&operators, session);
        let Some(op) = operators.iter_mut().find(|o| o.operator_id == id) else {
            return Ok(None);
        };
        if self
            .fail_account_audit
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("account audit unavailable".into()));
        }
        op.password_hash = password_hash.into();
        let username = op.username.clone();
        let audit = AuditEntry::operator_password_changed(&actor, id, &username, own);
        self.audit.lock().unwrap().push(audit);
        Ok(Some(username))
    }

    async fn delete_operator(&self, id: Uuid, actor: &str) -> Result<bool> {
        let mut operators = self.operators.lock().unwrap();
        let mut admins = operators.iter().filter(|o| o.role == OperatorRole::Admin);
        if admins.next().is_some_and(|o| o.operator_id == id) && admins.next().is_none() {
            return Err(PrefixdError::conflict(
                ConflictCause::LastAdmin,
                "the last local admin cannot be deleted",
            ));
        }
        let Some(target) = operators.iter().find(|o| o.operator_id == id).cloned() else {
            return Ok(false);
        };
        if self
            .fail_account_audit
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("account audit unavailable".into()));
        }
        operators.retain(|o| o.operator_id != id);
        self.notification_prefs.lock().unwrap().remove(&id);
        let audit =
            AuditEntry::operator_deleted(actor, id, &target.username, &target.role.to_string());
        self.audit.lock().unwrap().push(audit);
        Ok(true)
    }

    async fn list_operators(&self) -> Result<Vec<Operator>> {
        Ok(self.operators.lock().unwrap().clone())
    }

    // Directory sign-in depends on PostgreSQL's row locks and clock, so it is
    // tested against PostgreSQL. This mock holds no directory accounts.
    async fn create_oidc_login(&self, _login: &NewOidcLogin) -> Result<()> {
        #[cfg(test)]
        {
            self.oidc_logins.lock().unwrap().push(_login.clone());
            Ok(())
        }
        #[cfg(not(test))]
        Err(PrefixdError::Internal("SSO needs PostgreSQL".into()))
    }

    async fn claim_oidc_login(
        &self,
        _state_hash: &Sha256Hash,
        _browser_hash: &Sha256Hash,
        _config_hash: &Sha256Hash,
    ) -> Result<Option<ClaimedOidcLogin>> {
        #[cfg(test)]
        {
            let mut logins = self.oidc_logins.lock().unwrap();
            let found = logins.iter().position(|login| {
                login.state_hash == *_state_hash
                    && login.browser_hash == *_browser_hash
                    && login.config_hash == *_config_hash
            });
            Ok(found.map(|index| ClaimedOidcLogin {
                secrets: logins.remove(index).secrets,
                start_order: 1,
            }))
        }
        #[cfg(not(test))]
        Ok(None)
    }

    async fn create_oidc_grant(&self, _grant: &NewOidcGrant<'_>) -> Result<Option<OidcGrant>> {
        Err(PrefixdError::Internal("SSO needs PostgreSQL".into()))
    }

    async fn get_oidc_grant(
        &self,
        _identity_id: Uuid,
        _grant_id: Uuid,
        _config_hash: &Sha256Hash,
    ) -> Result<Option<OidcGrant>> {
        Ok(None)
    }

    async fn delete_oidc_grant(&self, _grant_id: Uuid) -> Result<()> {
        Ok(())
    }

    async fn list_sso_accounts(&self) -> Result<Vec<SsoAccount>> {
        Ok(Vec::new())
    }

    async fn delete_sso_account(&self, _identity_id: Uuid, _actor: &str) -> Result<bool> {
        Ok(false)
    }

    async fn delete_expired_oidc(&self) -> Result<()> {
        #[cfg(test)]
        {
            use std::sync::atomic::Ordering::SeqCst;
            let run = self.oidc_cleanups.fetch_add(1, SeqCst);
            if run < self.failing_oidc_cleanups.load(SeqCst) {
                return Err(PrefixdError::Internal("cleanup unavailable".into()));
            }
        }
        Ok(())
    }

    /// Test routers keep sessions in memory, which this repository cannot see.
    async fn extend_session(
        &self,
        _session_id: &str,
        _idle: std::time::Duration,
        _step: std::time::Duration,
        _cap: jiff::Timestamp,
    ) -> Result<Option<i64>> {
        Ok(None)
    }

    async fn create_api_token(
        &self,
        token: &ApiToken,
        token_hash: &[u8; 32],
        audit: &AuditEntry,
        writer: &AccessWriter,
    ) -> Result<()> {
        check_access_writer(
            &self.operators.lock().unwrap(),
            writer,
            &OperatorRole::Admin,
        )?;
        let mut tokens = self.api_tokens.lock().unwrap();
        insert_api_token(&mut tokens, token, token_hash)?;
        self.audit.lock().unwrap().push(audit.clone());
        Ok(())
    }

    async fn rotate_api_token(
        &self,
        original: &str,
        request: crate::auth::token::RotateToken,
        token_hash: &[u8; 32],
        session: ActingSession,
    ) -> Result<ApiToken> {
        let operators = self.operators.lock().unwrap();
        let writer = AccessWriter::Session(session);
        check_access_writer(&operators, &writer, &OperatorRole::Admin)?;
        let mut tokens = self.api_tokens.lock().unwrap();
        let (original, _) = tokens
            .iter()
            .find(|(token, _)| token.name == original)
            .ok_or_else(|| PrefixdError::NotFound("token not found".into()))?;
        let (token, audit) =
            crate::auth::token::replacement(original, request, writer_actor(&operators, &writer))?;
        insert_api_token(&mut tokens, &token, token_hash)?;
        self.audit.lock().unwrap().push(audit);
        Ok(token)
    }

    /// The mock keeps no sessions. A cookie meets an unreachable session
    /// store, so tests can keep the token store readable during that outage.
    async fn session_data(&self, _id: &str) -> Result<Option<Vec<u8>>> {
        Err(PrefixdError::CredentialStoreUnavailable)
    }

    async fn get_api_token_by_hash(&self, token_hash: &[u8; 32]) -> Result<Option<ApiToken>> {
        #[cfg(test)]
        self.token_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(test)]
        self.wait_for_lookup().await;
        #[cfg(test)]
        if self
            .fail_token_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::CredentialStoreUnavailable);
        }
        Ok(self
            .api_tokens
            .lock()
            .unwrap()
            .iter()
            .find(|(_, hash)| hash == token_hash)
            .map(|(token, _)| token.clone()))
    }

    async fn list_api_tokens(&self, created_by: Option<&str>) -> Result<Vec<ApiToken>> {
        Ok(self
            .api_tokens
            .lock()
            .unwrap()
            .iter()
            .map(|(token, _)| token)
            .filter(|token| created_by.is_none_or(|creator| token.created_by == creator))
            .cloned()
            .collect())
    }

    async fn api_token_expiry_counts(
        &self,
        pop: &str,
        now: jiff::Timestamp,
    ) -> Result<super::TokenExpiryCounts> {
        use super::TokenExpiryCounts;
        #[cfg(test)]
        pause_once(&self.during_token_expiry).await;
        let mut counts = TokenExpiryCounts::default();
        let start = now - TokenExpiryCounts::WINDOW;
        let end = now + TokenExpiryCounts::WINDOW;
        for (token, _) in self.api_tokens.lock().unwrap().iter() {
            if token.revoked_at.is_some() || token.pop.as_deref().is_some_and(|p| p != pop) {
                continue;
            }
            let Some(expiry) = token.expires_at.filter(|t| (start..=end).contains(t)) else {
                continue;
            };
            let i = TokenExpiryCounts::SCOPES
                .iter()
                .position(|s| *s == token.scope)
                .unwrap();
            if expiry > now {
                counts.soon[i] += 1;
            } else if token.last_used_at.is_some_and(|last| last >= start) {
                counts.expired_recent_use[i] += 1;
            } else {
                counts.expired_other[i] += 1;
            }
        }
        Ok(counts)
    }

    async fn revoke_api_token(
        &self,
        name: &str,
        revoked_by: &str,
        now: jiff::Timestamp,
        audit: &AuditEntry,
    ) -> Result<Option<ApiToken>> {
        let mut tokens = self.api_tokens.lock().unwrap();
        let Some((token, _)) = tokens.iter_mut().find(|(token, _)| token.name == name) else {
            return Ok(None);
        };
        if token.revoked_at.is_none() {
            token.revoked_at = Some(now);
            token.revoked_by = Some(revoked_by.to_owned());
            self.audit.lock().unwrap().push(audit.clone());
        }
        Ok(Some(token.clone()))
    }

    async fn touch_api_token(
        &self,
        token_id: Uuid,
        now: jiff::Timestamp,
        stale_before: jiff::Timestamp,
    ) -> Result<()> {
        #[cfg(test)]
        if self
            .fail_token_touches
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::Internal("token store unavailable".into()));
        }
        if let Some((token, _)) = self
            .api_tokens
            .lock()
            .unwrap()
            .iter_mut()
            .find(|(token, _)| token.token_id == token_id)
            && token.revoked_at.is_none()
            && token.last_used_at.is_none_or(|used| used <= stale_before)
        {
            token.last_used_at = Some(now);
        }
        Ok(())
    }

    async fn get_notification_preferences(
        &self,
        operator_id: Uuid,
    ) -> Result<Option<NotificationPreferences>> {
        Ok(self
            .notification_prefs
            .lock()
            .unwrap()
            .get(&operator_id)
            .cloned())
    }

    async fn upsert_notification_preferences(
        &self,
        operator_id: Uuid,
        prefs: &NotificationPreferences,
    ) -> Result<()> {
        self.notification_prefs
            .lock()
            .unwrap()
            .insert(operator_id, prefs.clone());
        Ok(())
    }

    // ── Signal groups ──────────────────────────────────────────────────

    async fn insert_signal_group(
        &self,
        group: &SignalGroup,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<SignalGroup> {
        #[cfg(test)]
        self.attempted_write();
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let mut groups = self.signal_groups.lock().unwrap();
        let existing = groups.iter().position(|g| {
            g.victim_ip == group.victim_ip
                && g.vector == group.vector
                && g.status == SignalGroupStatus::Open
        });
        if let Some(index) = existing
            && groups[index].window_expires_at > Timestamp::now()
        {
            return Ok(groups[index].clone());
        }
        if groups.iter().any(|g| g.group_id == group.group_id) {
            return Err(PrefixdError::conflict(
                ConflictCause::ResourceExists,
                "duplicate signal group ID",
            ));
        }
        if let Some(index) = existing {
            groups[index].status = SignalGroupStatus::Expired;
            super::record_group_timeout(&groups[index]);
        }
        let mut inserted = group.clone();
        inserted.pass_stamp = None;
        groups.push(inserted.clone());
        Ok(inserted)
    }

    async fn update_signal_group(
        &self,
        group: &SignalGroup,
        refresh: crate::db::GroupRefresh,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        #[cfg(test)]
        self.attempted_write();
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        self.merge_group(group, refresh, None, None)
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
        #[cfg(test)]
        self.attempted_write();
        self.hold_automation(gates)?;
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        self.merge_group(
            group,
            super::GroupRefresh::Members(half_life),
            Some(fingerprint),
            whole_group.then_some(gates),
        )
    }

    async fn get_signal_group(&self, group_id: Uuid) -> Result<Option<SignalGroup>> {
        let groups = self.signal_groups.lock().unwrap();
        Ok(groups.iter().find(|g| g.group_id == group_id).cloned())
    }

    async fn find_open_group(&self, victim_ip: &str, vector: &str) -> Result<Option<SignalGroup>> {
        let groups = self.signal_groups.lock().unwrap();
        Ok(groups
            .iter()
            .find(|g| {
                g.victim_ip == victim_ip
                    && g.vector == vector
                    && g.status == SignalGroupStatus::Open
                    && g.window_expires_at > Timestamp::now()
            })
            .cloned())
    }

    async fn add_event_to_group(
        &self,
        group_id: Uuid,
        event_id: Uuid,
        source_weight: f32,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<bool> {
        #[cfg(test)]
        self.attempted_write();
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let mut links = self.signal_group_events.lock().unwrap();
        if links
            .iter()
            .any(|(gid, eid, _, _, _, _, _)| *gid == group_id && *eid == event_id)
        {
            return Ok(false);
        }
        links.push((group_id, event_id, source_weight, false, None, None, None));
        Ok(true)
    }

    async fn list_signal_group_events(&self, group_id: Uuid) -> Result<Vec<SignalGroupEvent>> {
        Ok(self.group_members(group_id))
    }

    async fn list_signal_groups(
        &self,
        filter: &SignalGroupFilter,
        params: &ListParams,
    ) -> Result<Vec<SignalGroup>> {
        let groups = self.signal_groups.lock().unwrap();
        let mut matching: Vec<_> = groups
            .iter()
            .filter(|g| filter.status.is_none_or(|s| g.status == s))
            .filter(|g| filter.vector.as_ref().is_none_or(|v| &g.vector == v))
            .filter(|g| filter.start.is_none_or(|s| g.created_at >= s))
            .filter(|g| filter.end.is_none_or(|e| g.created_at < e))
            .filter(|g| {
                params
                    .cursor
                    .is_none_or(|c| (g.created_at, g.group_id) < (c.timestamp, c.id))
            })
            .collect();
        matching.sort_unstable_by_key(|g| std::cmp::Reverse((g.created_at, g.group_id)));
        Ok(matching
            .into_iter()
            .take(params.limit as usize)
            .cloned()
            .collect())
    }

    async fn count_open_groups(&self) -> Result<u32> {
        let groups = self.signal_groups.lock().unwrap();
        Ok(groups
            .iter()
            .filter(|g| g.status == SignalGroupStatus::Open)
            .count() as u32)
    }

    async fn expire_signal_groups(&self) -> Result<()> {
        let mut groups = self.signal_groups.lock().unwrap();
        let now = Timestamp::now();
        let cutoff = expiry_cutoff(groups.iter().filter_map(|g| {
            (g.status == SignalGroupStatus::Open).then_some((g.window_expires_at, g.group_id))
        }));
        for group in groups.iter_mut().filter(|g| {
            g.status == SignalGroupStatus::Open
                && g.window_expires_at <= now
                && cutoff.is_none_or(|key| (g.window_expires_at, g.group_id) < key)
        }) {
            group.status = SignalGroupStatus::Expired;
            super::record_group_timeout(group);
        }
        Ok(())
    }

    async fn list_open_signal_groups(&self) -> Result<Vec<SignalGroup>> {
        let groups = self.signal_groups.lock().unwrap();
        Ok(groups
            .iter()
            .filter(|g| g.status == SignalGroupStatus::Open)
            .cloned()
            .collect())
    }

    async fn find_open_groups_by_dimensions(
        &self,
        vector: &Option<String>,
        dims: &EventDimensions,
    ) -> Result<Vec<SignalGroup>> {
        let groups = self.signal_groups.lock().unwrap();
        let now = Timestamp::now();
        Ok(groups
            .iter()
            .filter(|g| g.status == SignalGroupStatus::Open && g.window_expires_at > now)
            .filter(|g| vector.as_ref().is_none_or(|v| &g.vector == v))
            .filter(|g| g.primary_dimensions.matches_probe(dims))
            .cloned()
            .collect())
    }

    async fn find_mitigation_id_by_signal_group(
        &self,
        signal_group_id: Uuid,
    ) -> Result<Option<Uuid>> {
        let mitigations = self.mitigations.lock().unwrap();
        Ok(mitigations
            .iter()
            .find(|m| m.signal_group_id == Some(signal_group_id))
            .map(|m| m.mitigation_id))
    }

    // Corroborating signals (ADR 021)

    async fn add_corroborator_event_to_group(
        &self,
        group_id: Uuid,
        signal: &CorroboratingSignal,
    ) -> Result<bool> {
        #[cfg(test)]
        self.attempted_write();
        let mut links = self.signal_group_events.lock().unwrap();
        if links
            .iter()
            .any(|(gid, eid, _, _, _, _, _)| *gid == group_id && *eid == signal.signal_id)
        {
            return Ok(false);
        }
        links.push((
            group_id,
            signal.signal_id,
            signal.weight,
            true,
            Some(signal.source.clone()),
            signal.confidence,
            Some(signal.ingested_at),
        ));
        Ok(true)
    }

    async fn attach_corroborators_to_group(
        &self,
        group_id: Uuid,
        signals: &[CorroboratingSignal],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<Vec<String>> {
        #[cfg(test)]
        self.attempted_write();
        if let Some((fence, epoch)) = fence {
            fence.ensure_epoch(epoch)?;
        }
        let mut attached = Vec::new();
        for signal in signals {
            if self
                .add_corroborator_event_to_group(group_id, signal)
                .await?
            {
                attached.push(signal.source.clone());
            }
            let mut cache = self.corroborating_signals.lock().unwrap();
            if let Some(cached) = cache.iter_mut().find(|s| s.signal_id == signal.signal_id)
                && !cached.attached_group_ids.contains(&group_id)
            {
                cached.attached_group_ids.push(group_id);
            }
        }
        Ok(attached)
    }

    async fn group_has_primary_event(&self, group_id: Uuid) -> Result<bool> {
        let links = self.signal_group_events.lock().unwrap();
        Ok(links
            .iter()
            .any(|(gid, _, _, is_corr, _, _, _)| *gid == group_id && !*is_corr))
    }

    async fn insert_corroborating_signal(&self, signal: &CorroboratingSignal) -> Result<()> {
        #[cfg(test)]
        self.attempted_write();
        self.corroborating_signals
            .lock()
            .unwrap()
            .push(signal.clone());
        Ok(())
    }

    async fn find_matching_corroborators(
        &self,
        vector: &str,
        dims: &EventDimensions,
        now: jiff::Timestamp,
    ) -> Result<Vec<CorroboratingSignal>> {
        let cache = self.corroborating_signals.lock().unwrap();
        Ok(cache
            .iter()
            .filter(|s| s.expires_at > now)
            .filter(|s| s.vector.as_deref().is_none_or(|v| v == vector))
            .filter(|s| {
                s.customer_id
                    .as_ref()
                    .is_some_and(|c| dims.customer_ids.contains(c))
                    || s.pop.as_ref().is_some_and(|p| dims.pops.contains(p))
                    || s.service_id
                        .as_ref()
                        .is_some_and(|sid| dims.service_ids.contains(sid))
                    || s.interface
                        .as_ref()
                        .is_some_and(|i| dims.interfaces.contains(i))
            })
            .cloned()
            .collect())
    }

    async fn delete_expired_corroborating_signals(
        &self,
        now: jiff::Timestamp,
    ) -> Result<crate::db::traits::CorroboratorSweepStats> {
        let mut cache = self.corroborating_signals.lock().unwrap();
        let mut unattached: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        let mut attached = 0u64;
        let cutoff = expiry_cutoff(cache.iter().map(|s| (s.expires_at, s.signal_id)));
        cache.retain(|s| {
            if s.expires_at > now || cutoff.is_some_and(|key| (s.expires_at, s.signal_id) >= key) {
                return true;
            }
            if s.attached_group_ids.is_empty() {
                *unattached.entry(s.source.clone()).or_insert(0) += 1;
            } else {
                attached += 1;
            }
            false
        });
        Ok(crate::db::traits::CorroboratorSweepStats {
            unattached_expired: unattached,
            attached_expired: attached,
        })
    }

    async fn count_cached_corroborators(&self, now: jiff::Timestamp) -> Result<u64> {
        let cache = self.corroborating_signals.lock().unwrap();
        Ok(cache
            .iter()
            .filter(|s| s.expires_at > now && s.attached_group_ids.is_empty())
            .count() as u64)
    }

    async fn list_cached_corroborators(
        &self,
        now: jiff::Timestamp,
        limit: i64,
        source: Option<&str>,
    ) -> Result<Vec<CorroboratingSignal>> {
        let cache = self.corroborating_signals.lock().unwrap();
        Ok(cache
            .iter()
            .filter(|s| s.expires_at > now && s.attached_group_ids.is_empty())
            .filter(|s| source.is_none_or(|src| s.source == src))
            .take(limit.max(0) as usize)
            .cloned()
            .collect())
    }

    async fn count_cached_corroborators_by_source(
        &self,
        now: jiff::Timestamp,
    ) -> Result<Vec<(String, u64)>> {
        use std::collections::HashMap;
        let cache = self.corroborating_signals.lock().unwrap();
        let mut counts: HashMap<String, u64> = HashMap::new();
        for s in cache.iter() {
            if s.expires_at > now && s.attached_group_ids.is_empty() {
                *counts.entry(s.source.clone()).or_insert(0) += 1;
            }
        }
        Ok(counts.into_iter().collect())
    }

    async fn corroborator_source_activity(
        &self,
        since: jiff::Timestamp,
    ) -> Result<Vec<crate::db::traits::CorroboratorSourceActivity>> {
        use std::collections::HashMap;
        let cache = self.corroborating_signals.lock().unwrap();
        let mut agg: HashMap<String, (Option<jiff::Timestamp>, u64)> = HashMap::new();
        for s in cache.iter() {
            if s.ingested_at < since {
                continue;
            }
            let entry = agg.entry(s.source.clone()).or_insert((None, 0));
            entry.1 += 1;
            if entry.0.is_none_or(|t| t < s.ingested_at) {
                entry.0 = Some(s.ingested_at);
            }
        }
        Ok(agg
            .into_iter()
            .map(
                |(source, (last_seen, count))| crate::db::traits::CorroboratorSourceActivity {
                    source,
                    last_seen,
                    count,
                },
            )
            .collect())
    }
}
#[cfg(test)]
mod unban_plan_tests {
    //! ADR 036: a pending immutable withdrawal is retried, not deferred.
    use super::*;
    use crate::domain::{
        ActionParams, ActionType, AttackEventInput, AttackVector, MatchCriteria, MitigationIntent,
        UnbanTerms,
    };

    const POP: &str = "unban-plan-pop";
    const VICTIM: &str = "203.0.113.10";

    fn mitigation(now: jiff::Timestamp) -> Mitigation {
        let mut mitigation = Mitigation::from_intent_at(
            MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: POP.into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("{VICTIM}/32"),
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
            VICTIM.into(),
            AttackVector::UdpFlood,
            now,
        );
        mitigation.status = MitigationStatus::Active;
        mitigation
    }

    fn unban() -> AttackEvent {
        AttackEvent::from_input(AttackEventInput {
            event_id: Some("unban-1".into()),
            direction: None,
            outgoing_pps: None,
            outgoing_bps: None,
            timestamp: jiff::Timestamp::now(),
            source: "detector".into(),
            victim_ip: VICTIM.into(),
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

    /// A live rule that a ban of the unban's detector created.
    async fn banned(repo: &MockRepository, now: jiff::Timestamp) -> Mitigation {
        let mut ban = unban();
        ban.action = "ban".into();
        repo.insert_event(&ban).await.unwrap();
        let mut rule = mitigation(now);
        rule.triggering_event_id = ban.event_id;
        rule.last_event_id = ban.event_id;
        repo.insert_mitigation(&rule).await.unwrap();
        rule
    }

    #[tokio::test]
    async fn age_sweep_skips_an_unrepresentable_end_but_closes_due_attacks() {
        let repo = MockRepository::new();
        let now: Timestamp = "9999-12-30T21:59:59Z".parse().unwrap();
        let age = jiff::SignedDuration::from_hours(1);
        for (id, at) in [("open", now), ("due", now - age)] {
            let mut event = AttackEvent::from_input(
                serde_json::from_value(serde_json::json!({
                    "event_id": id, "timestamp": at, "source": "detector",
                    "victim_ip": VICTIM, "vector": "udp_flood", "action": "ban"
                }))
                .unwrap(),
            );
            event.ingested_at = at;
            event.ban_admission_pop = Some(POP.into());
            event.attack_mode = Some(crate::config::OperationMode::Enforced);
            repo.insert_event(&event).await.unwrap();
        }
        repo.end_aged_attacks(POP, age, now, None).await.unwrap();
        let scope = crate::domain::AttackScope::OpenAfter(Timestamp::UNIX_EPOCH);
        let open = repo.attacks(POP, scope, now).await.unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].ingested_at, now);
    }

    #[tokio::test]
    async fn correlation_writes_refuse_a_stale_fence_like_postgres() {
        let repo = MockRepository::new();
        let group = crate::correlation::CorrelationEngine::create_group("203.0.113.1", "v", 300);
        repo.insert_signal_group(&group, None).await.unwrap();
        let fence = crate::fence::ControllerFence::new(true);
        let stale = Some((&fence, fence.epoch().unwrap()));
        fence.set(false);
        fence.set(true);
        let other = crate::correlation::CorrelationEngine::create_group("203.0.113.2", "v", 300);
        let mut resolved = group.clone();
        resolved.status = SignalGroupStatus::Resolved;
        let id = group.group_id;
        for error in [
            repo.insert_signal_group(&other, stale).await.err(),
            repo.update_signal_group(&resolved, crate::db::GroupRefresh::Members(0), stale)
                .await
                .err(),
            repo.add_event_to_group(id, Uuid::new_v4(), 1.0, stale)
                .await
                .err(),
            repo.attach_corroborators_to_group(id, &[], stale)
                .await
                .err(),
        ] {
            assert!(matches!(error, Some(PrefixdError::FenceLost)), "{error:?}");
        }
        assert_eq!(repo.count_open_groups().await.unwrap(), 1);
        assert!(repo.list_signal_group_events(id).await.unwrap().is_empty());
    }

    /// As in PostgreSQL, a stale write never clears `corroboration_met`.
    #[tokio::test]
    async fn corroboration_stays_met_like_postgres() {
        let repo = MockRepository::new();
        let group = crate::correlation::CorrelationEngine::create_group("203.0.113.1", "v", 300);
        repo.insert_signal_group(&group, None).await.unwrap();
        repo.corroborate_signal_group(&group, 0, &[1; 32], &[], false, None)
            .await
            .unwrap();
        repo.update_signal_group(&group, crate::db::GroupRefresh::Members(0), None)
            .await
            .unwrap();
        let stored = repo
            .get_signal_group(group.group_id)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.corroboration_met);
    }

    /// As in PostgreSQL, a stale write never drops dimensions that joined.
    #[tokio::test]
    async fn signal_group_dimensions_only_join_like_postgres() {
        let repo = MockRepository::new();
        let mut group =
            crate::correlation::CorrelationEngine::create_group("203.0.113.1", "v", 300);
        group.primary_dimensions.customer_ids = vec!["customer".into()];
        group.primary_dimensions.pops = vec!["pop-a".into()];
        group.primary_dimensions.service_ids = vec!["service".into()];
        group.primary_dimensions.interfaces = vec!["eth0".into()];
        repo.insert_signal_group(&group, None).await.unwrap();
        let stale = group.clone();
        let mut joined = group.clone();
        joined
            .primary_dimensions
            .customer_ids
            .push("late-customer".into());
        joined.primary_dimensions.pops.push("pop-b".into());
        joined
            .primary_dimensions
            .service_ids
            .push("late-service".into());
        joined.primary_dimensions.interfaces.push("eth1".into());
        repo.update_signal_group(&joined, crate::db::GroupRefresh::Members(0), None)
            .await
            .unwrap();
        repo.update_signal_group(&stale, crate::db::GroupRefresh::Members(0), None)
            .await
            .unwrap();
        let stored = repo
            .get_signal_group(group.group_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.primary_dimensions.customer_ids,
            ["customer", "late-customer"]
        );
        assert_eq!(stored.primary_dimensions.pops, ["pop-a", "pop-b"]);
        assert_eq!(
            stored.primary_dimensions.service_ids,
            ["late-service", "service"]
        );
        assert_eq!(stored.primary_dimensions.interfaces, ["eth0", "eth1"]);
    }

    #[tokio::test]
    async fn pending_immutable_intent_wins_over_an_in_hold_deferral() {
        let repo = MockRepository::new();
        let now = jiff::Timestamp::now();
        let clock = crate::clock::ManualClock::new(now);
        let target = banned(&repo, now).await;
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

        let event = unban();
        let commit = repo
            .begin_unban_plan(
                &event,
                &UnbanTerms::fixture(&event, POP, &clock),
                Some(&crate::domain::UnbanCommitGuard::new(
                    &crate::fence::ControllerFence::new(true),
                    0,
                )),
            )
            .await
            .unwrap()
            .committed();

        assert_eq!(commit.requests.len(), 1);
        assert_eq!(commit.requests[0].operation_id, stored.operation_id);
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
        // The pending request still completes under its stored version token.
        let completed = repo
            .finish_withdrawal(&commit.requests[0], &[], None)
            .await
            .unwrap()
            .expect("pending intent must still complete");
        assert_eq!(completed.status, MitigationStatus::Withdrawn);
        let replay = repo
            .find_unban_replay(POP, "detector", "unban-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replay.target_ids, vec![target.mitigation_id]);
        assert!(replay.deferred_ids.is_empty());
    }

    /// As the PostgreSQL transaction does: a controller that lost the fence
    /// gets no stored decision, even after taking the fence back.
    #[tokio::test]
    async fn a_stale_guard_gets_no_recorded_decision() {
        let repo = MockRepository::new();
        let event = unban();
        let clock = crate::clock::ManualClock::new(event.ingested_at);
        for (regained, recorded) in [(true, false), (false, true), (true, true)] {
            let fence = crate::fence::ControllerFence::new(true);
            let guard = crate::domain::UnbanCommitGuard::new(&fence, fence.epoch().unwrap());
            if recorded {
                fence.set(false);
                fence.set(regained);
            }
            let outcome = repo
                .begin_unban_plan(
                    &event,
                    &UnbanTerms::fixture(&event, POP, &clock),
                    Some(&guard),
                )
                .await;
            if recorded {
                assert!(matches!(outcome, Err(PrefixdError::FenceLost)));
            } else {
                outcome.unwrap().committed();
            }
        }
    }

    /// As the PostgreSQL transaction does: when the time is over nothing is stored.
    #[tokio::test(start_paused = true)]
    async fn no_commit_starts_after_the_deadline() {
        let repo = MockRepository::new();
        let now = jiff::Timestamp::now();
        let clock = crate::clock::ManualClock::new(now);
        let rule = banned(&repo, now).await;
        let event = unban();
        let terms = UnbanTerms::fixture(&event, POP, &clock);
        let fence = crate::fence::ControllerFence::new(true);
        let left = terms.deadline - tokio::time::Instant::now();
        let last = std::time::Duration::from_millis(1);
        tokio::time::advance(left).await;
        let guard = crate::domain::UnbanCommitGuard::new(&fence, fence.epoch().unwrap());
        let late = repo.begin_unban_plan(&event, &terms, Some(&guard)).await;
        assert!(matches!(late, Err(PrefixdError::DatabaseBudgetExceeded)));
        assert!(guard.sent().is_none());
        assert!(
            repo.events
                .lock()
                .unwrap()
                .iter()
                .all(|e| e.event_id != event.event_id)
        );
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id).await.unwrap(),
            Some(rule)
        );

        let terms = UnbanTerms::fixture(&event, POP, &clock);
        tokio::time::advance(left - last).await;
        let timely = repo.begin_unban_plan(&event, &terms, Some(&guard)).await;
        timely.unwrap().committed();
        assert!(guard.sent().is_some());
    }

    /// As the PostgreSQL transaction does: pending intent of another speaker
    /// target is never reused, and an ownership conflict is found before it.
    #[tokio::test]
    async fn pending_intent_reuse_checks_the_owner_and_then_the_binding() {
        let repo = MockRepository::new();
        let now = jiff::Timestamp::now();
        let clock = crate::clock::ManualClock::new(now);
        let target = banned(&repo, now).await;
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
        repo.speaker_bindings
            .lock()
            .unwrap()
            .pops
            .insert(POP.into(), Uuid::new_v4());
        let event = unban();
        let terms = UnbanTerms::fixture(&event, POP, &clock);
        let plan = || repo.begin_unban_plan(&event, &terms, None);
        assert_eq!(
            plan().await.unwrap_err().to_string(),
            crate::domain::binding_mismatch().to_string()
        );
        assert!(repo.stored_unban(POP, "detector", "unban-1").is_none());
        // A refused rule does not stop the unban, which is stored without it.
        let mut sibling = target.clone();
        sibling.mitigation_id = Uuid::new_v4();
        repo.insert_mitigation(&sibling).await.unwrap();
        let commit = plan().await.unwrap().committed();
        let refusal = commit.refusal.unwrap().to_string();
        assert!(refusal.contains("another active owner"), "{refusal}");
        assert!(commit.targets.is_empty() && commit.requests.is_empty());
    }
}

#[cfg(test)]
mod speaker_audit_tests {
    use super::*;

    #[tokio::test]
    async fn unbudgeted_speaker_audit_writes_without_a_live_fence() {
        let repo = MockRepository::new();
        let fence = std::sync::Arc::new(crate::fence::ControllerFence::new(true));
        let turn = fence.begin_turn().unwrap();
        fence.set(false);
        fence.set(true);
        let entry = AuditEntry::new(
            crate::observability::ActorType::System,
            Some("speaker".into()),
            "announce",
            Some("mitigation"),
            Some(Uuid::new_v4().to_string()),
            serde_json::json!({}),
        );
        repo.insert_speaker_audit(&entry, Uuid::new_v4(), turn.held())
            .await
            .unwrap();
        let stored = repo
            .list_audit(&ListParams {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].audit_id, entry.audit_id);
    }
}
