//! What the operator hears when a playbook stops enforcing (ADR 044), and what
//! one that observes would have done.
use super::*;
use crate::config::{ConfirmedTakeover, ObserveSwitch, PlaybookMode};
use crate::domain::AttackVector;
use crate::observability::{ActorType, AuditEntry};
use tokio::time::{Duration, Instant};

mod judge;
mod record;
mod report;
pub(crate) use record::Observer;
#[cfg(test)]
pub(super) use record::drain;
pub use record::run_observer;
pub(super) use record::{Evidence, Extension, ObservedBan, Observing, without_payload};
pub(super) use report::report;
pub use report::{
    __path_list_observed_rules, __path_observed_totals, list_observed_rules, observed_totals,
};

const READ_LIMIT: Duration = Duration::from_secs(1);
const MAX_LIVE_RULES: usize = 100;

/// An active rule recorded under the playbook's name. Changing the mode does
/// not withdraw it.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub(crate) struct SwitchedRule {
    mitigation_id: Uuid,
    victim_ip: String,
    action_type: ActionType,
    rate_bps: Option<u64>,
    expires_at: DateTime<Utc>,
}

/// One playbook that stops enforcing, for the operator to confirm.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub(crate) struct SwitchReport {
    #[serde(flatten)]
    pub switch: ObserveSwitch,
    /// A discard or blackhole playbook may take over and was not confirmed.
    pub needs_confirmation: bool,
    /// A snapshot by the name each rule was created under, without dry-run
    /// rows. Null when it could not be read, never an empty list. At most 100,
    /// the latest expiry first.
    live_rules: Option<Vec<SwitchedRule>>,
    live_rule_count: Option<usize>,
    /// Active rules at this POP that name no playbook and are not known to be
    /// manual, so any of them may belong here.
    unattributed_rule_count: Option<usize>,
}

/// Read outside every configuration lock, so a slow database holds back no ban.
/// Without a switch there is nothing to read for.
pub(super) async fn read_live_rules(
    state: &AppState,
    switches: &[ObserveSwitch],
) -> Option<Vec<Mitigation>> {
    if switches.is_empty() {
        return None;
    }
    let deadline = Instant::now() + READ_LIMIT;
    let repo = state.repo.clone().for_bounded_reads(deadline).ok()?;
    match tokio::time::timeout_at(
        deadline,
        repo.active_mitigations_for_pop(&state.settings.pop),
    )
    .await
    {
        Ok(Ok(rules)) => Some(rules),
        Ok(Err(error)) => {
            log_database_error(&error, "live rules of a switched playbook");
            None
        }
        Err(_) => None,
    }
}

pub(super) fn report_switches(
    switches: Vec<ObserveSwitch>,
    confirmed: &[ConfirmedTakeover],
    live: Option<&[Mitigation]>,
) -> Vec<SwitchReport> {
    let live = live.map(|live| {
        let real = live.iter().filter(|rule| !rule.is_dry_run_origin());
        real.collect::<Vec<_>>()
    });
    let live = live.as_deref();
    // Without a record, only this proves a manual rule: it has no vector, and
    // every detector rule since the first release names its playbook here.
    let manual = |rule: &Mitigation| {
        rule.policy_decision.is_none()
            && rule.vector == AttackVector::Unknown
            && !rule.reason.contains("(playbook: ")
    };
    let unattributed = |rule: &&&Mitigation| rule.policy_record().is_none() && !manual(rule);
    let unattributed_rule_count = live.map(|live| live.iter().filter(unattributed).count());
    let report = |switch: ObserveSwitch| {
        let rules = live.map(|live| {
            let mut rules: Vec<_> = live
                .iter()
                .filter(|rule| {
                    rule.policy_record()
                        .is_some_and(|record| record.selection.playbook == switch.playbook)
                })
                .map(|rule| SwitchedRule {
                    mitigation_id: rule.mitigation_id,
                    victim_ip: rule.victim_ip.clone(),
                    action_type: rule.action_type,
                    rate_bps: rule.action_params.rate_bps,
                    expires_at: rule.expires_at,
                })
                .collect();
            rules.sort_by_key(|rule| std::cmp::Reverse(rule.expires_at));
            rules
        });
        SwitchReport {
            needs_confirmation: switch.needs_confirmation(confirmed),
            unattributed_rule_count,
            live_rule_count: rules.as_ref().map(Vec::len),
            live_rules: rules.map(|mut rules| {
                rules.truncate(MAX_LIVE_RULES);
                rules
            }),
            switch,
        }
    };
    switches.into_iter().map(report).collect()
}

/// One audit entry per playbook whose mode changed, by save or reload.
pub(super) async fn audit_mode_changes(
    repo: &dyn crate::db::RepositoryTrait,
    operator: &str,
    changes: &[(String, PlaybookMode)],
) {
    for (playbook, mode) in changes {
        tracing::info!(%operator, playbook = playbook.as_str(), ?mode, "playbook mode changed");
        let entry = AuditEntry::new(
            ActorType::Operator,
            Some(operator.into()),
            "change_playbook_mode",
            Some("playbook"),
            Some(playbook.clone()),
            serde_json::json!({ "mode": mode }),
        );
        if let Err(error) = repo.insert_audit(&entry).await {
            tracing::warn!(%error, "failed to insert audit entry for a playbook mode change");
        }
    }
}
