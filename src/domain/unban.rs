//! One detector unban, decided on rules that the repository has locked.

use jiff::Timestamp;
use tokio::sync::{RwLock, RwLockReadGuard};
use uuid::Uuid;

use crate::error::{PrefixdError, Result};

use crate::config::Settings;
use crate::correlation::CorrelationConfig;
use crate::state::ConfigVersion;

use super::{
    AttackPolicy, Mitigation, ObservedUnban, PreparedDetectorDeferral, VerifiedSpeakerBinding,
    WithdrawalRequest,
};

/// What one unban asks for. Nothing here depends on stored rules: the repository
/// selects them under its locks and calls [`UnbanTerms::decide`].
pub struct UnbanTerms<'a> {
    /// What it ends: the POP, source, victim, vector or exact episode.
    pub ends: ObservedUnban,
    pub actor_type: &'a str,
    pub actor: &'a str,
    /// False in dry-run mode.
    pub speaker_delete_required: bool,
    pub binding: Option<&'a VerifiedSpeakerBinding>,
    /// Which open attacks can keep a rule (ADR 045), or `None` for the ADR 036
    /// decision whatever the sources are.
    pub attacks: Option<(&'a Settings, &'a RwLock<ConfigVersion<CorrelationConfig>>)>,
    /// Read after the last lock wait, so a hold that ends during the wait is over.
    pub clock: &'a dyn crate::clock::Clock,
    /// Every attempt and every lock wait ends by then.
    pub deadline: tokio::time::Instant,
}

/// What an unban does with the rules it selected.
#[derive(Default)]
pub struct UnbanDecision {
    /// Every target in selection order, whatever its disposition.
    pub targets: Vec<Uuid>,
    pub withdrawals: Vec<WithdrawalRequest>,
    pub deferrals: Vec<PreparedDetectorDeferral>,
    /// The first target that was refused. The others go on.
    pub refusal: Option<PrefixdError>,
}

/// Adds the victim's live rules with transit providers to what an unban keeps:
/// only an operator or their end stops them (ADR 029). Then the decision is
/// always stored the ADR 045 way, also with `reports_end` off, so that its
/// replay does not read the rules of that day.
pub(crate) fn keep_provider_rules(kept: &mut Option<Vec<Uuid>>, providers: &[Uuid]) {
    if providers.is_empty() {
        return;
    }
    let kept = kept.get_or_insert_default();
    for id in providers {
        if !kept.contains(id) {
            kept.push(*id);
        }
    }
}

impl UnbanTerms<'_> {
    /// The open attacks that count now, or `None` with `reports_end` off for every
    /// source. The caller holds the guard while it reads what the policy selects:
    /// a source that is turned on in between would be missed.
    pub(crate) async fn attack_policy(
        &self,
    ) -> Option<(
        RwLockReadGuard<'_, ConfigVersion<CorrelationConfig>>,
        AttackPolicy,
    )> {
        let (settings, correlation) = self.attacks?;
        let correlation = correlation.read().await;
        let policy = AttackPolicy::new(settings, &correlation);
        (!policy.sources.is_empty()).then_some((correlation, policy))
    }

    /// `rules` and `owners`, the POP's active rules, were read under the row locks
    /// of `rules`.
    pub(crate) fn decide<'m>(
        &self,
        unban_event_id: Uuid,
        rules: impl IntoIterator<Item = &'m Mitigation>,
        owners: &[Mitigation],
        now: Timestamp,
    ) -> Result<UnbanDecision> {
        let source = self.ends.source.as_str();
        let reason = || format!("Detector unban: {source}");
        let mut decision = UnbanDecision::default();
        for rule in rules {
            let deferred_live = rule.deferred_by.is_some() && rule.expires_at > now;
            // Capped by the expiry that this locked row has now.
            let hold = rule.effective_unban_hold_until();
            let hold_open = rule.deferred_by.is_none() && hold.is_some_and(|hold| now < hold);
            let decided = if deferred_live || hold_open {
                super::prepare_detector_deferral(
                    owners,
                    rule,
                    source,
                    self.actor_type,
                    self.actor,
                    reason(),
                    unban_event_id,
                    hold.unwrap_or(rule.expires_at),
                    self.binding,
                    now,
                )
                .map(|deferral| decision.deferrals.push(deferral))
            } else if rule.deferred_by.is_some() {
                // The lowered deadline passed before reconciliation expired the
                // row: complete the deferral's withdrawal with its stored identity.
                super::prepare_stored_deferral_withdrawal(
                    owners,
                    rule,
                    self.speaker_delete_required,
                    self.binding,
                    now,
                )
                .map(|request| decision.withdrawals.push(request))
            } else {
                super::prepare_detector_withdrawal(
                    owners,
                    rule,
                    source,
                    self.actor_type,
                    self.actor,
                    reason(),
                    self.speaker_delete_required,
                    self.binding,
                    now,
                )
                .map(|request| decision.withdrawals.push(request))
            };
            match decided {
                Ok(()) => decision.targets.push(rule.mitigation_id),
                // One refused target does not stop the others.
                Err(error) if error.status_code().is_client_error() => {
                    decision.refusal.get_or_insert(error);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(decision)
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl<'a> UnbanTerms<'a> {
    /// A victim-wide unban like `event`, from its own detector.
    pub fn fixture(
        event: &'a super::AttackEvent,
        pop: &str,
        clock: &'a dyn crate::clock::Clock,
    ) -> Self {
        Self {
            ends: ObservedUnban {
                pop: pop.into(),
                source: event.source.clone(),
                victim_ip: event.victim_ip.clone(),
                vector: event.attack_vector(),
                episode: None,
                fingerprint_end: None,
                outgoing: false,
                at: clock.now(),
            },
            actor_type: "detector",
            actor: &event.source,
            speaker_delete_required: false,
            binding: None,
            attacks: None,
            clock,
            deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(5),
        }
    }
}
