//! Explicit operator extension of existing FlowSpec intent. No speaker mutation.

use jiff::Timestamp;
use uuid::Uuid;

use crate::AppState;
use crate::config::OperationMode;
use crate::error::{ConflictCause, GuardrailError, PrefixdError, Result};
use crate::observability::{ActorType, AuditEntry};

use super::{ActionType, Mitigation, MitigationIntent, MitigationRoute};

/// A checked snapshot and authenticated request for an atomic expiry update.
#[derive(Debug, Clone)]
pub struct LifetimeExtension {
    pub expected: Mitigation,
    pub ttl_seconds: u32,
    pub max_lifetime_seconds: Option<u32>,
    pub actor: String,
    pub reason: String,
    pub target_id: Option<Uuid>,
    pub fence_epoch: u64,
}

/// The stored result; an unchanged horizon writes neither a revision nor audit.
#[derive(Debug, Clone)]
pub struct LifetimeExtensionOutcome {
    pub mitigation: Mitigation,
    pub previous_expires_at: Timestamp,
    pub extended: bool,
}

impl LifetimeExtension {
    /// Repositories repeat eligibility and revision checks after acquiring their lock.
    pub(crate) fn validate_current(&self, current: &Mitigation, now: Timestamp) -> Result<()> {
        validate_live(current, &self.expected.pop, now)?;
        if current.mitigation_id != self.expected.mitigation_id
            || current.updated_at != self.expected.updated_at
            || current.expires_at != self.expected.expires_at
            || current.scope_hash != self.expected.scope_hash
        {
            return Err(PrefixdError::conflict(
                ConflictCause::LifetimeState,
                "mitigation changed before lifetime extension",
            ));
        }
        Ok(())
    }

    pub(crate) fn ensure_fence(&self, fence: &crate::fence::ControllerFence) -> Result<()> {
        fence.ensure_epoch(self.fence_epoch)
    }

    pub(crate) fn audit(&self, updated: &Mitigation) -> AuditEntry {
        let mut entry = AuditEntry::new(
            ActorType::Operator,
            Some(self.actor.clone()),
            "extend",
            Some("mitigation"),
            Some(updated.mitigation_id.to_string()),
            serde_json::json!({
                "pop": updated.pop,
                "victim_ip": updated.victim_ip,
                "previous_expires_at": self.expected.expires_at,
                "expires_at": updated.expires_at,
                "ttl_seconds": self.ttl_seconds,
                "reason": self.reason,
            }),
        );
        entry.timestamp = updated.updated_at;
        entry
    }
}

fn validate_live(mitigation: &Mitigation, pop: &str, now: Timestamp) -> Result<()> {
    if mitigation.pop != pop
        || !mitigation.is_active()
        || !matches!(
            mitigation.action_type,
            ActionType::Discard | ActionType::Police
        )
        || mitigation.origin_mode != Some(OperationMode::Enforced)
        || mitigation.expires_at <= now
        || mitigation.withdrawn_at.is_some()
    {
        return Err(PrefixdError::conflict(
            ConflictCause::LifetimeState,
            "lifetime extension requires a live ordinary FlowSpec rule on this POP",
        ));
    }
    Ok(())
}

/// Extend desired lifetime under the same lifecycle lock as withdrawal and reload.
/// The speaker's retained rule, export and enforcement remain independently observed.
pub async fn extend_flowspec_lifetime(
    state: &AppState,
    id: Uuid,
    ttl_seconds: u32,
    actor: String,
    reason: String,
) -> Result<LifetimeExtensionOutcome> {
    super::refuse_nul("reason", Some(&reason))?;
    if reason.trim().is_empty() || reason.len() > 1024 {
        return Err(PrefixdError::InvalidRequest(
            "reason must contain text and be at most 1024 UTF-8 bytes".into(),
        ));
    }
    super::validate_string_len(&reason, "reason", super::MAX_STRING_LEN)?;
    // The queue, reads and write preparation share one cutoff. Keep the guard
    // through COMMIT, which is outside the cancellable work.
    let start = tokio::time::Instant::now();
    let deadline = start + std::time::Duration::from_secs(5);
    let reads = tokio::time::timeout_at(deadline, async {
        let guard = state.mitigation_lock.lock().await;
        let writer = state.repo.clone().for_lifecycle(crate::db::DbBudget::new(
            Some(start..deadline),
            std::time::Duration::ZERO,
        ))?;
        let fence_epoch = state.fence.epoch()?;
        if state.settings.mode != OperationMode::Enforced {
            return Err(PrefixdError::conflict(
                ConflictCause::LifetimeState,
                "lifetime extension requires enforced mode; simulations cannot be extended",
            ));
        }
        let binding = state.verified_speaker_binding()?;
        let read_repo = state.repo.clone().for_bounded_reads(deadline)?;
        let expected = read_repo
            .get_mitigation(id)
            .await?
            .ok_or(PrefixdError::MitigationNotFound(id))?;
        validate_live(&expected, &state.settings.pop, Timestamp::now())?;
        let rule = super::mitigation_rule(&expected)?;
        if let Some(binding) = binding {
            if !rule.owner.is_empty() && rule.owner != binding.owner() {
                return Err(super::binding_mismatch());
            }
        }
        let owner = super::find_mitigation_owner(
            read_repo.as_ref(),
            &state.settings.pop,
            &MitigationRoute::of(&expected),
            &expected.scope_hash,
        )
        .await?;
        if owner.is_none_or(|owner| {
            owner.mitigation_id != expected.mitigation_id || owner.updated_at != expected.updated_at
        }) {
            return Err(PrefixdError::conflict(
                ConflictCause::OwnershipChanged,
                "mitigation no longer uniquely owns this FlowSpec match",
            ));
        }
        let source_only = expected.match_criteria.dst_prefix.is_empty();
        let protected_prefix = if source_only {
            expected
                .match_criteria
                .src_prefix
                .as_deref()
                .ok_or_else(|| {
                    PrefixdError::InvalidRequest("source-only rule has no source".into())
                })?
        } else {
            &expected.match_criteria.dst_prefix
        };
        let destination = super::parse_flowspec_destination(protected_prefix)
            .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))?;
        if !source_only {
            let inventory = state.inventory.read().await;
            let context = if destination.prefix_len() == destination.max_prefix_len() {
                inventory.lookup_ip(&expected.victim_ip)
            } else {
                // An invalid inventory refuses the extension, never an unowned prefix.
                inventory.lookup_prefix(&destination)?
            };
            if context.is_none_or(|context| {
                expected.customer_id.as_deref() != Some(context.customer_id.as_str())
                    || expected
                        .service_id
                        .as_deref()
                        .is_some_and(|service| context.service_id.as_deref() != Some(service))
            }) {
                return Err(PrefixdError::conflict(
                    ConflictCause::OwnershipChanged,
                    "destination inventory ownership changed or is unavailable",
                ));
            }
            drop(inventory);
        }
        let safelisted = read_repo.is_safelisted(&destination.to_string()).await?;
        let intent = MitigationIntent {
            event_id: expected.triggering_event_id,
            customer_id: expected.customer_id.clone(),
            service_id: expected.service_id.clone(),
            pop: expected.pop.clone(),
            match_criteria: expected.match_criteria.clone(),
            action_type: expected.action_type,
            action_params: expected.action_params.clone(),
            ttl_seconds,
            reason: expected.reason.clone(),

            unban_hold_seconds: 0,
        };
        let guardrails = crate::guardrails::Guardrails::with_timers(
            state.settings.guardrails.clone(),
            state.settings.quotas.clone(),
            &state.settings.timers,
        );
        if source_only {
            crate::guardrails::validate_source_only(state, &intent).await?;
        }
        // Extension is database-only.
        guardrails.validate_rule(&intent, safelisted)?;
        guardrails.validate_remaining_ttl(jiff::SignedDuration::from_secs(ttl_seconds.into()))?;
        // Unlike new admission, extension does not consume another quota/rate slot.
        state.announcer.match_support().require(&rule.nlri)?;
        validate_live(&expected, &state.settings.pop, Timestamp::now())?;
        state.verified_speaker_binding()?;
        let max_lifetime_seconds = if source_only {
            let scope = expected.match_criteria.scope.as_ref().ok_or_else(|| {
                PrefixdError::InvalidRequest("source-only requires VPN scope".into())
            })?;
            let policy = state
                .settings
                .bgp
                .vpn_scopes
                .get(&scope.name)
                .ok_or_else(|| {
                    PrefixdError::Config("source-only scope is no longer configured".into())
                })?;
            Some(
                state
                    .settings
                    .guardrails
                    .max_lifetime_seconds
                    .map_or(policy.max_source_only_ttl_seconds, |limit| {
                        limit.min(policy.max_source_only_ttl_seconds)
                    }),
            )
        } else {
            state.settings.guardrails.max_lifetime_seconds
        };
        let request = LifetimeExtension {
            expected,
            ttl_seconds,
            max_lifetime_seconds,
            actor,
            reason,
            target_id: binding.map(super::VerifiedSpeakerBinding::target_id),
            fence_epoch,
        };
        request.ensure_fence(&state.fence)?;
        Ok::<_, PrefixdError>((guard, request, writer))
    })
    .await;
    let (_guard, request, writer) = crate::db::DbBudget::before_commit(
        "extend_flowspec_lifetime",
        "read",
        || start.elapsed(),
        reads.ok(),
    )?;
    let outcome = writer
        .extend_flowspec_lifetime(&request, &state.fence)
        .await?;
    if outcome.extended
        && let Some(lease) = state.lease.as_deref()
    {
        lease.observe_leased_write(&outcome.mitigation);
    }
    Ok(outcome)
}

pub(crate) fn extension_safelisted(target: &str) -> PrefixdError {
    PrefixdError::GuardrailViolation(GuardrailError::Safelisted { ip: target.into() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bgp::{FlowSpecReader, FlowSpecWriter, MockAnnouncer},
        config::{AuthMode, BgpMode, Inventory, Playbooks, Settings},
        db::{ListParams, MockRepository, RepositoryTrait},
        domain::{ActionParams, AttackVector, MatchCriteria, MitigationStatus, WithdrawalRequest},
    };
    use std::sync::{Arc, atomic::Ordering::Relaxed};

    fn rule(prefix: &str) -> Mitigation {
        let mut m = Mitigation::from_intent(
            MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: Some("owner".into()),
                service_id: None,
                pop: "test-pop".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.into(),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    src_prefix: Some(
                        if prefix.contains(':') {
                            "2001:db8:ffff::/48"
                        } else {
                            "192.0.2.0/24"
                        }
                        .into(),
                    ),
                    src_ports: vec![123],
                    ..Default::default()
                },
                action_type: ActionType::Police,
                action_params: ActionParams {
                    rate_bps: Some(8_000_000),
                    ..Default::default()
                },
                ttl_seconds: 120,
                reason: "original detector reason".into(),

                unban_hold_seconds: 0,
            },
            prefix.split('/').next().unwrap().into(),
            AttackVector::UdpFlood,
        );
        m.activate();
        m.origin_mode = Some(OperationMode::Enforced);
        m
    }

    fn state(
        repo: Arc<MockRepository>,
        speaker: Arc<dyn crate::bgp::FlowSpecAnnouncer>,
        configure: impl FnOnce(&mut Settings),
    ) -> Arc<AppState> {
        let mut settings: Settings =
            serde_saphyr::from_str(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.pop = "test-pop".into();
        settings.mode = OperationMode::Enforced;
        settings.http.auth.mode = AuthMode::None;
        settings.bgp.mode = BgpMode::Mock;
        settings.guardrails.dst_prefix_minlen = 24;
        settings.guardrails.dst_prefix_minlen_v6 = Some(48);
        settings.guardrails.dst_prefix_maxlen_v6 = Some(128);
        settings.guardrails.allow_src_prefix_match = true;
        settings.quotas.max_active_global = 1;
        settings.quotas.max_active_per_pop = 1;
        settings.quotas.max_active_per_customer = 1;
        settings.quotas.max_new_per_minute = 1;
        configure(&mut settings);
        let inventory: Inventory = serde_json::from_value(serde_json::json!({"customers":[{
            "customer_id":"owner","name":"Owner","prefixes":["203.0.113.0/24","2001:db8:1234::/48"],"services":[]
        }]})).unwrap();
        AppState::new(
            settings,
            inventory,
            Playbooks { playbooks: vec![] },
            repo,
            speaker,
            ".".into(),
        )
        .unwrap()
    }

    async fn audits(repo: &MockRepository) -> Vec<AuditEntry> {
        repo.list_audit(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
    }

    /// An operator extension of a leased rule raises the renewal bound at
    /// once, with no reconciliation read; a refused extension does not.
    #[tokio::test]
    async fn a_leased_extension_raises_the_renewal_bound_and_a_refused_one_does_not() {
        let repo = Arc::new(MockRepository::new());
        let owner = "prefixd.test-pop.0123456789abcdef";
        let lease = Arc::new(crate::domain::LeaseKeeper::new(owner.into(), 60));
        let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |_| {})
            .with_lease(lease.clone())
            .unwrap();
        let mut m = rule("203.0.113.10/32");
        m.action_params.injection_owner = owner.into();
        repo.insert_mitigation(&m).await.unwrap();
        let refused =
            extend_flowspec_lifetime(&state, m.mitigation_id, 600, "alice".into(), " ".into())
                .await;
        assert!(refused.is_err());
        assert_eq!(lease.health().renew_until, None);
        let outcome = extend_flowspec_lifetime(
            &state,
            m.mitigation_id,
            600,
            "alice".into(),
            "ongoing".into(),
        )
        .await
        .unwrap();
        assert!(outcome.extended);
        assert_eq!(
            lease.health().renew_until,
            Some(outcome.mitigation.expires_at)
        );
    }

    /// ADR 036 §3, as `operator_extend_clears_the_hold_deferral_postgres`: the
    /// extension that raises expiry clears and audits the deferral; one that
    /// changes nothing leaves it.
    #[tokio::test]
    async fn only_an_extension_that_raises_expiry_clears_a_deferral() {
        let repo = Arc::new(MockRepository::new());
        let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |_| {});
        let mut m = rule("203.0.113.10/32");
        m.unban_hold_requested_until = Some(m.expires_at);
        let deferred = crate::domain::DeferredUnban {
            operation_id: Uuid::new_v4(),
            event_id: Uuid::new_v4(),
            source: "detector".into(),
            actor_type: "detector".into(),
            actor: "detector".into(),
            reason: "Detector unban: detector".into(),
            deferred_at: Timestamp::now(),
        };
        m.deferred_by = Some(deferred.clone());
        repo.insert_mitigation(&m).await.unwrap();
        let extend = |ttl| {
            extend_flowspec_lifetime(
                &state,
                m.mitigation_id,
                ttl,
                "alice".into(),
                "ongoing".into(),
            )
        };
        let noop = extend(30).await.unwrap();
        assert!(!noop.extended);
        assert_eq!(noop.mitigation.deferred_by, Some(deferred.clone()));
        assert!(audits(&repo).await.is_empty());

        let outcome = extend(600).await.unwrap();
        assert!(outcome.extended);
        let stored = repo.get_mitigation(m.mitigation_id).await.unwrap().unwrap();
        assert_eq!(stored, outcome.mitigation);
        assert!(stored.deferred_by.is_none());
        assert_eq!(
            stored.unban_hold_requested_until,
            m.unban_hold_requested_until
        );
        let audits = audits(&repo).await;
        assert_eq!(audits.len(), 2);
        let cleared = audits
            .iter()
            .find(|entry| entry.action == "unban_deferral_cleared")
            .expect("cleared deferral audit");
        assert_eq!(cleared.actor_type, ActorType::Operator);
        assert_eq!(cleared.actor_id.as_deref(), Some("alice"));
        assert_eq!(
            cleared.details["operation_id"],
            deferred.operation_id.to_string()
        );
        assert_eq!(cleared.details["cleared_by"], "operator_extend");
    }

    #[tokio::test]
    async fn total_lifetime_cap_survives_repeated_extensions_and_preserves_noops() {
        for cap in [None, Some(800)] {
            let repo = Arc::new(MockRepository::new());
            let mut m = rule("203.0.113.10/32");
            m.created_at = Timestamp::now() - jiff::SignedDuration::from_secs(500);
            let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |s| {
                s.guardrails.max_lifetime_seconds = cap;
            });
            repo.insert_mitigation(&m).await.unwrap();
            let first = extend_flowspec_lifetime(
                &state,
                m.mitigation_id,
                200,
                "alice".into(),
                "ongoing".into(),
            )
            .await
            .unwrap();
            assert!(first.extended);
            let second = extend_flowspec_lifetime(
                &state,
                m.mitigation_id,
                400,
                "alice".into(),
                "still ongoing".into(),
            )
            .await;
            if cap.is_some() {
                assert!(matches!(
                    second,
                    Err(PrefixdError::GuardrailViolation(
                        GuardrailError::LifetimeCapExceeded { max_seconds: 800 }
                    ))
                ));
                assert_eq!(
                    repo.get_mitigation(m.mitigation_id)
                        .await
                        .unwrap()
                        .unwrap()
                        .expires_at,
                    first.mitigation.expires_at
                );
                assert_eq!(audits(&repo).await.len(), 1);
                assert!(
                    !extend_flowspec_lifetime(
                        &state,
                        m.mitigation_id,
                        30,
                        "alice".into(),
                        "already covered".into()
                    )
                    .await
                    .unwrap()
                    .extended
                );
            } else {
                assert!(second.unwrap().extended);
            }
        }
        // Tightening policy does not shorten a legacy row or turn a no-op into a write.
        let repo = Arc::new(MockRepository::new());
        let m = rule("203.0.113.10/32");
        let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |s| {
            s.guardrails.max_lifetime_seconds = Some(60)
        });
        repo.insert_mitigation(&m).await.unwrap();
        let noop = extend_flowspec_lifetime(
            &state,
            m.mitigation_id,
            90,
            "alice".into(),
            "already covered".into(),
        )
        .await
        .unwrap();
        assert!(!noop.extended);
        assert_eq!(noop.mitigation.updated_at, m.updated_at);
        assert!(audits(&repo).await.is_empty());
    }

    #[tokio::test]
    async fn extension_at_full_quota_preserves_exact_rule_and_speaker_for_both_families() {
        for prefix in [
            "203.0.113.10/32",
            "203.0.113.0/24",
            "2001:db8:1234::10/128",
            "2001:db8:1234::/48",
        ] {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::new());
            let state = state(repo.clone(), speaker.clone(), |_| {});
            let mut m = rule(prefix);
            if prefix.ends_with("/32") {
                m.action_type = ActionType::Discard;
                m.action_params.rate_bps = None;
                m.scope_hash = m.match_criteria.scope_hash_for(m.action_type);
            }
            if prefix.ends_with("/48") {
                m.status = MitigationStatus::Escalated;
            }
            repo.insert_mitigation(&m).await.unwrap();
            speaker
                .announce(
                    &super::super::mitigation_rule(&m).unwrap(),
                    crate::fence::fixture::auth(),
                )
                .await
                .unwrap();
            let routes = speaker.list_active().await.unwrap();
            let result = extend_flowspec_lifetime(
                &state,
                m.mitigation_id,
                600,
                "alice".into(),
                "attack continues".into(),
            )
            .await
            .unwrap();
            assert!(result.extended);
            assert!(result.mitigation.expires_at > m.expires_at);
            assert_eq!(repo.count_active_global().await.unwrap(), 1);
            let mut before = serde_json::to_value(&m).unwrap();
            let mut after = serde_json::to_value(&result.mitigation).unwrap();
            for key in ["updated_at", "expires_at"] {
                before.as_object_mut().unwrap().remove(key);
                after.as_object_mut().unwrap().remove(key);
            }
            assert_eq!(before, after);
            assert_eq!(
                serde_json::to_value(routes).unwrap(),
                serde_json::to_value(speaker.list_active().await.unwrap()).unwrap()
            );
            let audit = audits(&repo).await;
            assert_eq!(audit.len(), 1);
            assert_eq!(audit[0].actor_id.as_deref(), Some("alice"));
            assert_eq!(audit[0].action, "extend");
            assert_eq!(
                audit[0].details["previous_expires_at"],
                serde_json::to_value(m.expires_at).unwrap()
            );
            assert_eq!(
                audit[0].details["expires_at"],
                serde_json::to_value(result.mitigation.expires_at).unwrap()
            );
            let noop = extend_flowspec_lifetime(
                &state,
                m.mitigation_id,
                120,
                "alice".into(),
                "check".into(),
            )
            .await
            .unwrap();
            assert!(!noop.extended);
            assert_eq!(noop.mitigation.updated_at, result.mitigation.updated_at);
            assert_eq!(audits(&repo).await.len(), 1);
        }
    }

    #[tokio::test]
    async fn eligibility_bounds_and_current_policy_fail_closed_without_mutation() {
        for variant in 0..19 {
            let repo = Arc::new(MockRepository::new());
            let mut m = rule("203.0.113.10/32");
            match variant {
                0 => m.status = MitigationStatus::Pending,
                1 => m.status = MitigationStatus::Withdrawn,
                2 => m.action_type = ActionType::Blackhole,
                3 => m.origin_mode = None,
                4 => m.origin_mode = Some(OperationMode::DryRun),
                5 => m.pop = "foreign".into(),
                6 => m.expires_at = Timestamp::now(),
                7 => m.customer_id = None,
                8 => m.customer_id = Some("new-owner".into()),
                14 => m.service_id = Some("former-service".into()),
                16 => m.status = MitigationStatus::Expired,
                17 => m.withdrawn_at = Some(Timestamp::now()),
                _ => {}
            }
            let state = state(
                repo.clone(),
                Arc::new(MockAnnouncer::new()),
                |s| match variant {
                    9 => s.mode = OperationMode::DryRun,
                    10 => s.guardrails.allow_src_prefix_match = false,
                    12 => s.guardrails.require_ttl = false,
                    15 => s.guardrails.max_ports = 0,
                    _ => {}
                },
            );
            repo.insert_mitigation(&m).await.unwrap();
            if variant == 11 {
                repo.insert_safelist("203.0.113.0/24", "bob", None)
                    .await
                    .unwrap();
            }
            let before = serde_json::to_value(&m).unwrap();
            let ttl = if variant == 12 {
                0
            } else if variant == 13 {
                u32::MAX
            } else if variant == 18 {
                1
            } else {
                600
            };
            assert!(
                extend_flowspec_lifetime(
                    &state,
                    m.mitigation_id,
                    ttl,
                    "alice".into(),
                    "check".into()
                )
                .await
                .is_err(),
                "variant {variant}"
            );
            assert_eq!(
                before,
                serde_json::to_value(repo.get_mitigation(m.mitigation_id).await.unwrap().unwrap())
                    .unwrap()
            );
            assert!(audits(&repo).await.is_empty());
        }
    }

    #[tokio::test]
    async fn withdrawal_safety_errors_and_audit_failure_preserve_state() {
        for variant in 0..6 {
            let repo = Arc::new(MockRepository::new());
            let m = rule("203.0.113.0/24");
            let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |_| {});
            repo.insert_mitigation(&m).await.unwrap();
            match variant {
                0 => {
                    repo.begin_withdrawal(
                        &WithdrawalRequest::new(
                            &m,
                            false,
                            "operator",
                            "bob",
                            "withdraw".into(),
                            true,
                        )
                        .unwrap(),
                        None,
                    )
                    .await
                    .unwrap();
                }
                1 => {
                    repo.fail_safelist.store(true, Relaxed);
                }
                2 => {
                    repo.fail_active_reads.store(true, Relaxed);
                }
                3 => {
                    repo.fail_extension_audit.store(true, Relaxed);
                }
                4 => {
                    repo.insert_safelist("203.0.113.10/32", "bob", None)
                        .await
                        .unwrap();
                }
                5 => {
                    let mut duplicate = m.clone();
                    duplicate.mitigation_id = Uuid::new_v4();
                    repo.insert_mitigation(&duplicate).await.unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                extend_flowspec_lifetime(
                    &state,
                    m.mitigation_id,
                    600,
                    "alice".into(),
                    "check".into()
                )
                .await
                .is_err()
            );
            assert_eq!(
                repo.get_mitigation(m.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .expires_at,
                m.expires_at
            );
            assert!(audits(&repo).await.is_empty());
        }
    }

    #[tokio::test]
    async fn concurrent_extensions_serialize_and_blank_reason_never_noops() {
        let repo = Arc::new(MockRepository::new());
        let m = rule("203.0.113.10/32");
        let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |_| {});
        repo.insert_mitigation(&m).await.unwrap();
        assert!(
            extend_flowspec_lifetime(&state, m.mitigation_id, 30, "alice".into(), "  ".into())
                .await
                .is_err()
        );
        let (a, b) = tokio::join!(
            extend_flowspec_lifetime(&state, m.mitigation_id, 600, "alice".into(), "first".into()),
            extend_flowspec_lifetime(&state, m.mitigation_id, 120, "bob".into(), "second".into())
        );
        assert!(a.unwrap().extended);
        assert!(!b.unwrap().extended);
        assert_eq!(audits(&repo).await.len(), 1);
    }
    #[tokio::test]
    async fn expiry_and_ownership_are_rechecked_after_inventory_await() {
        for expire in [true, false] {
            let repo = Arc::new(MockRepository::new());
            let mut m = rule("203.0.113.10/32");
            m.expires_at =
                Timestamp::now() + jiff::SignedDuration::from_secs(if expire { 1 } else { 120 });
            let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |_| {});
            repo.insert_mitigation(&m).await.unwrap();
            let mut inventory = state.inventory.write().await;
            let cloned = state.clone();
            let id = m.mitigation_id;
            let running = tokio::spawn(async move {
                extend_flowspec_lifetime(&cloned, id, 600, "alice".into(), "check".into()).await
            });
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while repo.lifecycle_read_counts().1 == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            if expire {
                tokio::time::sleep(
                    std::time::Duration::try_from(m.expires_at - Timestamp::now())
                        .unwrap_or_default()
                        + std::time::Duration::from_millis(10),
                )
                .await;
            } else {
                *inventory = Inventory::new(vec![]);
            }
            drop(inventory);
            assert!(running.await.unwrap().is_err());
            assert_eq!(
                repo.get_mitigation(id).await.unwrap().unwrap().expires_at,
                m.expires_at
            );
            assert!(audits(&repo).await.is_empty());
        }
    }

    #[tokio::test]
    async fn authenticated_endpoint_enforces_roles_reason_and_records_session_actor() {
        use crate::domain::OperatorRole;
        use argon2::{Argon2, PasswordHasher};
        use axum::{
            body::{Body, to_bytes},
            http::{Request, StatusCode},
        };
        use tower::ServiceExt;
        let repo = Arc::new(MockRepository::new());
        let m = rule("203.0.113.10/32");
        repo.insert_mitigation(&m).await.unwrap();
        let hash = Argon2::default()
            .hash_password_with_salt(b"test-password", b"extension-test-salt")
            .unwrap()
            .to_string();
        for (name, role) in [
            ("viewer", OperatorRole::Viewer),
            ("alice", OperatorRole::Operator),
        ] {
            repo.create_operator(
                name,
                &hash,
                role,
                None,
                &crate::domain::AccessWriter::LocalCli,
            )
            .await
            .unwrap();
        }
        let baseline: Vec<uuid::Uuid> = audits(&repo)
            .await
            .into_iter()
            .map(|entry| entry.audit_id)
            .collect();
        let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |s| {
            s.http.auth.mode = AuthMode::Credentials
        });
        let app = crate::api::create_test_router(state);
        let spec = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let spec: serde_json::Value =
            serde_json::from_slice(&to_bytes(spec.into_body(), 2_000_000).await.unwrap()).unwrap();
        assert!(spec["paths"]["/v1/mitigations/{id}/extend"]["post"].is_object());
        assert!(spec["components"]["schemas"]["ExtendMitigationRequest"].is_object());
        assert!(spec["components"]["schemas"]["ExtendMitigationResponse"].is_object());
        let uri = format!("/v1/mitigations/{}/extend", m.mitigation_id);
        let call = |cookie: Option<String>, body: &str| {
            let mut request = Request::builder()
                .method("POST")
                .uri(&uri)
                .header("content-type", "application/json");
            if let Some(cookie) = cookie {
                request = request.header("cookie", cookie);
            }
            request.body(Body::from(body.to_owned())).unwrap()
        };
        assert_eq!(
            app.clone()
                .oneshot(call(None, r#"{"ttl_seconds":600,"reason":"test"}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for (name, expected) in [("viewer", StatusCode::FORBIDDEN), ("alice", StatusCode::OK)] {
            let login = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/auth/login")
                        .header("content-type", "application/json")
                        .body(Body::from(format!(
                            r#"{{"username":"{name}","password":"test-password"}}"#
                        )))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login.status(), StatusCode::OK);
            let cookie = login
                .headers()
                .get("set-cookie")
                .unwrap()
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            if name == "alice" {
                for (body, status) in [
                    (r#"{"ttl_seconds":600}"#, StatusCode::UNPROCESSABLE_ENTITY),
                    (
                        r#"{"ttl_seconds":600,"reason":"  "}"#,
                        StatusCode::BAD_REQUEST,
                    ),
                    (
                        r#"{"ttl_seconds":0,"reason":"test"}"#,
                        StatusCode::UNPROCESSABLE_ENTITY,
                    ),
                    (
                        r#"{"ttl_seconds":600,"reason":"test","actor":"forged"}"#,
                        StatusCode::UNPROCESSABLE_ENTITY,
                    ),
                ] {
                    assert_eq!(
                        app.clone()
                            .oneshot(call(Some(cookie.clone()), body))
                            .await
                            .unwrap()
                            .status(),
                        status
                    );
                }
            }
            let response = app
                .clone()
                .oneshot(call(
                    Some(cookie),
                    r#"{"ttl_seconds":600,"reason":"attack continues"}"#,
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            if name == "alice" {
                let body: serde_json::Value =
                    serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap())
                        .unwrap();
                assert_eq!(body["extended"], true);
            }
        }
        let audit = audits(&repo).await;
        let new: Vec<_> = audit
            .iter()
            .filter(|entry| !baseline.contains(&entry.audit_id))
            .collect();
        assert_eq!(new.len(), 1, "{new:?}");
        assert_eq!(new[0].action, "extend");
        assert_eq!(new[0].actor_id.as_deref(), Some("alice"));
        assert_eq!(new[0].target_type.as_deref(), Some("mitigation"));
        let target = m.mitigation_id.to_string();
        assert_eq!(new[0].target_id.as_deref(), Some(target.as_str()));
    }

    #[tokio::test]
    async fn extension_never_calls_add_delete_or_lease_renew() {
        use crate::bgp::{
            FlowSpecAnnouncer, FlowSpecMatchSupport, InjectionLeases, LeaseGeneration,
            LeaseObservation,
        };
        use crate::domain::FlowSpecRule;
        use std::sync::atomic::AtomicUsize;
        #[derive(Default)]
        struct Writes(AtomicUsize);
        impl FlowSpecAnnouncer for Writes {
            fn backend(&self) -> &'static str {
                "mock"
            }
            fn match_support(&self) -> FlowSpecMatchSupport {
                FlowSpecMatchSupport::ALL
            }
            fn injection_leases(&self) -> Option<&dyn InjectionLeases> {
                Some(self)
            }
        }
        #[async_trait::async_trait]
        impl FlowSpecWriter for Writes {
            async fn announce(
                &self,
                _: &FlowSpecRule,
                _auth: crate::bgp::AddAuth<'_>,
            ) -> Result<()> {
                self.0.fetch_add(1, Relaxed);
                Ok(())
            }
            async fn announce_leased(
                &self,
                _: &FlowSpecRule,
                _: u32,
                _auth: crate::bgp::AddAuth<'_>,
            ) -> Result<LeaseGeneration> {
                self.0.fetch_add(1, Relaxed);
                Err(PrefixdError::Internal("unexpected leased add".into()))
            }
            async fn withdraw(&self, _: &FlowSpecRule, _turn: &crate::fence::Turn) -> Result<()> {
                self.0.fetch_add(1, Relaxed);
                Ok(())
            }
        }
        #[async_trait::async_trait]
        impl InjectionLeases for Writes {
            async fn incarnation(&self) -> Result<u64> {
                Ok(1)
            }
            async fn observe_lease(&self, _: &str) -> Result<Option<LeaseObservation>> {
                Ok(None)
            }
            async fn renew_lease(&self, _: &str, _: LeaseGeneration, _: u32) -> Result<bool> {
                self.0.fetch_add(1, Relaxed);
                Ok(true)
            }
        }
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(Writes::default());
        let state = state(repo.clone(), speaker.clone(), |_| {});
        let m = rule("203.0.113.10/32");
        repo.insert_mitigation(&m).await.unwrap();
        extend_flowspec_lifetime(
            &state,
            m.mitigation_id,
            600,
            "alice".into(),
            "ongoing".into(),
        )
        .await
        .unwrap();
        extend_flowspec_lifetime(&state, m.mitigation_id, 30, "alice".into(), "noop".into())
            .await
            .unwrap();
        assert_eq!(speaker.0.load(Relaxed), 0);
        // Negative control: an idempotent writer call changes the spy even when
        // a speaker's final route inventory would have remained identical.
        speaker
            .announce(
                &super::super::mitigation_rule(&m).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        assert_ne!(speaker.0.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn icmp_selector_survives_extension_and_requires_opt_in() {
        for allow in [true, false] {
            let repo = Arc::new(MockRepository::new());
            let mut m = rule("203.0.113.10/32");
            m.match_criteria = MatchCriteria {
                dst_prefix: "203.0.113.10/32".into(),
                protocol: Some(1),
                dst_ports: Vec::new(),
                icmp_type: Some(8),
                icmp_code: Some(0),
                ..Default::default()
            };
            m.scope_hash = m.match_criteria.scope_hash_for(m.action_type);
            let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |s| {
                s.guardrails.allow_icmp_type_code_match = allow;
            });
            repo.insert_mitigation(&m).await.unwrap();
            let result = extend_flowspec_lifetime(
                &state,
                m.mitigation_id,
                600,
                "alice".into(),
                "ongoing".into(),
            )
            .await;
            if allow {
                let result = result.unwrap();
                assert_eq!(
                    serde_json::to_value(result.mitigation.match_criteria).unwrap(),
                    serde_json::to_value(m.match_criteria).unwrap()
                );
            } else {
                let error = result.unwrap_err();
                assert!(
                    matches!(
                        error,
                        PrefixdError::GuardrailViolation(
                            crate::error::GuardrailError::IcmpTypeCodeMatchNotAllowed
                        )
                    ),
                    "{error}"
                );
            }
        }
    }

    #[tokio::test]
    async fn extended_fragment_and_length_selectors_survive_unchanged() {
        for fragment in [false, true] {
            let repo = Arc::new(MockRepository::new());
            let mut m = rule("2001:db8:1234::/48");
            m.match_criteria.packet_length = Some(crate::domain::PacketLengthRange {
                min: 512,
                max: 1400,
            });
            if fragment {
                m.match_criteria.fragment = Some(crate::domain::FragmentMatch::NonFirst);
                m.match_criteria.src_ports.clear();
                m.match_criteria.dst_ports.clear();
                m.match_criteria.packet_length = None;
            }
            m.scope_hash = m.match_criteria.scope_hash_for(m.action_type);
            let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |s| {
                s.guardrails.allow_fragment_match = true;
                s.guardrails.allow_packet_length_match = true;
            });
            repo.insert_mitigation(&m).await.unwrap();
            let result = extend_flowspec_lifetime(
                &state,
                m.mitigation_id,
                600,
                "alice".into(),
                "ongoing".into(),
            )
            .await
            .unwrap();
            assert_eq!(
                serde_json::to_value(result.mitigation.match_criteria).unwrap(),
                serde_json::to_value(m.match_criteria).unwrap()
            );
        }
    }

    #[tokio::test]
    async fn fence_loss_and_regain_during_await_refuses_even_an_unchanged_horizon() {
        let repo = Arc::new(MockRepository::new());
        let m = rule("203.0.113.10/32");
        let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |_| {});
        repo.insert_mitigation(&m).await.unwrap();
        let held = state.inventory.write().await;
        let cloned = state.clone();
        let id = m.mitigation_id;
        let running = tokio::spawn(async move {
            extend_flowspec_lifetime(&cloned, id, 30, "alice".into(), "check".into()).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while repo.lifecycle_read_counts().1 == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        state.fence.set(false);
        state.fence.set(true);
        drop(held);
        assert!(matches!(
            running.await.unwrap(),
            Err(PrefixdError::FenceLost)
        ));
        assert_eq!(
            repo.get_mitigation(id).await.unwrap().unwrap().updated_at,
            m.updated_at
        );
        assert!(audits(&repo).await.is_empty());
    }
    #[tokio::test(start_paused = true)]
    async fn lifetime_timeout_logs_no_change_but_keeps_the_public_retry_guidance() {
        use axum::{
            body::{Body, to_bytes},
            http::{Request, StatusCode},
        };
        use tower::ServiceExt;

        let state = state(
            Arc::new(MockRepository::new()),
            Arc::new(MockAnnouncer::new()),
            |_| {},
        );
        let id = uuid::Uuid::new_v4();
        let _held = state.mitigation_lock.lock().await;
        let request = Request::builder()
            .method("POST")
            .uri(format!("/v1/mitigations/{id}/extend"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"ttl_seconds":600,"reason":"ongoing"}"#))
            .unwrap();
        let logs = crate::test_support::CapturedLogs::default();
        let _capture = crate::test_support::capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .finish(),
        );
        let response = crate::api::create_test_router(state.clone())
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(
            body["error"],
            "internal error: lifetime update outcome unavailable; refresh mitigation and audit before retrying"
        );
        let text = logs.text();
        assert_eq!(
            text.matches("database work timed out before commit")
                .count(),
            1,
            "{text}"
        );
        assert!(
            !text.contains("lifetime update outcome unavailable"),
            "{text}"
        );
        let identity = format!("mitigation_id={id}");
        assert!(
            text.lines().any(|line| line.contains(&identity)
                && line.contains("lifetime update timed out; no change saved")),
            "{text}"
        );
    }

    #[tokio::test]
    async fn preparation_timeout_releases_lifecycle_lock_without_waiting_for_inventory() {
        let repo = Arc::new(MockRepository::new());
        let m = rule("203.0.113.10/32");
        let state = state(repo.clone(), Arc::new(MockAnnouncer::new()), |_| {});
        repo.insert_mitigation(&m).await.unwrap();
        let inventory = state.inventory.write().await;
        let cloned = state.clone();
        let id = m.mitigation_id;
        let running = tokio::spawn(async move {
            extend_flowspec_lifetime(&cloned, id, 600, "alice".into(), "ongoing".into()).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while repo.lifecycle_read_counts().1 == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            state.mitigation_lock.try_lock().is_err(),
            "preparation must own the lifecycle lock before the timeout"
        );
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(7), running)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, Err(PrefixdError::DatabaseBudgetExceeded)));
        // Inventory remains blocked: only the preparation deadline can release
        // the lifecycle guard, allowing withdrawal/expiry work to proceed.
        assert!(state.mitigation_lock.try_lock().is_ok());
        assert_eq!(
            repo.get_mitigation(id).await.unwrap().unwrap().expires_at,
            m.expires_at
        );
        assert!(audits(&repo).await.is_empty());
        drop(inventory);
        assert!(
            extend_flowspec_lifetime(&state, id, 600, "alice".into(), "retry".into())
                .await
                .unwrap()
                .extended
        );
    }
}
