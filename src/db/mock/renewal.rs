use super::*;
use crate::domain::{AttackPolicy, EventOutcome, RenewalBatch, RenewalPolicy, next_deadline};
use std::collections::HashSet;

impl MockRepository {
    fn successful_bans<'a>(
        settings: &'a crate::config::Settings,
        now: Timestamp,
        events: &'a [AttackEvent],
        attacks: &'a HashMap<Uuid, StoredAttack>,
        unbans: &'a HashMap<Uuid, StoredUnban>,
    ) -> impl Iterator<Item = &'a AttackEvent> {
        let after = now - AttackPolicy::max_age(settings);
        events.iter().filter(move |e| {
            e.action == "ban"
                && e.ban_admission_pop.as_ref() == Some(&settings.pop)
                && e.ingested_at > after
                && matches!(
                    e.outcome.outcome,
                    EventOutcome::Mitigated | EventOutcome::Extended | EventOutcome::DryRun
                )
                && attacks.get(&e.event_id).is_some_and(|a| {
                    a.mode == settings.mode
                        && a.ended.is_none()
                        && (unbans.is_empty() || Self::own_unban(e, events, unbans).is_none())
                })
        })
    }

    pub(super) fn with_due_ids<T>(
        &self,
        settings: &crate::config::Settings,
        now: Timestamp,
        window: jiff::SignedDuration,
        read: impl FnOnce(&mut dyn Iterator<Item = Uuid>) -> T,
    ) -> Result<T> {
        #[cfg(test)]
        if self
            .fail_active_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::StorageUnavailable);
        }
        let rules = self.mitigations.lock().unwrap();
        let pending = self.withdrawals.lock().unwrap();
        let cutoff = now + window;
        let mut ids = rules
            .iter()
            .filter(|m| {
                m.pop == settings.pop
                    && m.origin_mode == Some(settings.mode)
                    && m.expires_at <= cutoff
                    && m.withdrawn_at.is_none()
                    && m.deferred_by.is_none()
                    && m.policy_decision.is_some()
                    && matches!(
                        m.action_type,
                        crate::domain::ActionType::Police | crate::domain::ActionType::Discard
                    )
                    && is_live(m, &pending, now)
            })
            .map(|m| m.mitigation_id);
        Ok(read(&mut ids))
    }

    pub(super) fn read_renewal_bans(
        &self,
        settings: &crate::config::Settings,
        now: Timestamp,
        window: jiff::SignedDuration,
    ) -> Result<(Timestamp, Vec<AttackEvent>)> {
        let ids: HashSet<_> = self.with_due_ids(settings, now, window, |ids| ids.collect())?;
        if ids.is_empty() {
            return Ok((now, Vec::new()));
        }
        if self
            .fail_attack_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::StorageUnavailable);
        }
        let events = self.events.lock().unwrap();
        let attacks = self.attacks.lock().unwrap();
        let unbans = self.unban_replays.lock().unwrap();
        let bans = Self::successful_bans(settings, now, &events, &attacks, &unbans)
            .filter(|e| {
                e.outcome
                    .outcome_mitigation_ids
                    .iter()
                    .any(|id| ids.contains(id))
            })
            .cloned()
            .collect();
        Ok((now, bans))
    }

    pub(super) async fn write_renewals(&self, batch: &RenewalBatch<'_>) -> Result<Vec<Mitigation>> {
        let state = batch.state;
        let policy = RenewalPolicy::read(state).await;
        let settings = &state.settings;
        let target = state
            .verified_speaker_binding()?
            .map(|binding| binding.target_id());
        let automation = self.automation.lock().unwrap();
        if automation.get(&settings.pop).is_some_and(|a| a.paused) {
            return Ok(Vec::new());
        }
        let bindings = self.speaker_bindings.lock().unwrap();
        if bindings.pops.get(&settings.pop).copied() != target {
            return Err(crate::domain::binding_mismatch());
        }
        let mut rules = self.mitigations.lock().unwrap();
        let pending = self.withdrawals.lock().unwrap();
        let events = self.events.lock().unwrap();
        let attacks = self.attacks.lock().unwrap();
        let unbans = self.unban_replays.lock().unwrap();
        let safelist = self.safelist.lock().unwrap();
        batch.ensure()?;
        let now = state.clock.now();
        let Some(window) = policy.window() else {
            return Ok(Vec::new());
        };
        let cutoff = now + window;
        let mut links: HashMap<Uuid, HashSet<Uuid>> = HashMap::new();
        for ban in Self::successful_bans(settings, now, &events, &attacks, &unbans) {
            if policy.sources.reports_end(&ban.source) {
                for &id in &ban.outcome.outcome_mitigation_ids {
                    links.entry(id).or_default().insert(ban.event_id);
                }
            }
        }
        let candidates: HashMap<_, _> = batch
            .rules
            .iter()
            .map(|candidate| (candidate.rule.mitigation_id, candidate))
            .collect();
        let mut changes = Vec::new();
        for (i, current) in rules.iter().enumerate() {
            let Some(candidate) = candidates.get(&current.mitigation_id) else {
                continue;
            };
            let m = candidate.rule;
            if current != m
                || m.expires_at > cutoff
                || !is_live(m, &pending, now)
                || m.deferred_by.is_some()
            {
                continue;
            }
            let mut protected = false;
            for entry in safelist.iter() {
                protected |= safelist_overlaps(&entry.prefix, &m.match_criteria.dst_prefix)?;
            }
            if protected {
                continue;
            }
            let Some(mut listed) = links.remove(&m.mitigation_id) else {
                continue;
            };
            let votes = candidate.bans.iter().filter_map(|ban| {
                if !listed.remove(&ban.event_id) {
                    return None;
                }
                Some((ban.event_id, ban.ingested_at, policy.step(m, ban)?))
            });
            if let Some(end) = next_deadline(settings, m, now, votes)
                && listed.is_empty()
            {
                let stamp = m
                    .updated_at
                    .checked_add(jiff::SignedDuration::from_micros(1))
                    .map_err(|_| PrefixdError::StorageUnavailable)?;
                changes.push((i, end, now.max(stamp)));
            }
        }
        batch.ensure()?;
        Ok(changes
            .into_iter()
            .map(|(i, end, stamp)| {
                rules[i].expires_at = end;
                rules[i].updated_at = stamp;
                rules[i].clone()
            })
            .collect())
    }
}
