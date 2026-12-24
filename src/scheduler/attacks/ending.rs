use super::*;
use crate::alerting::{EndingWarning, EndingWindow};
use crate::domain::{AttackRule, RenewalDecision, RenewalIndex, RenewalPolicy};
use uuid::Uuid;

pub(crate) struct Outlook {
    pub decision: RenewalDecision,
    updated_at: Timestamp,
    expires_at: Timestamp,
    action: crate::domain::ActionType,
}

impl Outlook {
    fn due(&self, now: Timestamp) -> bool {
        let remaining = self.decision.stop - now;
        remaining <= jiff::SignedDuration::from_mins(15)
            && (self.decision.stop > self.expires_at || now - self.updated_at >= remaining)
    }
}

/// Never attach an outlook from a later grant to the previous deadline.
pub(crate) fn for_rule<'a>(
    outlook: &'a HashMap<Uuid, Outlook>,
    rule: &AttackRule,
) -> Option<&'a Outlook> {
    outlook
        .get(&rule.mitigation_id)
        .filter(|o| o.expires_at == rule.expires_at && o.action == rule.action_type)
}

/// An event page selects rules, not holders: a different event may win.
pub(crate) async fn rule_outlook(
    state: &AppState,
    mut ids: Vec<Uuid>,
) -> Result<HashMap<Uuid, Outlook>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    #[cfg(test)]
    if let Ok(pause) = BEFORE_OUTLOOK.try_with(Arc::clone) {
        pause.entered.notify_one();
        pause.release.notified().await;
    }
    ids.sort_unstable();
    let now = state.clock.now();
    let deadline = Instant::now() + READ_TIMEOUT;
    let read = async {
        let repo = state.repo.clone().for_bounded_reads(deadline)?;
        let pop = &state.settings.pop;
        let ((events, active), pending, safelist, control) = tokio::try_join!(
            repo.renewal_inputs(&state.settings, now, &ids),
            repo.pending_withdrawals(Some(pop)),
            repo.list_safelist(),
            repo.automation_control(pop)
        )?;
        let index = RenewalIndex::new(state, &events, &active, &pending, &safelist)?;
        let mut result = HashMap::with_capacity(ids.len());
        // Consistency is per rule. Let queued configuration writers through
        // between batches instead of holding all three guards for the POP.
        for batch in active.chunks(100) {
            let policy = RenewalPolicy::read(state).await;
            for rule in batch {
                let id = rule.mitigation_id;
                if rule.expires_at <= now || ids.binary_search(&id).is_err() || index.is_pending(id)
                {
                    continue;
                }
                let decision = index.decision(state, &policy, rule, now, control.paused);
                result.insert(
                    id,
                    Outlook {
                        decision,
                        updated_at: rule.updated_at,
                        expires_at: rule.expires_at,
                        action: rule.action_type,
                    },
                );
            }
        }
        Ok(result)
    };
    tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded))
}

#[derive(Default)]
pub(super) struct AttackWindow {
    pub unprotected: UnprotectedWindow,
    pub ending: EndingWindow,
}

#[derive(Default)]
pub(super) struct Warnings {
    pub live: HashSet<Uuid>,
    pub due: Vec<EndingWarning>,
    pub covered: HashSet<Uuid>,
}

pub(super) async fn warnings(state: &AppState, rows: &[AttackRow]) -> Result<Warnings> {
    let mut warnings = Warnings::default();
    let now = state.clock.now();
    let age = AttackPolicy::max_age(&state.settings);
    let mut holders = HashMap::new();
    for row in rows {
        let unknown = row.coverage() == AttackCoverage::Unknown;
        for rule in &row.rules {
            let (last, immediate, near) = holders
                .entry(rule.mitigation_id)
                .or_insert((row, false, false));
            if last.ingested_at < row.ingested_at {
                *last = row;
            }
            *immediate |= unknown;
            // Automatic stop cannot precede the current expiry. Unknown
            // answers are the exception to the warning window, not this bound.
            *near |= rule.expires_at - now <= jiff::SignedDuration::from_mins(15);
        }
    }
    let ids = holders
        .iter()
        .filter_map(|(&id, &(_, unknown, near))| (unknown || near).then_some(id))
        .collect();
    let outlook = rule_outlook(state, ids).await?;
    let now = state.clock.now();
    holders.retain(|&id, (_, unknown, near)| {
        // The fresh read wins over a stale deadline or action. A withdrawal
        // or expiry removes only its own warning, never a neighbor's.
        if !*unknown && !*near {
            warnings.live.insert(id);
            return false;
        }
        let Some(current) = outlook.get(&id) else {
            return false;
        };
        if current.expires_at <= now {
            return false;
        }
        warnings.live.insert(id);
        *unknown || current.due(now)
    });
    warnings.covered.extend(
        rows.iter()
            .filter(|row| {
                row.needs_attention()
                    && row
                        .rules
                        .iter()
                        .any(|rule| holders.contains_key(&rule.mitigation_id))
            })
            .map(|row| row.event_id),
    );
    for (id, (row, _, _)) in holders {
        let o = &outlook[&id];
        warnings.due.push(EndingWarning {
            mitigation_id: id,
            victim_ip: row.victim_ip.clone(),
            vector: row.vector.clone(),
            action: o.action,
            stop: o.decision.stop,
            blocked: o.decision.blocked,
            closes_at: row.ingested_at.checked_add(age).unwrap_or(Timestamp::MAX),
        });
    }
    Ok(warnings)
}
