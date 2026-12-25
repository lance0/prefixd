use super::*;
use crate::alerting::{EndingWarning, EndingWindow};
use crate::domain::{AttackRule, Mitigation, RenewalDecision, RenewalIndex, RenewalPolicy};
use uuid::Uuid;

pub(crate) struct Outlook {
    pub decision: RenewalDecision,
    start: Timestamp,
    lifetime_capped: bool,
    expires_at: Timestamp,
    action: crate::domain::ActionType,
    /// [`provider_warnings`] warns for this rule from its own end.
    own_warning: bool,
}

impl Outlook {
    fn due(&self, now: Timestamp) -> bool {
        let remaining = self.decision.stop - now;
        remaining <= jiff::SignedDuration::from_mins(15) && now - self.start >= remaining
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
        let (events, active) = repo.renewal_inputs(&state.settings, now, &ids).await?;
        let pending = repo.pending_withdrawals(Some(pop)).await?;
        let safelist = repo.list_safelist().await?;
        let control = repo.automation_control(pop).await?;
        let index = RenewalIndex::new(&events, &active, &pending, &safelist)?;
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
                        start: if decision.blocked.is_some() {
                            rule.updated_at
                        } else {
                            rule.created_at
                        },
                        lifetime_capped: state
                            .settings
                            .guardrails
                            .max_lifetime_seconds
                            .is_some_and(|limit| {
                                decision.stop - rule.created_at
                                    >= jiff::SignedDuration::from_secs(limit.into())
                            }),
                        expires_at: rule.expires_at,
                        action: rule.action_type,
                        own_warning: has_own_warning(state, rule),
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
    pub provider_ending: EndingWindow,
}

#[derive(Default)]
pub(super) struct Warnings {
    pub live: HashSet<Uuid>,
    pub due: Vec<EndingWarning>,
}

pub(super) async fn warnings(state: &AppState, rows: &[AttackRow]) -> Result<Warnings> {
    let mut warnings = Warnings::default();
    let now = state.clock.now();
    let age = AttackPolicy::max_age(&state.settings);
    let mut holders: HashMap<Uuid, &AttackRow> = HashMap::new();
    for row in rows {
        for rule in &row.rules {
            // Automatic stop cannot precede the current expiry.
            if rule.expires_at - now > jiff::SignedDuration::from_mins(15) {
                warnings.live.insert(rule.mitigation_id);
                continue;
            }
            let last = holders.entry(rule.mitigation_id).or_insert(row);
            if last.ingested_at < row.ingested_at {
                *last = row;
            }
        }
    }
    let outlook = rule_outlook(state, holders.keys().copied().collect()).await?;
    let now = state.clock.now();
    for (id, row) in holders {
        // A fresh withdrawal or expiry removes only its own warning.
        let Some(o) = outlook.get(&id).filter(|o| o.expires_at > now) else {
            continue;
        };
        warnings.live.insert(id);
        if o.own_warning || !o.due(now) {
            continue;
        }
        warnings.due.push(EndingWarning {
            mitigation_id: id,
            victim_ip: row.victim_ip.clone(),
            vector: row.vector.clone(),
            action: o.action,
            stop: o.decision.stop,
            blocked: o.decision.blocked,
            lifetime_capped: o.lifetime_capped,
            closes_at: Some(row.ingested_at.checked_add(age).unwrap_or(Timestamp::MAX)),
        });
    }
    Ok(warnings)
}

/// In dry-run, or for a dry-run row, prefixd withdraws nothing at the end.
fn has_own_warning(state: &AppState, rule: &Mitigation) -> bool {
    rule.upstreams.is_some() && !rule.is_dry_run_origin() && !state.is_dry_run()
}

/// Live blackholes with transit providers that end within ten minutes, whether or
/// not an attack is open.
pub(super) async fn provider_warnings(state: &AppState) -> Result<Warnings> {
    let now = state.clock.now();
    let deadline = Instant::now() + READ_TIMEOUT;
    let read = async {
        let repo = state.repo.clone().for_bounded_reads(deadline)?;
        let until = now + jiff::SignedDuration::from_mins(10);
        repo.ending_upstream_blackholes(&state.settings.pop, until)
            .await
    };
    let rows = tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded))?;
    let mut warnings = Warnings::default();
    for row in rows {
        if row.expires_at <= now || !has_own_warning(state, &row) {
            continue;
        }
        warnings.live.insert(row.mitigation_id);
        warnings.due.push(EndingWarning {
            mitigation_id: row.mitigation_id,
            victim_ip: row.victim_ip,
            vector: row.vector.to_string(),
            action: row.action_type,
            stop: row.expires_at,
            blocked: None,
            lifetime_capped: false,
            closes_at: None,
        });
    }
    Ok(warnings)
}
