use super::*;
use crate::config::Settings;

/// An observing playbook that would have answered an event.
pub(crate) struct ObservedPlaybook<'a> {
    pub playbook: &'a Playbook,
    pub result: Result<PolicyDecision>,
}

/// Try each observing playbook alone: with only this one switched to enforce,
/// would it be selected, and what would it send? Ingest and preview share this,
/// so they cannot disagree. Pure: nothing is read, stored or logged.
pub(crate) fn observe<'a>(
    books: &'a Playbooks,
    settings: &Settings,
    event: &AttackEvent,
    context: Option<&IpContext>,
) -> Vec<ObservedPlaybook<'a>> {
    let mut observed = Vec::new();
    for (i, playbook) in books.playbooks.iter().enumerate() {
        if !playbook.is_observing() {
            continue;
        }
        let mut trial = books.clone();
        trial.playbooks[i].mode = None;
        let mut attempts = Vec::new();
        let mut result = PolicyEngine::for_detector(trial, settings).evaluate_with_trace(
            event,
            context,
            Some(&mut attempts),
        );
        if attempts.last().and_then(|attempt| attempt.selected) != Some(i + 1) {
            continue;
        }
        if let Ok(decision) = &mut result
            && let Err(error) = apply_default_scope(settings, event, Some(decision))
        {
            result = Err(error);
        }
        observed.push(ObservedPlaybook { playbook, result });
    }
    observed
}
