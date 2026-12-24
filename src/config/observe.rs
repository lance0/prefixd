//! Observe mode for one playbook (ADR 044): the setting, and what may answer a
//! playbook's reports once it stops enforcing.
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{Playbook, PlaybookAction, PlaybookMatch, Playbooks, SrcPortsSpec};
use crate::domain::AttackVector;

/// Each one costs a preview another policy evaluation.
pub const MAX_OBSERVING: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PlaybookMode {
    /// Its rules are installed. The default when `mode` is absent.
    Enforce,
    /// Real selection skips it, and prefixd records what it would have done.
    Observe,
}

/// An enforced playbook that may answer some reports of one that stopped enforcing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Takeover {
    pub playbook: String,
    /// `police`, `discard` or `blackhole`: the strongest action of its first step.
    #[schema(value_type = PlaybookAction)]
    pub action: &'static str,
}

/// What may happen to a playbook's reports when it only observes. Read from the
/// matchers alone, so it can name a playbook that no report ever reaches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ObserveSwitch {
    pub playbook: String,
    pub may_take_over: Vec<Takeover>,
    /// Some or all of its reports may match no enforced playbook.
    pub may_match_nothing: bool,
}

/// One takeover the operator saw and accepts, in the words of the report.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmedTakeover {
    /// The playbook that moves to observe.
    pub playbook: String,
    /// The playbook that may answer its reports.
    pub takes_over: String,
    /// `discard` or `blackhole`.
    pub action: String,
}

impl ObserveSwitch {
    /// Whether a discard or blackhole that may take over is not in `confirmed`
    /// exactly as reported. A police takeover needs no confirmation.
    pub fn needs_confirmation(&self, confirmed: &[ConfirmedTakeover]) -> bool {
        self.may_take_over.iter().any(|next| {
            next.action != "police"
                && !confirmed.iter().any(|seen| {
                    seen.playbook == self.playbook
                        && seen.takes_over == next.playbook
                        && seen.action == next.action
                })
        })
    }

    pub fn warning(&self) -> String {
        let mut next: Vec<String> = self
            .may_take_over
            .iter()
            .map(|next| format!("may go to {} playbook {:?}", next.action, next.playbook))
            .collect();
        if self.may_match_nothing {
            next.push("may match no enforced playbook".into());
        }
        format!(
            "playbook {:?} only observes and installs no rules; its reports {}",
            self.playbook,
            next.join(", or ")
        )
    }
}

impl Playbook {
    pub fn is_observing(&self) -> bool {
        self.mode == Some(PlaybookMode::Observe)
    }

    /// Identifies the policy without its name and mode, so an edit starts new
    /// observation totals and a switch or rename does not.
    pub(crate) fn policy_hash(&self) -> String {
        use sha2::{Digest, Sha256};
        let policy = Self {
            name: String::new(),
            mode: None,
            ..self.clone()
        };
        let bytes = serde_json::to_vec(&policy).expect("a playbook serializes");
        hex::encode(Sha256::digest(bytes))
    }

    /// The same name and policy, whatever the modes.
    fn same_except_mode(&self, other: &Self) -> bool {
        // Without `..`, so a new field has to be placed here.
        let Self {
            name,
            mode: _,
            match_criteria,
            correlation,
            unban_hold_seconds,
            steps,
        } = self;
        *name == other.name
            && *match_criteria == other.match_criteria
            && *correlation == other.correlation
            && *unban_hold_seconds == other.unban_hold_seconds
            && *steps == other.steps
    }

    fn first_action(&self) -> &'static str {
        let Some(step) = self.steps.first() else {
            return "police";
        };
        let takes = |action| {
            step.action == Some(action) || step.rules.iter().any(|rule| rule.action == action)
        };
        if takes(PlaybookAction::Blackhole) {
            "blackhole"
        } else if takes(PlaybookAction::Discard) {
            "discard"
        } else {
            "police"
        }
    }

    /// Without a reported library port, such a step answers nothing and the
    /// event falls back to `udp_flood`.
    fn uses_event_ports(&self) -> bool {
        let first = self.steps.first();
        first.into_iter().flat_map(|step| &step.rules).any(|rule| {
            matches!(
                rule.match_criteria.src_ports,
                Some(SrcPortsSpec::FromEvent(_))
            )
        })
    }
}

impl PlaybookMatch {
    /// Whether one report may match both. Floors have no upper end and ports
    /// can always be present, so only the exact matchers keep two apart.
    fn may_overlap(&self, other: &Self) -> bool {
        let apart = |mine: &Option<String>, theirs: &Option<String>| {
            mine.is_some() && theirs.is_some() && mine != theirs
        };
        self.vector == other.vector
            && self.scope == other.scope
            && !apart(&self.source, &other.source)
            && !apart(&self.customer_id, &other.customer_id)
            && !apart(&self.service_id, &other.service_id)
    }
}

impl Playbooks {
    /// The playbooks that may act. Real selection, renewal and signal groups
    /// see only these.
    pub fn enforced(mut self) -> Self {
        self.playbooks.retain(|playbook| !playbook.is_observing());
        self
    }

    pub fn observing(&self) -> impl Iterator<Item = &Playbook> {
        self.playbooks.iter().filter(|book| book.is_observing())
    }

    /// The enforced playbook of this name. A signal group's stored name stops
    /// resolving while its playbook observes, as if it had been removed.
    pub fn enforced_named(&self, name: &str) -> Option<&Playbook> {
        self.playbooks
            .iter()
            .find(|book| book.name == name && !book.is_observing())
    }

    /// Keep only `observe`: absent and `enforce` mean the same, and files
    /// without `mode` stay readable by a version that predates it.
    pub(crate) fn normalize_modes(&mut self) {
        for book in &mut self.playbooks {
            book.mode = book.mode.filter(|mode| *mode == PlaybookMode::Observe);
        }
    }

    /// For API answers, which always name the mode.
    pub(crate) fn with_explicit_modes(mut self) -> Self {
        for book in &mut self.playbooks {
            book.mode.get_or_insert(PlaybookMode::Enforce);
        }
        self
    }

    /// While a playbook observes, a save must name every mode: a client that
    /// predates the field would otherwise enforce the observing policy, under
    /// its own name or another.
    pub(crate) fn missing_mode_errors(&self, running: &Self) -> Vec<String> {
        if running.observing().next().is_none() {
            return Vec::new();
        }
        let missing = self.playbooks.iter().enumerate();
        missing
            .filter(|(_, book)| book.mode.is_none())
            .map(|(i, _)| {
                format!(
                    "playbook[{i}]: mode is required, enforce or observe, while a playbook observes"
                )
            })
            .collect()
    }

    /// Whether a switch to observe in `new` is not alone. A second one, or a
    /// rename or edit of an enforced playbook next to a new or edited observing
    /// one, could hide where a playbook's reports go.
    pub(crate) fn mixes_a_switch(&self, new: &Self) -> bool {
        let known = |book: &Playbook| self.observing().any(|old| old.same_except_mode(book));
        if new.observing().all(known) {
            return false;
        }
        let switched = |book: &&Playbook| self.enforced_named(&book.name).is_some();
        let mut kept = new
            .playbooks
            .iter()
            .filter(|book| !book.is_observing() || switched(book));
        let mut running = self.playbooks.iter().filter(|book| !book.is_observing());
        new.observing().filter(switched).count() > 1
            || !running.all(|old| kept.next().is_some_and(|new| new.same_except_mode(old)))
            || kept.next().is_some()
    }

    /// Playbooks in both lists whose mode differs, with the new mode. Audit
    /// entries and switch reports both come from this list.
    pub(crate) fn mode_changes(&self, new: &Self) -> Vec<(String, PlaybookMode)> {
        let changed = |book: &Playbook| {
            let kept = new.playbooks.iter().find(|new| new.name == book.name)?;
            (kept.is_observing() != book.is_observing()).then(|| {
                let mode = kept.mode.unwrap_or(PlaybookMode::Enforce);
                (book.name.clone(), mode)
            })
        };
        self.playbooks.iter().filter_map(changed).collect()
    }

    /// What may happen to the reports of each playbook that `changes` moves to
    /// observe.
    pub(crate) fn observe_switches(
        &self,
        new: &Self,
        changes: &[(String, PlaybookMode)],
    ) -> Vec<ObserveSwitch> {
        let switched =
            |book: &Playbook| changes.contains(&(book.name.clone(), PlaybookMode::Observe));
        let books = self.playbooks.iter().enumerate();
        books
            .filter(|(_, book)| switched(book))
            .map(|(i, book)| takeover(book, &self.playbooks[..i], new))
            .collect()
    }

    /// One warning per observing playbook, naming what may answer its reports.
    pub fn observe_warnings(&self) -> Vec<String> {
        self.playbooks
            .iter()
            .enumerate()
            .filter(|(_, book)| book.is_observing())
            .map(|(i, book)| takeover(book, &self.playbooks[..i], self).warning())
            .collect()
    }
}

/// Enforced playbooks of `new` that may select a report `book` matches.
/// `ahead` came before it, so what those match never reached `book`.
fn takeover(book: &Playbook, ahead: &[Playbook], new: &Playbooks) -> ObserveSwitch {
    // The playbooks that may answer `wanted`, and whether one covers all of it.
    let walk = |wanted: &PlaybookMatch, ahead: &[Playbook]| {
        let mut found = Vec::new();
        for next in new.playbooks.iter().filter(|next| !next.is_observing()) {
            let had_priority = ahead.iter().any(|old| {
                !old.is_observing()
                    && old.name == next.name
                    && old.match_criteria == next.match_criteria
            });
            if had_priority || !next.match_criteria.may_overlap(wanted) {
                continue;
            }
            found.push(next);
            if next.match_criteria.covers(wanted) {
                return (found, true);
            }
        }
        (found, false)
    };
    let wanted = &book.match_criteria;
    let (mut found, mut covered) = walk(wanted, ahead);
    // An amplification report falls back to `udp_flood`, from the top of the
    // file, when no playbook matches it or when the first match needs library
    // ports it did not send (ADR 028). If `book` needed them too, the reports
    // without them fell back before.
    let needs_ports = |next: &&Playbook| next.uses_event_ports();
    if wanted.vector == AttackVector::UdpAmplification
        && (!covered || !book.uses_event_ports() && found.iter().any(needs_ports))
    {
        let flood = PlaybookMatch {
            vector: AttackVector::UdpFlood,
            ..wanted.clone()
        };
        let (floods, all) = walk(&flood, &[]);
        found.extend(floods);
        covered = all;
    }
    let takeover = |next: &Playbook| Takeover {
        playbook: next.name.clone(),
        action: next.first_action(),
    };
    ObserveSwitch {
        playbook: book.name.clone(),
        may_match_nothing: !covered,
        may_take_over: found.into_iter().map(takeover).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The switch report for the first playbook, `(names and actions, may match nothing)`.
    fn switch(entries: &[(&str, &str, &str)], switched: usize) -> (Vec<(String, String)>, bool) {
        let mut yaml = String::from("playbooks:\n");
        for (name, matcher, step) in entries {
            yaml += &format!(
                "  - {{name: {name}, match: {{{matcher}}}, steps: [{{{step}, ttl_seconds: 60}}]}}\n"
            );
        }
        let running = Playbooks::from_yaml(&yaml).unwrap();
        let mut new = running.clone();
        new.playbooks[switched].mode = Some(PlaybookMode::Observe);
        let changes = running.mode_changes(&new);
        let mut switches = running.observe_switches(&new, &changes);
        assert_eq!(switches.len(), 1);
        let found = switches.remove(0);
        let next = |next: Takeover| (next.playbook, next.action.to_string());
        let next = found.may_take_over.into_iter().map(next).collect();
        (next, found.may_match_nothing)
    }

    #[test]
    fn a_takeover_names_every_playbook_that_may_answer_and_no_other() {
        let police = "action: police, rate_bps: 1000000";
        let named = |names: &[(&str, &str)]| {
            let own = |(name, action): &(&str, &str)| (name.to_string(), action.to_string());
            names.iter().map(own).collect::<Vec<_>>()
        };
        // Another customer's playbook cannot answer. The catch-all covers the
        // rest, so nothing after it is named.
        let books = [
            ("mine", "vector: udp_flood, customer_id: a", police),
            (
                "theirs",
                "vector: udp_flood, customer_id: b",
                "action: discard",
            ),
            (
                "large",
                "vector: udp_flood, min_bps: 9",
                "action: blackhole",
            ),
            ("rest", "vector: udp_flood", "action: discard"),
        ];
        let expected = named(&[("large", "blackhole"), ("rest", "discard")]);
        assert_eq!(switch(&books, 0), (expected, false));
        // What came first and stays first already had those events.
        let books = [
            ("large", "vector: udp_flood, min_bps: 9", "action: discard"),
            ("rest", "vector: udp_flood", police),
        ];
        assert_eq!(switch(&books, 1), (named(&[]), true));
        // An amplification event that nothing answers is tried as `udp_flood`,
        // from the top of the file.
        let books = [
            ("flood", "vector: udp_flood", "action: discard"),
            ("amplified", "vector: udp_amplification", police),
        ];
        assert_eq!(switch(&books, 1), (named(&[("flood", "discard")]), false));
        // One playbook on the way needs library ports. An event without them
        // falls back past the catch-all below it.
        let mut books = vec![
            ("mine", "vector: udp_amplification, source: a", police),
            (
                "ports",
                "vector: udp_amplification, min_bps: 1000",
                "rules: [{match: {src_ports: from_event}, action: police, rate_bps: 1000000}]",
            ),
            ("rest", "vector: udp_amplification", police),
        ];
        let next = [("ports", "police"), ("rest", "police")];
        assert_eq!(switch(&books, 0), (named(&next), true));
        books.push(("flood", "vector: udp_flood", "action: discard"));
        let next = [next[0], next[1], ("flood", "discard")];
        assert_eq!(switch(&books, 0), (named(&next), false));
    }
}
