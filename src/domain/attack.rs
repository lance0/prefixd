//! Open attacks (ADR 045): a stored ban from a source that reports ends stays
//! open until its end. A listing alone is not permission to renew a rule.

use std::collections::HashSet;

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use sqlx::FromRow;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::config::OperationMode;
use crate::correlation::CorrelationConfig;
use crate::domain::{ActionType, EventOutcome, Mitigation};

/// No attack stays open longer: the limit of `timers.open_attack_max_age_seconds`.
/// So no search for open attacks reads older events.
pub const MAX_ATTACK_AGE: SignedDuration = SignedDuration::from_hours(24);

/// What ended an attack, stored once with the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttackEnd {
    /// The detector's unban or resolve.
    Unban,
    /// A person withdrew its last live rule.
    Withdrawal,
    /// A safelist entry covers the address.
    Safelist,
    /// `reports_end` was turned off for its source.
    Setting,
    /// It reached the longer of the two maximum ages without an end.
    MaxAge,
    /// The controller restarted in the other operation mode.
    Mode,
}

impl AttackEnd {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unban => "unban",
            Self::Withdrawal => "withdrawal",
            Self::Safelist => "safelist",
            Self::Setting => "setting",
            Self::MaxAge => "max_age",
            Self::Mode => "mode",
        }
    }
}

/// An end to store: the event, its cause and its time.
pub type AttackEnding = (Uuid, AttackEnd, Timestamp);

/// How much of an open attack has a live rule. This is what prefixd wants
/// installed, not what a router enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttackCoverage {
    /// Every rule of the attack is live and none was refused.
    All,
    /// At least one rule is live.
    Some,
    /// No rule is live.
    None,
    /// The answer to the ban is missing or `failed`, so its rules are not certain.
    Unknown,
}

impl AttackCoverage {
    pub const ALL: [Self; 4] = [Self::All, Self::Some, Self::None, Self::Unknown];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Some => "some",
            Self::None => "none",
            Self::Unknown => "unknown",
        }
    }
}

impl std::str::FromStr for AttackCoverage {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, ()> {
        Self::ALL
            .into_iter()
            .find(|coverage| coverage.as_str() == value)
            .ok_or(())
    }
}

/// Which attacks a read returns.
#[derive(Debug, Clone, Copy)]
pub enum AttackScope<'a> {
    /// Those without a stored end that were received after this time.
    OpenAfter(Timestamp),
    /// The same, of these sources only.
    OpenOf(Timestamp, &'a [String]),
    /// Those that these events opened, ended or not.
    Events(&'a [Uuid]),
}

/// A live rule linked to this ban, with the action of the stored rule.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct AttackRule {
    pub mitigation_id: Uuid,
    pub action_type: ActionType,
    pub expires_at: Timestamp,
}

// PostgreSQL returns an array of anonymous records, NULL for no live links.
#[derive(sqlx::Type)]
#[sqlx(transparent, no_pg_array)]
struct RuleLinks(Option<Vec<(Uuid, String, jiff_sqlx::Timestamp)>>);

impl TryFrom<RuleLinks> for Vec<AttackRule> {
    type Error = &'static str;

    fn try_from(links: RuleLinks) -> Result<Self, Self::Error> {
        links
            .0
            .unwrap_or_default()
            .into_iter()
            .map(|(mitigation_id, action, expires_at)| {
                Ok(AttackRule {
                    mitigation_id,
                    action_type: action.parse().map_err(|_| "invalid linked rule action")?,
                    expires_at: expires_at.to_jiff(),
                })
            })
            .collect()
    }
}

/// One stored attack and its rules, from one read.
#[derive(Debug, Clone, PartialEq, FromRow)]
pub struct AttackRow {
    pub event_id: Uuid,
    pub source: String,
    pub victim_ip: String,
    pub vector: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub ingested_at: Timestamp,
    #[sqlx(try_from = "Option<String>")]
    pub outcome: EventOutcome,
    pub outcome_reason: Option<String>,
    pub attack_mode: String,
    pub rules_refused: i32,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub ended_at: Option<Timestamp>,
    pub ended_by: Option<String>,
    /// Rules the ban created or extended.
    pub rules_linked: i64,
    /// Those that are active, before their deadline and without a pending
    /// withdrawal.
    pub rules_live: i64,
    /// The earliest deadline of a live one.
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub live_until: Option<Timestamp>,
    #[sqlx(try_from = "RuleLinks")]
    pub rules: Vec<AttackRule>,
}

impl AttackRow {
    /// Without a final answer, an attack is `unknown` once no ban can still be
    /// writing one. The caller knows that; this row does not.
    pub fn answered(&self) -> bool {
        !matches!(
            self.outcome,
            EventOutcome::NotRecorded | EventOutcome::Failed
        )
    }

    pub fn coverage(&self) -> AttackCoverage {
        if !self.answered() {
            return AttackCoverage::Unknown;
        }
        let holds = matches!(
            self.outcome,
            EventOutcome::Mitigated | EventOutcome::Extended | EventOutcome::DryRun
        );
        if !holds || self.rules_live == 0 {
            AttackCoverage::None
        } else if self.rules_live == self.rules_linked && self.rules_refused == 0 {
            AttackCoverage::All
        } else {
            AttackCoverage::Some
        }
    }

    /// Whether `attack.unprotected` covers this open attack. A missing playbook
    /// or corroboration and a safelisted address are decisions, and
    /// `event.not_owned` covers inventory.
    pub fn needs_attention(&self) -> bool {
        match self.coverage() {
            AttackCoverage::All => false,
            AttackCoverage::Some => self.rules_refused > 0,
            AttackCoverage::None => !matches!(
                self.outcome,
                EventOutcome::NoPlaybook
                    | EventOutcome::AwaitingCorroboration
                    | EventOutcome::NotOwned
                    | EventOutcome::Safelisted
            ),
            AttackCoverage::Unknown => true,
        }
    }
}

/// What decides, without a stored end, that an attack is over.
#[derive(Debug, Clone)]
pub struct AttackPolicy {
    pub mode: OperationMode,
    /// The longer of the two ages.
    pub max_age: SignedDuration,
    /// Sources with `reports_end: true`.
    pub sources: HashSet<String>,
}

impl AttackPolicy {
    pub fn new(settings: &crate::config::Settings, correlation: &CorrelationConfig) -> Self {
        Self {
            mode: settings.mode,
            max_age: Self::max_age(settings),
            sources: correlation
                .sources
                .keys()
                .filter(|name| correlation.reports_end(name))
                .cloned()
                .collect(),
        }
    }

    /// The longer of the two ages.
    pub fn max_age(settings: &crate::config::Settings) -> SignedDuration {
        let age = &settings.timers.open_attack_max_age_seconds;
        SignedDuration::from_secs(age.police.max(age.discard).into())
    }

    /// When `row` closes if no end arrives. A time that cannot be held is one that
    /// never comes.
    pub fn closes_at(&self, row: &AttackRow) -> Timestamp {
        let limit = row.ingested_at.checked_add(self.max_age);
        limit.unwrap_or(Timestamp::MAX)
    }

    /// The end that `row` reached but may not have stored yet. An attack whose
    /// source is off is ended even if nothing ever stores it.
    pub fn due_end(&self, row: &AttackRow, now: Timestamp) -> Option<AttackEnding> {
        let limit = self.closes_at(row);
        let (end, at) = if row.ended_at.is_some() {
            return None;
        } else if limit <= now {
            // First: this end keeps its time however late it is read.
            (AttackEnd::MaxAge, limit)
        } else if row.attack_mode != self.mode.as_str() {
            (AttackEnd::Mode, now)
        } else if !self.sources.contains(&row.source) {
            (AttackEnd::Setting, now)
        } else {
            return None;
        };
        Some((row.event_id, end, at))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttackState {
    Open,
    Ended,
    /// The answer to the ban is missing or `failed`.
    Unknown,
}

/// The attack a ban event opened, computed when it is read.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AttackView<R = AttackRule> {
    pub state: AttackState,
    /// Absent once the attack ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<AttackCoverage>,
    /// Rules refused when the ban was answered.
    pub rules_refused: i32,
    /// Rules of this ban that are active, before their deadline and without a
    /// pending withdrawal.
    pub rules_live: i64,
    /// The earliest deadline of those rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_expires_at: Option<Timestamp>,
    /// First 20 live rules by deadline, then mitigation ID. `rules_live` counts all.
    pub rules: Vec<R>,
    /// When the attack closes if no end arrives.
    pub closes_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<Timestamp>,
    /// `unban`, `withdrawal`, `safelist`, `setting`, `max_age` or `mode`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<AttackEnd>)]
    pub ended_by: Option<String>,
}

impl AttackView {
    /// `None` for a ban without a final answer that no read under the lifecycle
    /// lock has seen: it can still be running.
    pub fn new(
        row: AttackRow,
        policy: &AttackPolicy,
        unanswered: &HashSet<Uuid>,
        now: Timestamp,
    ) -> Option<Self> {
        let (ended_at, ended_by) = match policy.due_end(&row, now) {
            Some((_, end, at)) => (Some(at), Some(end.as_str().to_string())),
            None => (row.ended_at, row.ended_by.clone()),
        };
        let coverage = row.coverage();
        let state = if ended_at.is_some() {
            AttackState::Ended
        } else if coverage != AttackCoverage::Unknown {
            AttackState::Open
        } else if unanswered.contains(&row.event_id) {
            AttackState::Unknown
        } else {
            return None;
        };
        let closes_at = policy.closes_at(&row);
        let mut rules = row.rules;
        rules.truncate(20);
        Some(Self {
            state,
            coverage: ended_at.is_none().then_some(coverage),
            rules_refused: row.rules_refused,
            rules_live: row.rules_live,
            rule_expires_at: row.live_until,
            closes_at,
            rules,
            ended_at,
            ended_by,
        })
    }
}

/// An open attack's rule that ended, for the review before a resume.
#[derive(Debug, Clone)]
pub struct LostRule {
    pub event_id: Uuid,
    pub source: String,
    pub vector: String,
    pub opened_at: Timestamp,
    pub rule_ended_at: Timestamp,
    pub rule: Mitigation,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(outcome: EventOutcome, linked: i64, live: i64, refused: i32) -> AttackRow {
        AttackRow {
            event_id: Uuid::new_v4(),
            source: "fastnetmon".into(),
            victim_ip: "203.0.113.10".into(),
            vector: "udp_flood".into(),
            ingested_at: jiff::Timestamp::from_second(1_000_000).unwrap(),
            outcome,
            outcome_reason: None,
            attack_mode: "enforced".into(),
            rules_refused: refused,
            ended_at: None,
            ended_by: None,
            rules_linked: linked,
            rules_live: live,
            live_until: None,
            rules: Vec::new(),
        }
    }

    #[test]
    fn coverage_counts_only_live_rules_of_an_answer_that_holds_them() {
        use AttackCoverage::*;
        for (outcome, linked, live, refused, coverage, attention) in [
            (EventOutcome::Mitigated, 1, 1, 0, All, false),
            (EventOutcome::Extended, 2, 2, 0, All, false),
            (EventOutcome::DryRun, 1, 1, 0, All, false),
            (EventOutcome::Mitigated, 1, 1, 1, Some, true),
            (EventOutcome::Mitigated, 2, 1, 0, Some, false),
            (EventOutcome::Mitigated, 1, 0, 0, None, true),
            (EventOutcome::GuardrailRejected, 0, 0, 1, None, true),
            (EventOutcome::Conflict, 0, 0, 1, None, true),
            // A rule that the attack does not hold is no coverage.
            (EventOutcome::Conflict, 1, 1, 1, None, true),
            (EventOutcome::NotOwned, 0, 0, 0, None, false),
            (EventOutcome::NoPlaybook, 0, 0, 0, None, false),
            (EventOutcome::AwaitingCorroboration, 0, 0, 0, None, false),
            (EventOutcome::Safelisted, 0, 0, 1, None, false),
            (EventOutcome::Failed, 1, 1, 0, Unknown, true),
            (EventOutcome::NotRecorded, 0, 0, 0, Unknown, true),
        ] {
            let row = row(outcome, linked, live, refused);
            assert_eq!(row.coverage(), coverage, "{outcome:?}");
            assert_eq!(row.needs_attention(), attention, "{outcome:?}");
        }
    }

    #[test]
    fn an_attack_at_the_last_possible_time_stays_open() {
        let policy = AttackPolicy {
            mode: OperationMode::Enforced,
            max_age: SignedDuration::from_hours(1),
            sources: ["fastnetmon".to_string()].into(),
        };
        let mut last = row(EventOutcome::Mitigated, 1, 1, 0);
        last.ingested_at = "9999-12-30T21:59:59Z".parse().unwrap();
        let now = last.ingested_at;
        assert_eq!(policy.due_end(&last, now), None);
        let view = AttackView::new(last, &policy, &HashSet::new(), now).unwrap();
        assert_eq!(view.state, AttackState::Open);
        assert_eq!(view.closes_at, Timestamp::MAX);
    }

    #[test]
    fn an_attack_ends_by_mode_setting_and_age_and_never_twice() {
        let policy = AttackPolicy {
            mode: OperationMode::Enforced,
            max_age: SignedDuration::from_hours(6),
            sources: ["fastnetmon".to_string()].into(),
        };
        let open = row(EventOutcome::Mitigated, 1, 1, 0);
        let limit = open.ingested_at + policy.max_age;
        let before = limit - SignedDuration::from_secs(1);
        assert_eq!(policy.due_end(&open, before), None);
        assert_eq!(
            policy.due_end(&open, limit),
            Some((open.event_id, AttackEnd::MaxAge, limit))
        );
        let off = AttackPolicy {
            sources: HashSet::new(),
            ..policy.clone()
        };
        assert_eq!(
            off.due_end(&open, before),
            Some((open.event_id, AttackEnd::Setting, before))
        );
        let dry = AttackPolicy {
            mode: OperationMode::DryRun,
            ..policy.clone()
        };
        assert_eq!(
            dry.due_end(&open, before),
            Some((open.event_id, AttackEnd::Mode, before))
        );
        // The age comes first: its time does not depend on when it is noticed.
        let late = limit + SignedDuration::from_hours(1);
        assert_eq!(
            dry.due_end(&open, late),
            Some((open.event_id, AttackEnd::MaxAge, limit))
        );
        let ended = AttackRow {
            ended_at: Some(before),
            ended_by: Some("unban".into()),
            ..open
        };
        assert_eq!(off.due_end(&ended, limit), None);
        let view = AttackView::new(ended, &off, &HashSet::new(), limit).unwrap();
        assert_eq!(view.state, AttackState::Ended);
        assert_eq!(view.ended_by.as_deref(), Some("unban"));
        assert_eq!(view.coverage, None);
    }

    #[test]
    fn a_ban_without_an_answer_is_unknown_only_after_a_locked_read_saw_it() {
        let policy = AttackPolicy {
            mode: OperationMode::Enforced,
            max_age: SignedDuration::from_hours(6),
            sources: ["fastnetmon".to_string()].into(),
        };
        let running = row(EventOutcome::NotRecorded, 0, 0, 0);
        let now = running.ingested_at;
        assert!(AttackView::new(running.clone(), &policy, &HashSet::new(), now).is_none());
        let seen = HashSet::from([running.event_id]);
        let view = AttackView::new(running, &policy, &seen, now).unwrap();
        assert_eq!(view.state, AttackState::Unknown);
        assert_eq!(view.coverage, Some(AttackCoverage::Unknown));
    }

    #[test]
    fn every_end_has_its_stored_name() {
        use AttackEnd::*;
        for end in [Unban, Withdrawal, Safelist, Setting, MaxAge, Mode] {
            assert_eq!(serde_json::to_value(end).unwrap(), end.as_str());
        }
    }
}
