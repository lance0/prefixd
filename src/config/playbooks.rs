use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

use crate::bgp::FlowSpecMatchSupport;
use crate::config::{GuardrailsConfig, Inventory, MAX_OBSERVING, PlaybookMode};
use crate::correlation::CorrelationConfig;
use crate::domain::{
    ActionType, AttackVector, FlowSpecAction, FlowSpecNlri, FragmentMatch, MatchCriteria,
    MatchedConstraints, MatchedFloor, PacketLengthRange, canonical_ports,
};

/// 2^53 - 1, the largest integer the dashboard's JSON numbers carry exactly. A
/// larger floor would be rounded by an unrelated save from the editor.
const MAX_FLOOR: u64 = (1 << 53) - 1;

/// Unknown keys fail closed at every level: an ignored match key would widen a
/// playbook, and an ignored step or override key would change its response.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Playbooks {
    pub playbooks: Vec<Playbook>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Playbook {
    pub name: String,
    /// An `observe` playbook never acts on a report. prefixd records what it
    /// would have done. Absent means `enforce`; answers always name it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub mode: Option<PlaybookMode>,
    #[serde(rename = "match")]
    pub match_criteria: PlaybookMatch,
    /// Per-playbook correlation override. When present, overrides global
    /// correlation `min_sources` and `confidence_threshold` for events
    /// matching this playbook.
    #[serde(default)]
    pub correlation: Option<crate::correlation::PlaybookCorrelationOverride>,
    /// Detector-unban hold for this playbook (ADR 036); overrides
    /// `timers.unban_hold_seconds`, including `0` to turn the hold off.
    #[serde(default)]
    pub unban_hold_seconds: Option<u32>,
    pub steps: Vec<PlaybookStep>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum EventScope {
    #[default]
    Host,
    Prefix,
}

impl EventScope {
    /// A canonical destination's host/prefix shape, without re-parsing the
    /// policy decision later. Invalid values are rejected before this point.
    pub fn for_destination(destination: &ipnet::IpNet) -> Self {
        if destination.prefix_len() == destination.max_prefix_len() {
            Self::Host
        } else {
            Self::Prefix
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlaybookMatch {
    pub vector: AttackVector,
    #[serde(default)]
    pub require_top_ports: bool,
    /// Host playbooks keep their existing behavior. A prefix event can only
    /// select a `prefix` playbook.
    #[serde(default)]
    pub scope: EventScope,
    /// Exact detector source, as the ingest credential authorized it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub source: Option<String>,
    /// Exact inventory customer. Detector labels never satisfy it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub customer_id: Option<String>,
    /// Exact inventory service. Detector labels never satisfy it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub service_id: Option<String>,
    /// Inclusive floor on the event's `pps`; an event without one never matches.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub min_pps: Option<u64>,
    /// Inclusive floor on the event's `bps`; an event without one never matches.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub min_bps: Option<u64>,
}

/// A written matcher needs a value: an empty `source:` read as "not set" would
/// widen the playbook to every detector.
pub(crate) fn present<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// What one event offers the playbook matchers. Customer and service come from
/// the inventory, `source` from the ingest grant.
#[derive(Debug, Clone, Copy)]
pub struct PlaybookQuery<'a> {
    pub vector: AttackVector,
    pub scope: EventScope,
    pub has_ports: bool,
    pub source: &'a str,
    pub customer_id: Option<&'a str>,
    pub service_id: Option<&'a str>,
    pub pps: Option<i64>,
    pub bps: Option<i64>,
}

impl PlaybookMatch {
    /// Every host event of one vector.
    pub fn new(vector: AttackVector) -> Self {
        Self {
            vector,
            require_top_ports: false,
            scope: EventScope::default(),
            source: None,
            customer_id: None,
            service_id: None,
            min_pps: None,
            min_bps: None,
        }
    }

    /// Every supplied field must match.
    fn matches(&self, event: &PlaybookQuery<'_>) -> bool {
        self.first_failure(event).is_none()
    }

    pub(crate) fn first_failure(&self, event: &PlaybookQuery<'_>) -> Option<&'static str> {
        let equal =
            |wanted: &Option<String>, actual| wanted.is_none() || wanted.as_deref() == actual;
        // A missing value never satisfies a floor, not even a floor of 0.
        let failure = |floor: Option<u64>, actual: Option<i64>, missing, below| {
            let floor = floor?;
            match actual {
                None => Some(missing),
                Some(n) if u64::try_from(n).is_ok_and(|n| n >= floor) => None,
                Some(_) => Some(below),
            }
        };
        Some(if self.vector != event.vector {
            "vector"
        } else if self.scope != event.scope {
            "scope"
        } else if self.require_top_ports && !event.has_ports {
            "require_top_ports"
        } else if !equal(&self.source, Some(event.source)) {
            "source"
        } else if !equal(&self.customer_id, event.customer_id) {
            "customer_id"
        } else if !equal(&self.service_id, event.service_id) {
            "service_id"
        } else {
            return failure(self.min_pps, event.pps, "missing_pps", "min_pps")
                .or_else(|| failure(self.min_bps, event.bps, "missing_bps", "min_bps"));
        })
    }

    /// Whether every event `later` matches also matches `self`, so an entry
    /// after `self` could never be selected.
    pub(super) fn covers(&self, later: &Self) -> bool {
        let equal = |mine: &Option<String>, theirs| mine.is_none() || mine == theirs;
        let floor = |mine: Option<u64>, theirs: Option<u64>| {
            mine.is_none_or(|mine| theirs.is_some_and(|theirs| mine <= theirs))
        };
        self.vector == later.vector
            && self.scope == later.scope
            && (!self.require_top_ports || later.require_top_ports)
            && equal(&self.source, &later.source)
            && equal(&self.customer_id, &later.customer_id)
            && equal(&self.service_id, &later.service_id)
            && floor(self.min_pps, later.min_pps)
            && floor(self.min_bps, later.min_bps)
    }

    /// The source, inventory and size matchers of a selected playbook with the
    /// measured values, for the recorded decision. `None` when it has none.
    pub fn constraints(&self, pps: Option<i64>, bps: Option<i64>) -> Option<MatchedConstraints> {
        let floor = |minimum: Option<u64>, actual: Option<i64>| {
            Some(MatchedFloor {
                minimum: minimum?,
                actual: actual?,
            })
        };
        let matched = MatchedConstraints {
            source: self.source.clone(),
            customer_id: self.customer_id.clone(),
            service_id: self.service_id.clone(),
            pps: floor(self.min_pps, pps),
            bps: floor(self.min_bps, bps),
        };
        (matched != MatchedConstraints::default()).then_some(matched)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlaybookStep {
    /// The single rule's action. Absent when the step carries `rules`, so a
    /// binary that predates `rules` refuses the step instead of widening it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<PlaybookAction>,
    #[serde(default)]
    pub rate_bps: Option<u64>,
    pub ttl_seconds: u32,
    /// Narrowed rules, each admitted as its own mitigation (ADR 028). Valid
    /// only in `udp_amplification` playbooks; the step's TTL applies to each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<PlaybookRule>,
    #[serde(default)]
    pub require_confidence_at_least: Option<f64>,
    #[serde(default)]
    pub require_persistence_seconds: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PlaybookAction {
    Police,
    Discard,
    /// RTBH host route (ADR 027): the victim's /32 or /128 only, with no rate.
    Blackhole,
}

/// The actions a rule of a multi-rule step may take. Blackhole is a step of
/// its own.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
pub(crate) enum PlaybookRuleAction {
    Police,
    Discard,
}

impl PlaybookRuleAction {
    fn from_action(action: PlaybookAction) -> Option<Self> {
        match action {
            PlaybookAction::Police => Some(Self::Police),
            PlaybookAction::Discard => Some(Self::Discard),
            PlaybookAction::Blackhole => None,
        }
    }
}

impl PlaybookAction {
    fn flowspec(self, rate_bps: Option<u64>) -> FlowSpecAction {
        FlowSpecAction {
            dscp: None,
            action_type: match self {
                Self::Police => ActionType::Police,
                Self::Discard => ActionType::Discard,
                Self::Blackhole => ActionType::Blackhole,
            },
            rate_bps,
        }
    }
}

/// One rule of a multi-rule step. Unknown keys fail closed: ignoring a match
/// key would widen the rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlaybookRule {
    #[serde(rename = "match")]
    pub match_criteria: PlaybookRuleMatch,
    #[schema(value_type = PlaybookRuleAction)]
    pub action: PlaybookAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u64>,
}

/// Narrowing components of a rule. Every rule matches UDP to the victim host.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlaybookRuleMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ports: Option<SrcPortsSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment: Option<FragmentMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_length: Option<PacketLengthRange>,
}

/// `from_event`, or a static list the operator wrote (not limited to the library).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(untagged)]
pub enum SrcPortsSpec {
    FromEvent(FromEvent),
    Static(Vec<u16>),
}

/// The event's source ports intersected with the reflector-port library.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FromEvent {
    FromEvent,
}

impl PlaybookStep {
    /// The single-rule action; `None` for a `rules` step.
    pub fn flowspec_action(&self) -> Option<FlowSpecAction> {
        self.action.map(|action| action.flowspec(self.rate_bps))
    }

    /// Settings-independent checks, run at load, save and validation.
    fn check(&self, vector: AttackVector) -> std::result::Result<(), String> {
        match (self.flowspec_action(), self.rules.as_slice()) {
            // A blackhole drops all traffic to the victim, so it never combines
            // with the narrowed source-port rules of an amplification playbook.
            (Some(action), []) if action.action_type == ActionType::Blackhole => {
                if vector == AttackVector::UdpAmplification {
                    return Err(
                        "a blackhole step is not valid in udp_amplification playbooks".into(),
                    );
                }
                match self.rate_bps {
                    Some(_) => Err("a blackhole step takes no rate_bps".into()),
                    None => Ok(()),
                }
            }
            (Some(action), []) => action
                .traffic_rate_bytes_per_second()
                .map(|_| ())
                .map_err(|error| error.to_string()),
            (None, []) => Err("a step needs an action or rules".into()),
            (Some(_), _) => Err("a step has an action or rules, not both".into()),
            (None, rules) => {
                if vector != AttackVector::UdpAmplification {
                    return Err("rules are valid only in udp_amplification playbooks".into());
                }
                if self.rate_bps.is_some() {
                    return Err("rate_bps belongs on each rule of a rules step".into());
                }
                for (k, rule) in rules.iter().enumerate() {
                    rule.check()
                        .map_err(|error| format!("rule[{k}]: {error}"))?;
                }
                Ok(())
            }
        }
    }
}

impl PlaybookRule {
    pub fn flowspec_action(&self) -> FlowSpecAction {
        self.action.flowspec(self.rate_bps)
    }

    /// The rule for one victim host and one source-port set: UDP plus the
    /// rule's narrowing components, with no destination ports.
    pub fn match_for(&self, dst_prefix: String, src_ports: Vec<u16>) -> MatchCriteria {
        MatchCriteria {
            dst_prefix,
            protocol: Some(17),
            src_ports,
            fragment: self.match_criteria.fragment,
            packet_length: self.match_criteria.packet_length,
            ..Default::default()
        }
    }

    /// One representative rule per family; `from_event` stands in as one port.
    fn samples(&self) -> [MatchCriteria; 2] {
        let ports = match &self.match_criteria.src_ports {
            None => Vec::new(),
            Some(SrcPortsSpec::FromEvent(_)) => vec![0],
            Some(SrcPortsSpec::Static(ports)) => canonical_ports(ports),
        };
        [
            self.match_for("192.0.2.1/32".into(), ports.clone()),
            self.match_for("2001:db8::1/128".into(), ports),
        ]
    }

    fn check(&self) -> std::result::Result<(), String> {
        if PlaybookRuleAction::from_action(self.action).is_none() {
            return Err("a rule cannot blackhole; a blackhole is a step of its own".into());
        }
        self.flowspec_action()
            .traffic_rate_bytes_per_second()
            .map_err(|error| error.to_string())?;
        let narrowing = &self.match_criteria;
        if narrowing.src_ports == Some(SrcPortsSpec::Static(Vec::new())) {
            return Err("src_ports must not be empty".into());
        }
        if narrowing.src_ports.is_none()
            && narrowing.fragment.is_none()
            && narrowing.packet_length.is_none()
        {
            return Err("a rule needs src_ports, fragment or packet_length".into());
        }
        for sample in self.samples() {
            FlowSpecNlri::from(&sample)
                .validate()
                .map_err(|error| format!("{} ({})", error, sample.dst_prefix))?;
        }
        Ok(())
    }
}

/// Every playbook check against one set of settings and speaker capabilities.
/// Callers label the set they used: startup-fatal refusals, FlowSpec TTL
/// conflicts that startup only warns about but admission refuses, and issues
/// that only warn at startup.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PlaybookLimits {
    /// Refused at startup: match settings, VPN scope, blackhole gate and holds.
    pub refused: Vec<String>,
    /// Enforced FlowSpec TTL conflicts with admission limits.
    pub ttl: Vec<String>,
    /// Observing TTL conflicts and inherited unban holds; warnings at startup.
    pub warnings: Vec<String>,
}

impl PlaybookLimits {
    fn checks(&self) -> PlaybookChecks {
        PlaybookChecks {
            errors: self.running_errors().collect(),
            warnings: self.running_warnings().collect(),
            next_start_warnings: Vec::new(),
        }
    }

    fn compare_next(&self, checks: &mut PlaybookChecks, next: &Self, current: &Self) {
        for issue in &next.refused {
            if self.reports(issue) {
                continue;
            }
            let message = next_start_limit_message(issue);
            if current.reports(issue) {
                checks.next_start_warnings.push(message.clone());
                checks.warnings.push(message);
            } else {
                checks.errors.push(message);
            }
        }
        for issue in next.ttl.iter().chain(&next.warnings) {
            if !self.reports(issue) {
                let warning = next_start_limit_message(issue);
                checks.next_start_warnings.push(warning.clone());
                checks.warnings.push(warning);
            }
        }
    }

    /// Refusals for a check against the running limits.
    fn running_errors(&self) -> impl Iterator<Item = String> + '_ {
        self.refused
            .iter()
            .chain(&self.ttl)
            .map(String::as_str)
            .map(running_limit_message)
    }

    /// Warnings for a check against the running limits.
    fn running_warnings(&self) -> impl Iterator<Item = String> + '_ {
        self.warnings
            .iter()
            .map(String::as_str)
            .map(running_limit_message)
    }

    /// Whether this set already reports the same issue. Issues compare by
    /// playbook name and check, without list positions, so moving or deleting
    /// another playbook, step or rule does not make an existing issue new.
    /// The check text holds the limit, so equal keys mean the same issue and limit.
    fn reports(&self, issue: &str) -> bool {
        let key = issue_key(issue);
        self.refused
            .iter()
            .chain(&self.ttl)
            .chain(&self.warnings)
            .any(|seen| issue_key(seen) == key)
    }
}

/// Errors and warnings for a save, check, preview or reload: the running
/// limits and, when available, the limits in `prefixd.yaml` for the next start.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PlaybookChecks {
    /// Running refusals and next-start refusals not already reported for the
    /// running limits.
    pub errors: Vec<String>,
    /// Running warnings, next-start warnings not already reported for the
    /// running limits, and [`Playbooks::unknown_drop_warnings`].
    pub warnings: Vec<String>,
    /// The next-start warnings in `warnings`, for logging after a reload.
    pub next_start_warnings: Vec<String>,
}

fn running_limit_message(error: &str) -> String {
    format!("{error} (running limit; a change in prefixd.yaml needs a restart)")
}

fn next_start_limit_message(error: &str) -> String {
    format!("after the next restart (prefixd.yaml): {error}")
}

/// An issue's comparison key: its text without list positions such as
/// `playbook[1]`, `step[0]` or `rule[2]`, which change when a neighbor goes.
fn issue_key(issue: &str) -> String {
    let mut parts = issue.split('[');
    let mut key = parts.next().unwrap_or_default().to_string();
    for part in parts {
        key.push('[');
        let digits = part.bytes().take_while(u8::is_ascii_digit).count();
        let is_position = digits > 0 && part[digits..].starts_with(']');
        key.push_str(if is_position { &part[digits..] } else { part });
    }
    key
}

impl Playbooks {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::from_yaml(&std::fs::read_to_string(path)?)
    }

    /// [`Playbooks::load`] for an already-read document, so validation can run
    /// without a file, as `--check` does.
    pub fn from_yaml(content: &str) -> Result<Self> {
        let mut playbooks: Playbooks = crate::config::parse_yaml(content)?;
        playbooks.normalize_modes();
        playbooks.ensure_valid()?;
        Ok(playbooks)
    }

    /// [`Playbooks::validate`] as one error, for startup, reload, `--check`
    /// and save, so each refuses what `PUT /v1/config/playbooks` refuses.
    fn ensure_valid(&self) -> Result<()> {
        let errors = self.validate();
        anyhow::ensure!(errors.is_empty(), "{}", errors.join("; "));
        Ok(())
    }

    /// Fatal even at startup. FlowSpec TTL conflicts are separate so an upgrade
    /// can still start and serve the unaffected playbooks.
    pub fn check_settings(
        &self,
        settings: &crate::config::Settings,
        speaker: crate::bgp::SpeakerCapabilities,
    ) -> Vec<String> {
        let mut errors = self.check_match_settings(&settings.guardrails, speaker.flowspec_match);
        if !settings.bgp.default_scope.is_global()
            && self
                .playbooks
                .iter()
                .flat_map(|book| &book.steps)
                .any(|step| {
                    step.action == Some(PlaybookAction::Blackhole)
                        || step
                            .rules
                            .iter()
                            .any(|rule| rule.action == PlaybookAction::Blackhole)
                })
        {
            errors.push("blackhole playbooks cannot use a VPN automatic default scope".into());
        }

        errors.extend(
            crate::guardrails::blackhole_playbook_errors(settings, speaker.blackhole_lease, self)
                .into_iter()
                .map(|message| crate::error::PrefixdError::Config(message).to_string()),
        );
        errors.extend(self.unban_hold_errors(settings));
        errors
    }

    /// The one place every playbook limit check is collected: settings- and
    /// speaker-dependent refusals, admission TTL conflicts, and startup-only
    /// warnings. Startup, `--check`, reload and the dashboard save and check
    /// all use this instead of calling the pieces separately.
    pub fn check_limits(
        &self,
        settings: &crate::config::Settings,
        speaker: crate::bgp::SpeakerCapabilities,
    ) -> PlaybookLimits {
        let mut ttl = Vec::new();
        let mut warnings = Vec::new();
        for (observing, issue) in self.ttl_issues(settings) {
            if observing {
                warnings.push(issue);
            } else {
                ttl.push(issue);
            }
        }
        warnings.extend(self.unban_hold_warnings(settings));
        PlaybookLimits {
            refused: self.check_settings(settings, speaker),
            ttl,
            warnings,
        }
    }

    /// Checks against the running limits and, when given, the limits in
    /// `prefixd.yaml` for the next start, labelled for callers. A next-start
    /// issue the running limits already report is not repeated: issues compare
    /// by playbook name and check rather than list position, and the text
    /// holds the limit.
    pub fn check_limits_for(
        &self,
        running_books: &Playbooks,
        running_settings: &crate::config::Settings,
        next: Option<&crate::config::Settings>,
        speaker: crate::bgp::SpeakerCapabilities,
    ) -> PlaybookChecks {
        let running = self.check_limits(running_settings, speaker);
        let mut checks = running.checks();
        checks.warnings.extend(self.unknown_drop_warnings());
        let Some(next) = next else {
            return checks;
        };
        let next_speaker = {
            let configured = crate::config::configured_capabilities(next);
            if next.bgp.mode == running_settings.bgp.mode {
                speaker.stricter(configured)
            } else {
                configured
            }
        };
        let next_limits = self.check_limits(next, next_speaker);
        let running_under_next = running_books.check_limits(next, next_speaker);
        running.compare_next(&mut checks, &next_limits, &running_under_next);
        checks
    }

    /// Source policy is live configuration, unlike the timers in prefixd.yaml.
    /// Compare the proposed pair with the currently published pair on both limits.
    pub(crate) fn check_attack_ages(
        &self,
        sources: &CorrelationConfig,
        current: (&Playbooks, &CorrelationConfig),
        running: &crate::config::Settings,
        next: Option<&crate::config::Settings>,
    ) -> PlaybookChecks {
        let limits = self.attack_limits(sources, running);
        let mut checks = limits.checks();
        if let Some(next) = next {
            let proposed = self.attack_limits(sources, next);
            if !proposed.refused.is_empty() {
                limits.compare_next(
                    &mut checks,
                    &proposed,
                    &current.0.attack_limits(current.1, next),
                );
            }
        }
        checks
    }

    pub(super) fn attack_limits(
        &self,
        sources: &CorrelationConfig,
        settings: &crate::config::Settings,
    ) -> PlaybookLimits {
        let mut limits = PlaybookLimits::default();
        if !sources
            .sources
            .values()
            .any(|s| s.reports_end == Some(true))
        {
            return limits;
        }
        let ages = settings.timers.open_attack_max_age_seconds;
        for book in &self.playbooks {
            let Some(step) = self.get_initial_step(book) else {
                continue;
            };
            if book.is_observing() || step.ttl_seconds <= ages.police.min(ages.discard) {
                continue;
            }
            // A missing intersection sends the entire step to udp_flood,
            // including its static siblings. None selects the built-in library.
            if settings
                .amplification
                .reflector_ports
                .as_ref()
                .is_some_and(Vec::is_empty)
                && step.rules.iter().any(|rule| {
                    matches!(
                        rule.match_criteria.src_ports,
                        Some(SrcPortsSpec::FromEvent(_))
                    )
                })
            {
                continue;
            }
            let matcher = &book.match_criteria;
            // The least event satisfying this matcher for a given source also
            // satisfies every earlier matcher that could hide it completely.
            // Leave inventory unconstrained: customers and services can change.
            let reachable = |source: &str| {
                if matcher.scope == EventScope::Prefix
                    && crate::guardrails::check_detector_prefix(&settings.guardrails, source)
                        .is_err()
                {
                    return false;
                }
                let query = PlaybookQuery {
                    source,
                    vector: matcher.vector,
                    scope: matcher.scope,
                    has_ports: matcher.require_top_ports,
                    customer_id: matcher.customer_id.as_deref(),
                    service_id: matcher.service_id.as_deref(),
                    pps: matcher.min_pps.and_then(|n| n.try_into().ok()),
                    bps: matcher.min_bps.and_then(|n| n.try_into().ok()),
                };
                self.find_playbook(&query)
                    .is_some_and(|selected| std::ptr::eq(selected, book))
            };
            let tracked = match matcher.source.as_deref() {
                Some(source) => sources.reports_end(source) && reachable(source),
                None => sources
                    .sources
                    .iter()
                    .any(|(name, config)| config.reports_end == Some(true) && reachable(name)),
            };
            if !tracked {
                continue;
            }
            for (action, name, max) in [
                (PlaybookAction::Police, "police", ages.police),
                (PlaybookAction::Discard, "discard", ages.discard),
            ] {
                if step.ttl_seconds > max
                    && (step.action == Some(action)
                        || step.rules.iter().any(|rule| rule.action == action))
                {
                    limits.refused.push(format!(
                        "playbook {:?} (enforce) step[0]: ttl_seconds {} exceeds timers.open_attack_max_age_seconds.{name} {max} for a source with reports_end; lower ttl_seconds to at most {max}",
                        book.name, step.ttl_seconds
                    ));
                }
            }
        }
        limits
    }

    /// Checks the step admission selects; later steps never run. Each narrowed
    /// rule inherits its step's TTL, so the step is reported once.
    pub(crate) fn ttl_issues(&self, settings: &crate::config::Settings) -> Vec<(bool, String)> {
        use crate::guardrails::{TtlBounds, validate_total_lifetime};
        let config = &settings.guardrails;
        let bounds = TtlBounds::from_timers(&settings.timers);
        let mut issues = Vec::new();
        for book in &self.playbooks {
            let observing = book.is_observing();
            let mode = if observing { "observe" } else { "enforce" };
            let Some(step) = self.get_initial_step(book) else {
                continue;
            };
            if step.action == Some(PlaybookAction::Blackhole) {
                continue;
            }
            let ttl = step.ttl_seconds;
            let mut report = |reason: String| {
                issues.push((
                    observing,
                    format!(
                        "playbook {:?} ({mode}) step[0]: ttl_seconds {ttl} {reason}",
                        book.name
                    ),
                ));
            };
            if let Err(crate::error::PrefixdError::GuardrailViolation(
                crate::error::GuardrailError::TtlOutOfBounds { min, max, .. },
            )) = bounds.validate(ttl)
            {
                if ttl < min {
                    report(format!("is below timers.min_ttl_seconds {min}"));
                }
                if ttl > max {
                    report(format!("exceeds timers.max_ttl_seconds {max}"));
                }
            }
            if let Some(cap) = config.max_lifetime_seconds
                && validate_total_lifetime(jiff::SignedDuration::from_secs(ttl.into()), Some(cap))
                    .is_err()
            {
                report(format!("exceeds guardrails.max_lifetime_seconds {cap}"));
            }
        }
        issues
    }

    /// A playbook override must fit the only step that runs, and a blackhole
    /// step also the blackhole TTL cap (ADR 036 §7). The inherited global value
    /// is not refused; [`Playbooks::unban_hold_warnings`] reports it.
    pub fn unban_hold_errors(&self, settings: &crate::config::Settings) -> Vec<String> {
        let mut errors = Vec::new();
        for playbook in &self.playbooks {
            let Some(hold) = playbook.unban_hold_seconds else {
                continue;
            };
            let Some(first) = playbook.steps.first() else {
                continue;
            };
            if hold > first.ttl_seconds {
                errors.push(format!(
                    "playbook {:?}: unban_hold_seconds {} exceeds the first step ttl_seconds {}",
                    playbook.name, hold, first.ttl_seconds
                ));
            }
            if first.action == Some(PlaybookAction::Blackhole)
                && hold > settings.blackhole.max_ttl_seconds
            {
                errors.push(format!(
                    "playbook {:?}: unban_hold_seconds {} exceeds blackhole.max_ttl_seconds {}",
                    playbook.name, hold, settings.blackhole.max_ttl_seconds
                ));
            }
        }
        errors
    }

    /// An inherited global hold above a playbook's first-step TTL is not
    /// refused: the hold never outlasts the current expiry. Name each such playbook.
    pub fn unban_hold_warnings(&self, settings: &crate::config::Settings) -> Vec<String> {
        let global = settings.timers.unban_hold_seconds;
        self.playbooks
            .iter()
            .filter(|playbook| playbook.unban_hold_seconds.is_none())
            .filter(|playbook| {
                playbook
                    .steps
                    .first()
                    .is_some_and(|first| global > first.ttl_seconds)
            })
            .map(|playbook| {
                format!(
                    "playbook {:?} inherits unban_hold_seconds {} above its first step ttl_seconds {}; the hold ends with the mitigation, and only a ban, automatic renewal or an extension moves its expiry",
                    playbook.name,
                    global,
                    playbook.steps[0].ttl_seconds
                )
            })
            .collect()
    }

    pub fn check_match_settings(
        &self,
        guardrails: &GuardrailsConfig,
        support: FlowSpecMatchSupport,
    ) -> Vec<String> {
        let mut errors = Vec::new();
        for (i, playbook) in self.playbooks.iter().enumerate() {
            for (j, step) in playbook.steps.iter().enumerate() {
                for (k, rule) in step.rules.iter().enumerate() {
                    let ctx = format!("playbook[{i}] ({:?}) step[{j}] rule[{k}]", playbook.name);
                    let narrowing = &rule.match_criteria;
                    if narrowing.fragment.is_some() && !guardrails.allow_fragment_match {
                        errors.push(format!(
                            "{ctx}: fragment needs guardrails.allow_fragment_match: true"
                        ));
                    }
                    if narrowing.packet_length.is_some() && !guardrails.allow_packet_length_match {
                        errors.push(format!(
                            "{ctx}: packet_length needs guardrails.allow_packet_length_match: true"
                        ));
                    }
                    if let Some(SrcPortsSpec::Static(ports)) = &narrowing.src_ports {
                        let count = canonical_ports(ports).len();
                        if count > guardrails.max_ports {
                            errors.push(format!(
                                "{ctx}: src_ports has {count} ports; guardrails.max_ports is {}",
                                guardrails.max_ports
                            ));
                        }
                    }
                    let nlri = FlowSpecNlri::from(&rule.samples()[0]);
                    for error in support.unsupported_match_errors(&nlri) {
                        errors.push(format!("{ctx}: {error}"));
                    }
                }
            }
        }
        errors
    }

    /// Correlation, matcher and prefix-scope checks of [`Playbooks::validate`].
    fn playbook_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (i, pb) in self.playbooks.iter().enumerate() {
            if let Some(overrides) = &pb.correlation {
                if overrides.min_sources == Some(0) {
                    errors.push(format!(
                        "playbook[{i}] ({:?}): correlation.min_sources must be >= 1",
                        pb.name
                    ));
                }
                if overrides
                    .confidence_threshold
                    .is_some_and(|v| !(0.0..=1.0).contains(&v))
                {
                    errors.push(format!(
                        "playbook[{i}] ({:?}): correlation.confidence_threshold must be finite and between 0.0 and 1.0",
                        pb.name
                    ));
                }
            }

            for (key, value) in [
                ("source", &pb.match_criteria.source),
                ("customer_id", &pb.match_criteria.customer_id),
                ("service_id", &pb.match_criteria.service_id),
            ] {
                if value.as_deref().is_some_and(|value| value.contains('\0')) {
                    errors.push(format!(
                        "playbook[{i}]: match.{key} must not contain a NUL character"
                    ));
                } else if value.as_ref().is_some_and(|value| value.trim().is_empty()) {
                    errors.push(format!(
                        "playbook[{i}] ({:?}): match.{key} must not be empty",
                        pb.name
                    ));
                }
            }

            for (key, floor) in [
                ("min_pps", pb.match_criteria.min_pps),
                ("min_bps", pb.match_criteria.min_bps),
            ] {
                if floor.is_some_and(|floor| floor > MAX_FLOOR) {
                    errors.push(format!(
                        "playbook[{i}] ({:?}): match.{key} must be at most {MAX_FLOOR}",
                        pb.name
                    ));
                }
            }

            // ADR 033: only UDP police may run without a destination port.
            if pb.match_criteria.scope != EventScope::Prefix {
                continue;
            }
            let ctx = format!("playbook[{}] ({:?})", i, pb.name);
            // Service data belongs to single assets, never to a whole prefix.
            if pb.match_criteria.service_id.is_some() {
                errors.push(format!(
                    "{ctx}: prefix playbooks cannot set service_id; a prefix has no inventory service, so it would never match"
                ));
            }
            if pb.steps.len() != 1 {
                errors.push(format!(
                    "{ctx}: prefix playbooks support exactly one step in this slice"
                ));
            }
            if let Some(first) = pb.steps.first()
                && !pb.match_criteria.require_top_ports
            {
                if first.action == Some(PlaybookAction::Discard) {
                    errors.push(format!(
                        "{ctx}: prefix discard playbooks require require_top_ports: true"
                    ));
                } else if first.action == Some(PlaybookAction::Police)
                    && pb.match_criteria.vector != AttackVector::UdpFlood
                {
                    errors.push(format!(
                        "{ctx}: prefix police without a destination port is udp_flood only; set require_top_ports: true"
                    ));
                }
            }
            let amplification = pb.match_criteria.vector == AttackVector::UdpAmplification;
            if !amplification
                && !matches!(
                    pb.match_criteria.vector,
                    AttackVector::UdpFlood | AttackVector::SynFlood | AttackVector::AckFlood
                )
            {
                errors.push(format!(
                    "{ctx}: prefix playbooks support udp_flood, syn_flood, ack_flood and udp_amplification only"
                ));
            }
            // Reflection carries no destination port, so this playbook would
            // never match and the event would silently fall back to udp_flood.
            if amplification && pb.match_criteria.require_top_ports {
                errors.push(format!(
                    "{ctx}: prefix udp_amplification playbooks cannot set require_top_ports; reflection rules match no destination port"
                ));
            }
            for (j, step) in pb.steps.iter().enumerate() {
                if amplification {
                    if step.rules.is_empty() {
                        errors.push(format!(
                            "{ctx} step[{j}]: prefix udp_amplification playbooks need a rules step of source-port police rules"
                        ));
                    }
                    // A spoofable source port must not let a detector discard a
                    // service's replies across a whole prefix; policing bounds it.
                    for (k, rule) in step.rules.iter().enumerate() {
                        if rule.match_criteria.src_ports.is_none() {
                            errors.push(format!(
                                "{ctx} step[{j}] rule[{k}]: prefix rules need src_ports; fragment and packet_length alone are not supported at prefix scope"
                            ));
                        }
                        if rule.action != PlaybookAction::Police {
                            errors.push(format!(
                                "{ctx} step[{j}] rule[{k}]: prefix source-port rules must police; discard needs a destination port"
                            ));
                        }
                    }
                } else if !step.rules.is_empty() {
                    errors.push(format!(
                        "{ctx} step[{j}]: prefix playbooks do not support rules steps"
                    ));
                }
                if step.action == Some(PlaybookAction::Blackhole) {
                    errors.push(format!(
                        "{ctx} step[{j}]: prefix playbooks do not support blackhole"
                    ));
                }
            }
        }
        errors
    }

    /// Prefix playbooks the current guardrails make unreachable. Startup and
    /// reload log these; they are not errors because the opt-in may follow.
    pub fn prefix_scope_warnings(&self, guardrails: &GuardrailsConfig) -> Vec<String> {
        if !self
            .playbooks
            .iter()
            .any(|pb| pb.match_criteria.scope == EventScope::Prefix)
        {
            return Vec::new();
        }
        let mut warnings = Vec::new();
        if !guardrails.allow_detector_prefix {
            warnings.push(
                "scope: prefix playbooks are loaded but guardrails.allow_detector_prefix is false; prefix events are refused".to_string(),
            );
        }
        let v4 = guardrails.dst_prefix_minlen < 32
            && guardrails.dst_prefix_maxlen >= guardrails.dst_prefix_minlen;
        let v6_min = guardrails.dst_prefix_minlen_v6.unwrap_or(128);
        let v6 = v6_min < 128 && guardrails.dst_prefix_maxlen_v6.unwrap_or(128) >= v6_min;
        if !v4 && !v6 {
            warnings.push(
                "scope: prefix playbooks are loaded but guardrails.dst_prefix_minlen and dst_prefix_minlen_v6 admit hosts only; prefix events are refused".to_string(),
            );
        }
        warnings
    }

    /// Playbooks whose later steps the controller never runs. Startup and
    /// reload log these; the steps stay accepted so existing files keep
    /// loading and keep their written order.
    pub fn unexecuted_steps_warnings(&self) -> Vec<String> {
        self.playbooks
            .iter()
            .filter(|playbook| playbook.steps.len() > 1)
            .map(|playbook| {
                format!(
                    "playbook {:?} has {} steps; only the first step runs, later steps are not executed; remove the later steps from playbooks.yaml to clear this warning",
                    playbook.name,
                    playbook.steps.len()
                )
            })
            .collect()
    }

    /// Discard or blackhole playbooks that answer every host event of their
    /// vector, whatever its detector, customer or size. For `unknown` attacks,
    /// [`Playbooks::unknown_drop_warnings`] gives the one warning instead.
    pub fn catch_all_warnings(&self) -> Vec<String> {
        self.playbooks
            .iter()
            .filter(|playbook| playbook.match_criteria.vector != AttackVector::Unknown)
            .filter_map(|playbook| {
                let action = match playbook.steps.first()?.action? {
                    PlaybookAction::Discard => "discard",
                    PlaybookAction::Blackhole => "blackhole",
                    PlaybookAction::Police => return None,
                };
                let criteria = &playbook.match_criteria;
                let any = !criteria.require_top_ports && criteria.constraints(Some(0), Some(0)).is_none();
                any.then(|| {
                    format!(
                        "{action} playbook {:?} matches {} events of any size from every source; set match.min_pps or match.min_bps to add a floor",
                        playbook.name, criteria.vector
                    )
                })
            })
            .collect()
    }

    /// Enforced playbooks that take a whole address offline on a report that
    /// nothing could classify. A discard that needs reported ports can't.
    pub fn unknown_drop_warnings(&self) -> Vec<String> {
        self.playbooks
            .iter()
            .filter(|playbook| {
                playbook.match_criteria.vector == AttackVector::Unknown && !playbook.is_observing()
            })
            .filter_map(|playbook| {
                let (action, unless) = match playbook.steps.first()?.action? {
                    PlaybookAction::Discard if !playbook.match_criteria.require_top_ports => {
                        ("discard", " unless the report lists destination ports")
                    }
                    PlaybookAction::Blackhole => ("blackhole", ""),
                    _ => return None,
                };
                Some(format!(
                    "playbook {:?} answers attacks of an unknown type, and its {action} step takes the whole address offline{unless}; use a police step to limit the traffic instead",
                    playbook.name
                ))
            })
            .collect()
    }

    /// Playbooks whose customer or service `inventory` does not hold, so they
    /// match nothing. A warning: the two files can be updated separately.
    pub fn inventory_warnings(&self, inventory: &Inventory) -> Vec<String> {
        self.playbooks
            .iter()
            .filter_map(|playbook| {
                let criteria = &playbook.match_criteria;
                let customer = criteria.customer_id.as_ref();
                let mut customers = inventory
                    .customers
                    .iter()
                    .filter(|c| customer.is_none_or(|id| *id == c.customer_id))
                    .peekable();
                let missing = match (customer, &criteria.service_id) {
                    (Some(id), _) if customers.peek().is_none() => {
                        format!("customer_id {id:?}, which inventory.yaml does not contain")
                    }
                    (_, Some(id))
                        if !customers.any(|c| c.services.iter().any(|s| s.service_id == *id)) =>
                    {
                        match customer {
                            Some(customer) => format!(
                                "service_id {id:?}, which inventory.yaml does not contain for customer {customer:?}"
                            ),
                            None => {
                                format!("service_id {id:?}, which inventory.yaml does not contain")
                            }
                        }
                    }
                    _ => return None,
                };
                Some(format!(
                    "playbook {:?} matches {missing}; it matches no events until the inventory has it",
                    playbook.name
                ))
            })
            .collect()
    }

    /// Log the non-fatal warnings once playbooks take effect, at startup,
    /// reload and `PUT /v1/config/playbooks`.
    pub fn log_warnings(&self, settings: &crate::config::Settings, inventory: &Inventory) {
        for (_, warning) in self.ttl_issues(settings) {
            tracing::warn!(%warning, "FlowSpec TTL would fail admission");
        }
        for warning in self.inventory_warnings(inventory) {
            tracing::warn!(%warning, "playbook names an unknown customer or service");
        }
        for warning in settings.blackhole.inventory_warnings(inventory) {
            tracing::warn!(%warning, "transit provider prefix is outside the inventory");
        }
        for warning in self.prefix_scope_warnings(&settings.guardrails) {
            tracing::warn!(%warning, "prefix playbook is unreachable");
        }
        for warning in self.unexecuted_steps_warnings() {
            tracing::warn!(%warning, "playbook steps are not executed");
        }
        for warning in self.catch_all_warnings() {
            tracing::warn!(%warning, "playbook has no measurement floor");
        }
        for warning in self.unknown_drop_warnings() {
            tracing::warn!(%warning, "playbook drops all traffic on an unclassified report");
        }
        for warning in self.observe_warnings() {
            tracing::warn!(%warning, "playbook only observes");
        }
        for warning in self.unban_hold_warnings(settings) {
            tracing::warn!(%warning, "detector unban hold exceeds a playbook TTL");
        }
    }

    /// The one validator of load, reload, `--check`, `PUT` and save. Returns
    /// every error found (empty = valid).
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let mut names = HashSet::new();

        if self.playbooks.is_empty() {
            errors.push("at least one playbook is required".to_string());
            return errors;
        }

        let nul_names: Vec<String> = self
            .playbooks
            .iter()
            .enumerate()
            .filter(|(_, pb)| pb.name.contains('\0'))
            .map(|(i, _)| format!("playbook[{i}]: name must not contain a NUL character"))
            .collect();
        if !nul_names.is_empty() {
            return nul_names;
        }

        let observing = self.observing().count();
        if observing > MAX_OBSERVING {
            errors.push(format!(
                "{observing} playbooks observe; at most {MAX_OBSERVING} may observe at a time"
            ));
        }
        errors.extend(self.playbook_errors());
        for (i, pb) in self.playbooks.iter().enumerate() {
            let ctx = format!("playbook[{}] ({:?})", i, pb.name);

            if pb.name.is_empty() {
                errors.push(format!("{}: name is required", ctx));
            } else if pb.name.len() > 128 {
                errors.push(format!("{}: name exceeds 128 bytes", ctx));
            } else if !names.insert(&pb.name) {
                errors.push(format!("{}: duplicate name", ctx));
            }

            if pb.steps.is_empty() {
                errors.push(format!("{}: at least one step is required", ctx));
                continue;
            }

            // First step must not have escalation requirements
            if let Some(first) = pb.steps.first() {
                if first.require_confidence_at_least.is_some()
                    || first.require_persistence_seconds.is_some()
                {
                    errors.push(format!(
                        "{}: first step must not have escalation requirements",
                        ctx
                    ));
                }
            }

            for (j, step) in pb.steps.iter().enumerate() {
                let step_ctx = format!("{} step[{}]", ctx, j);

                if step.ttl_seconds == 0 || step.ttl_seconds > 86400 {
                    errors.push(format!(
                        "{}: ttl_seconds must be 1..=86400, got {}",
                        step_ctx, step.ttl_seconds
                    ));
                }

                if let Err(error) = step.check(pb.match_criteria.vector) {
                    errors.push(format!("{step_ctx}: {error}"));
                }

                if let Some(conf) = step.require_confidence_at_least {
                    if !(0.0..=1.0).contains(&conf) {
                        errors.push(format!(
                            "{}: require_confidence_at_least must be 0.0..=1.0, got {}",
                            step_ctx, conf
                        ));
                    }
                }
            }
        }

        // The first enforced match in file order wins, so an entry an earlier
        // one covers is dead policy that looks live. An observing playbook
        // hides nothing: a copy may be tried above the original.
        for (j, later) in self.playbooks.iter().enumerate() {
            if let Some((i, earlier)) =
                self.playbooks[..j].iter().enumerate().find(|(_, earlier)| {
                    !earlier.is_observing() && earlier.match_criteria.covers(&later.match_criteria)
                })
            {
                errors.push(format!(
                    "playbook[{j}] ({:?}) can never be selected: playbook[{i}] ({:?}) comes first and matches every event it matches; remove one, move {:?} first or narrow {:?}",
                    later.name, earlier.name, later.name, earlier.name
                ));
            }
        }

        errors
    }

    /// Save playbooks to a YAML file, creating a .bak backup first.
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let yaml = self.to_checked_yaml()?;
        Ok(crate::config::write_config_file(path.as_ref(), &yaml)?)
    }

    /// What a save writes, after every check a save makes on it.
    pub(crate) fn to_checked_yaml(
        &self,
    ) -> std::result::Result<String, crate::config::ConfigWriteError> {
        self.ensure_valid()?;
        let yaml = serde_saphyr::to_string(self).map_err(anyhow::Error::from)?;
        crate::config::check_config_size(&yaml)?;
        Ok(yaml)
    }

    /// The first enforced match in file order. There is no priority and no
    /// preference for a narrower playbook.
    pub fn find_playbook(&self, event: &PlaybookQuery<'_>) -> Option<&Playbook> {
        self.playbooks
            .iter()
            .find(|playbook| !playbook.is_observing() && playbook.match_criteria.matches(event))
    }

    pub fn get_initial_step<'a>(&self, playbook: &'a Playbook) -> Option<&'a PlaybookStep> {
        playbook.steps.first()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_capabilities() -> crate::bgp::SpeakerCapabilities {
        crate::bgp::SpeakerCapabilities {
            rule_reader: true,
            peer_observer: true,
            daemon_health: true,
            blackhole: true,
            blackhole_lease: true,
            blackhole_export: true,
            flowspec_export: true,
            flowspec_match: FlowSpecMatchSupport::ALL,
        }
    }

    #[test]
    fn attack_limits_require_prefix_permission_for_the_reporting_source() {
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.timers.open_attack_max_age_seconds.discard = 3600;
        let books = Playbooks::from_yaml(
            "
playbooks:
  - name: net
    match: {vector: udp_flood, scope: prefix, require_top_ports: true}
    steps: [{action: discard, ttl_seconds: 7200}]
",
        )
        .unwrap();
        let sources: CorrelationConfig =
            crate::config::parse_yaml("sources: {alpha: {reports_end: true}}").unwrap();
        settings.guardrails.allow_detector_prefix = false;
        settings.guardrails.detector_prefix_sources = vec!["alpha".into()];
        assert!(books.attack_limits(&sources, &settings).refused.is_empty());
        settings.guardrails.allow_detector_prefix = true;
        settings.guardrails.detector_prefix_sources = vec!["beta".into()];
        assert!(books.attack_limits(&sources, &settings).refused.is_empty());
        settings
            .guardrails
            .detector_prefix_sources
            .push("alpha".into());
        let errors = books.attack_limits(&sources, &settings).refused;
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("net") && errors[0].contains("discard 3600"));
    }

    #[test]
    fn attack_limits_follow_first_enforced_match_per_source_and_action() {
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.timers.open_attack_max_age_seconds.police = 7200;
        settings.timers.open_attack_max_age_seconds.discard = 3600;
        let sources: CorrelationConfig = crate::config::parse_yaml(
            "enabled: false\nsources: {alpha: {reports_end: true}, beta: {reports_end: false}}",
        )
        .unwrap();
        let mut books = Playbooks::from_yaml(
            r"
playbooks:
  - name: observe
    mode: observe
    match: {vector: udp_flood}
    steps: [{action: discard, ttl_seconds: 7201}]
  - name: alpha
    match: {vector: udp_flood, source: alpha}
    steps:
      - {action: police, rate_bps: 1000000, ttl_seconds: 7200}
      - {action: discard, ttl_seconds: 7201}
  - name: fallback
    match: {vector: udp_flood}
    steps: [{action: discard, ttl_seconds: 3601}]
  - name: other
    match: {vector: syn_flood, source: beta}
    steps: [{action: discard, ttl_seconds: 7201}]
",
        )
        .unwrap();
        assert!(books.attack_limits(&sources, &settings).refused.is_empty());
        // A report below the new floor can now reach the catch-all.
        books.playbooks[1].match_criteria.min_pps = Some(1);
        let errors = books.attack_limits(&sources, &settings).refused;
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("fallback") && errors[0].contains("discard 3600"));
        books.playbooks[2].steps[0].ttl_seconds = 3600;
        books.playbooks[1].steps[0].ttl_seconds += 1;
        let errors = books.attack_limits(&sources, &settings).refused;
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("alpha") && errors[0].contains("police 7200"));
        assert!(
            books
                .attack_limits(&CorrelationConfig::default(), &settings)
                .refused
                .is_empty()
        );
    }

    #[test]
    fn attack_limits_skip_a_step_that_needs_an_empty_reflector_library() {
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        let sources: CorrelationConfig =
            crate::config::parse_yaml("sources: {alpha: {reports_end: true}}").unwrap();
        let books = Playbooks::from_yaml(
            "
playbooks:
  - name: narrowed
    match: {vector: udp_amplification}
    steps:
      - ttl_seconds: 3601
        rules:
          - {match: {src_ports: [123]}, action: discard}
          - {match: {src_ports: from_event}, action: police, rate_bps: 1000000}
",
        )
        .unwrap();
        settings.amplification.reflector_ports = Some(vec![]);
        assert!(books.attack_limits(&sources, &settings).refused.is_empty());
        let mut next = settings.clone();
        next.amplification =
            crate::config::parse_yaml("reflector_ports: [{port: 53, name: dns}]").unwrap();
        let errors = books.attack_limits(&sources, &next).refused;
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("discard 3600"));
        let checks = books.check_attack_ages(
            &sources,
            (&books, &CorrelationConfig::default()),
            &settings,
            Some(&next),
        );
        assert_eq!(checks.errors.len(), 1);
    }

    #[test]
    fn attack_limits_check_each_narrowed_action_once() {
        let settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        let sources: CorrelationConfig =
            crate::config::parse_yaml("sources: {alpha: {reports_end: true}}").unwrap();
        let books = Playbooks::from_yaml(
            r"
playbooks:
  - name: narrowed
    match: {vector: udp_amplification}
    steps:
      - ttl_seconds: 3601
        rules:
          - {match: {src_ports: [53]}, action: police, rate_bps: 1000000}
          - {match: {src_ports: [123]}, action: discard}
          - {match: {fragment: non_first}, action: discard}
",
        )
        .unwrap();
        let errors = books.attack_limits(&sources, &settings).refused;
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("discard 3600"));
    }

    #[test]
    fn moving_a_playbook_does_not_make_an_existing_next_start_issue_new() {
        let first = "  - name: first\n    match: {vector: udp_flood}\n    steps:\n      - {action: discard, ttl_seconds: 120}\n";
        let amp = "  - name: amp\n    match: {vector: udp_amplification}\n    steps:\n      - ttl_seconds: 300\n        rules:\n          - match: {fragment: non_first}\n            action: police\n            rate_bps: 1000000\n";
        let running_books = Playbooks::from_yaml(&format!("playbooks:\n{first}{amp}")).unwrap();
        let moved = Playbooks::from_yaml(&format!("playbooks:\n{amp}")).unwrap();
        let mut running: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        running.guardrails.allow_fragment_match = true;
        let mut next = running.clone();
        next.guardrails.allow_fragment_match = false;

        // `amp` moves from playbook[1] to playbook[0]; the next-start issue is
        // the one the running playbooks already have under those limits.
        let checks =
            moved.check_limits_for(&running_books, &running, Some(&next), all_capabilities());
        assert!(checks.errors.is_empty(), "{checks:?}");
        assert_eq!(checks.warnings.len(), 1, "{checks:?}");
        assert!(
            checks.warnings[0].contains("after the next restart (prefixd.yaml):")
                && checks.warnings[0].contains("(\"amp\")")
                && checks.warnings[0].contains("fragment needs guardrails.allow_fragment_match"),
            "{checks:?}"
        );

        // A playbook with the same issue that the running playbooks do not
        // have is still refused.
        let fresh = Playbooks::from_yaml(&format!(
            "playbooks:\n{}",
            amp.replace("name: amp", "name: fresh")
        ))
        .unwrap();
        let checks =
            fresh.check_limits_for(&running_books, &running, Some(&next), all_capabilities());
        assert_eq!(checks.errors.len(), 1, "{checks:?}");
        assert!(
            checks.errors[0].contains("after the next restart (prefixd.yaml):")
                && checks.errors[0].contains("(\"fresh\")"),
            "{checks:?}"
        );
        assert!(checks.warnings.is_empty(), "{checks:?}");
    }

    #[test]
    fn deleting_a_rule_does_not_make_the_issue_of_its_neighbor_new() {
        let ports = "          - match: {src_ports: [53]}\n            action: police\n            rate_bps: 1000000\n";
        let fragment = "          - match: {fragment: non_first}\n            action: police\n            rate_bps: 1000000\n";
        let books = |rules: &str| {
            Playbooks::from_yaml(&format!(
                "playbooks:\n  - name: amp\n    match: {{vector: udp_amplification}}\n    steps:\n      - ttl_seconds: 300\n        rules:\n{rules}"
            ))
            .unwrap()
        };
        let mut running: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        running.guardrails.allow_fragment_match = true;
        let mut next = running.clone();
        next.guardrails.allow_fragment_match = false;

        let checks = books(fragment).check_limits_for(
            &books(&format!("{ports}{fragment}")),
            &running,
            Some(&next),
            all_capabilities(),
        );
        assert!(checks.errors.is_empty(), "{checks:?}");
        assert_eq!(checks.warnings.len(), 1, "{checks:?}");
        assert!(
            checks.warnings[0].contains("rule[0]: fragment needs"),
            "{checks:?}"
        );
    }

    #[test]
    fn repairing_a_blackhole_ttl_leaves_the_lease_issue_a_warning() {
        let books = |ttl: u32| {
            Playbooks::from_yaml(&format!(
                "playbooks:\n  - name: rtbh\n    match: {{vector: udp_flood}}\n    steps:\n      - {{action: blackhole, ttl_seconds: {ttl}}}\n"
            ))
            .unwrap()
        };
        let mut running: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        running.mode = crate::config::OperationMode::Enforced;
        running.blackhole.enabled = true;
        running.blackhole.leased = true;
        running.blackhole.next_hop_ipv4 = Some("192.0.2.1".parse().unwrap());
        running.blackhole.max_ttl_seconds = 600;
        let mut next = running.clone();
        next.blackhole.max_ttl_seconds = 300;
        next.blackhole.leased = false;

        // The running playbook has both the lower TTL limit and the missing
        // lease against the next start; repairing the TTL must not make the
        // lease issue look new.
        let checks =
            books(250).check_limits_for(&books(450), &running, Some(&next), all_capabilities());
        assert!(checks.errors.is_empty(), "{checks:?}");
        assert_eq!(checks.warnings.len(), 1, "{checks:?}");
        assert!(
            checks.warnings[0].contains("after the next restart (prefixd.yaml):")
                && checks.warnings[0].contains("injection lease"),
            "{checks:?}"
        );
    }

    #[test]
    fn a_rule_reports_each_match_component_the_speaker_cannot_encode() {
        let yaml = "playbooks:\n  - name: amp\n    match: {vector: udp_amplification}\n    steps:\n      - ttl_seconds: 300\n        rules:\n          - match: {src_ports: [123], packet_length: {min: 1000, max: 65535}}\n            action: discard\n";
        let playbooks = Playbooks::from_yaml(yaml).unwrap();
        let guardrails: GuardrailsConfig =
            crate::config::parse_yaml("allow_packet_length_match: true\n").unwrap();
        let support = crate::bgp::FlowSpecMatchSupport {
            source_ports: false,
            packet_length: false,
            ..FlowSpecMatchSupport::ALL
        };
        let errors = playbooks.check_match_settings(&guardrails, support);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(
            errors[0].contains("source port") && errors[1].contains("packet length"),
            "{errors:?}"
        );
    }

    #[test]
    fn same_backend_next_start_keeps_live_capabilities_when_stricter() {
        let books = Playbooks::from_yaml(
            "playbooks:\n  - name: rtbh\n    match: {vector: udp_flood}\n    steps:\n      - {action: blackhole, ttl_seconds: 120}\n",
        )
        .unwrap();
        let mut next: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        next.bgp.mode = crate::config::BgpMode::Mock;
        next.mode = crate::config::OperationMode::Enforced;
        next.blackhole.enabled = true;
        next.blackhole.leased = true;
        next.blackhole.next_hop_ipv4 = Some("192.0.2.1".parse().unwrap());
        let mut running = next.clone();
        running.mode = crate::config::OperationMode::DryRun;

        let mut live = crate::config::configured_capabilities(&next);
        live.blackhole_lease = false;
        let checks = books.check_limits_for(&books, &running, Some(&next), live);
        assert!(checks.errors.is_empty(), "{checks:?}");
        assert_eq!(checks.warnings.len(), 1, "{checks:?}");
        assert!(
            checks.warnings[0].contains("after the next restart (prefixd.yaml):")
                && checks.warnings[0].contains("injection lease"),
            "{checks:?}"
        );
    }

    fn valid_playbook() -> Playbook {
        Playbook {
            name: "test_playbook".to_string(),
            match_criteria: PlaybookMatch {
                vector: AttackVector::UdpFlood,
                require_top_ports: false,
                scope: Default::default(),
                ..PlaybookMatch::new(AttackVector::UdpFlood)
            },
            correlation: None,
            mode: None,
            unban_hold_seconds: None,
            steps: vec![PlaybookStep {
                action: Some(PlaybookAction::Police),
                rate_bps: Some(5_000_000),
                ttl_seconds: 120,
                require_confidence_at_least: None,
                require_persistence_seconds: None,
                rules: Vec::new(),
            }],
        }
    }

    #[test]
    fn prefix_playbook_accepts_guarded_discard_and_rejects_broad_or_escalating_shapes() {
        let mut playbook = valid_playbook();
        playbook.name = "carpet".into();
        playbook.match_criteria.scope = EventScope::Prefix;
        playbook.match_criteria.require_top_ports = true;
        playbook.steps[0].action = Some(PlaybookAction::Discard);
        playbook.steps[0].rate_bps = None;
        let valid = Playbooks {
            playbooks: vec![playbook.clone()],
        };
        assert!(valid.validate().is_empty(), "{:?}", valid.validate());

        let mut missing_ports = playbook.clone();
        missing_ports.match_criteria.require_top_ports = false;
        let errors = Playbooks {
            playbooks: vec![missing_ports],
        }
        .validate();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("require_top_ports")),
            "{errors:?}"
        );

        let mut blackhole = playbook.clone();
        blackhole.steps[0].action = Some(PlaybookAction::Blackhole);
        blackhole.steps[0].rate_bps = None;
        let errors = Playbooks {
            playbooks: vec![blackhole],
        }
        .validate();
        assert!(
            errors.iter().any(|error| error.contains("blackhole")),
            "{errors:?}"
        );

        let mut two_steps = playbook.clone();
        two_steps.steps.push(playbook.steps[0].clone());
        let errors = Playbooks {
            playbooks: vec![two_steps],
        }
        .validate();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("exactly one step")),
            "{errors:?}"
        );
    }

    #[test]
    fn prefix_police_does_not_require_ports_but_stays_in_the_supported_vectors() {
        let mut playbook = valid_playbook();
        playbook.name = "carpet_police".into();
        playbook.match_criteria.scope = EventScope::Prefix;
        playbook.match_criteria.require_top_ports = false;
        playbook.steps[0].action = Some(PlaybookAction::Police);
        playbook.steps[0].rate_bps = Some(5_000_000);
        let valid = Playbooks {
            playbooks: vec![playbook.clone()],
        };
        assert!(valid.validate().is_empty(), "{:?}", valid.validate());

        playbook.match_criteria.vector = AttackVector::IcmpFlood;
        let errors = Playbooks {
            playbooks: vec![playbook],
        }
        .validate();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("prefix playbooks support")),
            "{errors:?}"
        );
    }

    #[test]
    fn portless_prefix_police_is_udp_flood_only() {
        let mut playbook = valid_playbook();
        playbook.name = "carpet_police".into();
        playbook.match_criteria.scope = EventScope::Prefix;
        playbook.match_criteria.require_top_ports = false;
        playbook.steps[0].action = Some(PlaybookAction::Police);
        playbook.steps[0].rate_bps = Some(5_000_000);
        for vector in [AttackVector::SynFlood, AttackVector::AckFlood] {
            let mut tcp = playbook.clone();
            tcp.match_criteria.vector = vector;
            let errors = Playbooks {
                playbooks: vec![tcp.clone()],
            }
            .validate();
            assert!(
                errors.iter().any(|error| error.contains("udp_flood only")),
                "{vector}: {errors:?}"
            );
            tcp.match_criteria.require_top_ports = true;
            let errors = Playbooks {
                playbooks: vec![tcp],
            }
            .validate();
            assert!(errors.is_empty(), "{vector}: {errors:?}");
        }
    }

    /// Startup and file reload use `load`, so the prefix shape is enforced
    /// there too, not only by the API's `validate`.
    #[test]
    fn load_and_save_refuse_unsupported_prefix_playbooks() {
        let mut playbook = valid_playbook();
        playbook.match_criteria.scope = EventScope::Prefix;
        playbook.match_criteria.vector = AttackVector::Unknown;
        let invalid = Playbooks {
            playbooks: vec![playbook],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        assert!(invalid.save(&path).is_err());
        std::fs::write(&path, serde_saphyr::to_string(&invalid).unwrap()).unwrap();
        let error = Playbooks::load(&path).unwrap_err().to_string();
        assert!(error.contains("prefix playbooks support"), "{error}");
    }

    const PREFIX_AMPLIFICATION: &str = "playbooks:
  - name: carpet_reflection
    match:
      vector: udp_amplification
      scope: prefix
    steps:
      - ttl_seconds: 300
        rules:
          - match:
              src_ports: from_event
            action: police
            rate_bps: 20000000
          - match:
              src_ports: [11211]
            action: police
            rate_bps: 5000000
";

    /// ADR 033 source-port amendment: a prefix amplification playbook of
    /// source-port police rules loads. The current-refusal control is this
    /// test failing with "prefix playbooks do not support rules steps" when
    /// the acceptance is removed.
    #[test]
    fn prefix_amplification_source_port_police_rules_load() {
        let playbooks = Playbooks::from_yaml(PREFIX_AMPLIFICATION).unwrap();
        assert!(
            playbooks.validate().is_empty(),
            "{:?}",
            playbooks.validate()
        );
    }

    /// Every other prefix amplification shape is refused at load and named.
    #[test]
    fn prefix_amplification_refuses_discard_and_portless_rules() {
        for (from, to, expected) in [
            (
                "            action: police\n            rate_bps: 20000000\n",
                "            action: discard\n",
                "rule[0]: prefix source-port rules must police",
            ),
            (
                "              src_ports: from_event\n",
                "              fragment: non_first\n",
                "rule[0]: prefix rules need src_ports",
            ),
            (
                "      - ttl_seconds: 300\n",
                "      - action: blackhole\n        ttl_seconds: 300\n      - ttl_seconds: 300\n",
                "exactly one step",
            ),
            (
                "      scope: prefix\n",
                "      scope: prefix\n      require_top_ports: true\n",
                "cannot set require_top_ports",
            ),
            // The ADR 028 invariant already refuses ports with a fragment at load.
            (
                "              src_ports: from_event\n",
                "              src_ports: from_event\n              fragment: non_first\n",
                "source ports and fragment cannot share a rule",
            ),
        ] {
            let yaml = PREFIX_AMPLIFICATION.replacen(from, to, 1);
            assert_ne!(yaml, PREFIX_AMPLIFICATION, "{expected}");
            let error = Playbooks::from_yaml(&yaml).unwrap_err().to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
        // An action step has no source ports to match.
        let mut playbooks = Playbooks::from_yaml(PREFIX_AMPLIFICATION).unwrap();
        let step = &mut playbooks.playbooks[0].steps[0];
        step.rules.clear();
        step.action = Some(PlaybookAction::Police);
        step.rate_bps = Some(5_000_000);
        let errors = playbooks.validate();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("need a rules step")),
            "{errors:?}"
        );
        // A static list above max_ports is refused, never truncated.
        let playbooks = Playbooks::from_yaml(
            &PREFIX_AMPLIFICATION.replace("[11211]", "[17, 19, 53, 123, 161, 389]"),
        )
        .unwrap();
        let guardrails: GuardrailsConfig = crate::config::parse_yaml("max_ports: 5\n").unwrap();
        let errors = playbooks.check_match_settings(&guardrails, FlowSpecMatchSupport::ALL);
        assert!(
            errors
                .iter()
                .any(|error| error.contains("src_ports has 6 ports")),
            "{errors:?}"
        );
    }

    #[test]
    fn unreachable_prefix_playbooks_are_reported() {
        let mut playbook = valid_playbook();
        playbook.match_criteria.scope = EventScope::Prefix;
        let playbooks = Playbooks {
            playbooks: vec![playbook],
        };
        let mut guardrails: GuardrailsConfig = crate::config::parse_yaml(
            "max_ports: 5\ndst_prefix_minlen: 32\ndst_prefix_maxlen: 32\n",
        )
        .unwrap();
        let warnings = playbooks.prefix_scope_warnings(&guardrails);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        guardrails.allow_detector_prefix = true;
        guardrails.dst_prefix_minlen = 24;
        assert!(playbooks.prefix_scope_warnings(&guardrails).is_empty());
        let host_only = Playbooks {
            playbooks: vec![valid_playbook()],
        };
        guardrails.allow_detector_prefix = false;
        assert!(host_only.prefix_scope_warnings(&guardrails).is_empty());
    }

    #[test]
    fn multi_step_playbooks_warn_that_later_steps_are_not_executed() {
        let mut two_step = valid_playbook();
        two_step.name = "two_step".to_string();
        two_step.steps.push(PlaybookStep {
            action: Some(PlaybookAction::Discard),
            rate_bps: None,
            ttl_seconds: 300,
            rules: Vec::new(),
            require_confidence_at_least: Some(0.7),
            require_persistence_seconds: Some(120),
        });
        let playbooks = Playbooks {
            playbooks: vec![valid_playbook(), two_step],
        };
        let warnings = playbooks.unexecuted_steps_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("two_step"), "{warnings:?}");
        assert!(
            warnings[0].contains("later steps are not executed"),
            "{warnings:?}"
        );
    }

    /// Multi-step playbooks remain valid configuration: they load, validate and
    /// keep their steps, and the warning is the only new surface.
    #[test]
    fn multi_step_playbooks_still_load_with_a_warning() {
        let mut two_step = valid_playbook();
        two_step.name = "two_step".to_string();
        two_step.steps.push(PlaybookStep {
            action: Some(PlaybookAction::Discard),
            rate_bps: None,
            ttl_seconds: 300,
            rules: Vec::new(),
            require_confidence_at_least: Some(0.7),
            require_persistence_seconds: Some(120),
        });
        let playbooks = Playbooks {
            playbooks: vec![two_step],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        std::fs::write(&path, serde_saphyr::to_string(&playbooks).unwrap()).unwrap();

        let loaded = Playbooks::load(&path).unwrap();
        assert!(loaded.validate().is_empty(), "{:?}", loaded.validate());
        assert_eq!(loaded.playbooks[0].steps.len(), 2);
        assert_eq!(loaded.unexecuted_steps_warnings().len(), 1);
    }

    /// Compose volumes keep the playbooks.yaml an earlier release installed, so
    /// the 0.27.0 file must keep loading and warn once per multi-step playbook.
    #[test]
    fn shipped_0_27_0_playbooks_still_validate_and_warn_three_times() {
        let playbooks: Playbooks = crate::config::parse_yaml(include_str!(
            "../../tests/fixtures/playbooks/shipped-0.27.0.yaml"
        ))
        .unwrap();
        assert!(
            playbooks.validate().is_empty(),
            "{:?}",
            playbooks.validate()
        );
        let warnings = playbooks.unexecuted_steps_warnings();
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        for name in [
            "udp_flood_police_first",
            "syn_flood_police",
            "ack_flood_police",
        ] {
            assert!(
                warnings.iter().any(|w| w.contains(&format!("{name:?}"))),
                "{name}: {warnings:?}"
            );
        }
        assert!(
            warnings
                .iter()
                .all(|w| w.contains("remove the later steps from playbooks.yaml")),
            "{warnings:?}"
        );
    }

    #[test]
    fn single_step_playbooks_do_not_warn_about_unexecuted_steps() {
        let playbooks = Playbooks {
            playbooks: vec![valid_playbook()],
        };
        assert!(playbooks.unexecuted_steps_warnings().is_empty());
    }

    #[test]
    fn playbook_correlation_bounds_apply_to_load_and_edit() {
        for (field, value) in [
            ("min_sources", "0"),
            ("confidence_threshold", ".nan"),
            ("confidence_threshold", ".inf"),
            ("confidence_threshold", "-.inf"),
            ("confidence_threshold", "-0.01"),
            ("confidence_threshold", "1.01"),
        ] {
            let yaml = format!(
                "playbooks: [{{name: edge, match: {{vector: udp_flood}}, \
                 correlation: {{{field}: {value}}}, steps: [{{action: discard, ttl_seconds: 60}}]}}]"
            );
            let parsed: Playbooks = crate::config::parse_yaml(&yaml).unwrap();
            for error in [
                parsed.validate().join("; "),
                Playbooks::from_yaml(&yaml).unwrap_err().to_string(),
            ] {
                assert!(
                    error.contains("edge") && error.contains(field),
                    "{yaml}: {error}"
                );
            }
        }
        for threshold in [0.0, 1.0] {
            let mut playbook = valid_playbook();
            playbook.correlation = Some(crate::correlation::PlaybookCorrelationOverride {
                min_sources: Some(1),
                confidence_threshold: Some(threshold),
                ..Default::default()
            });
            let books = Playbooks {
                playbooks: vec![playbook],
            };
            assert!(books.validate().is_empty());
            Playbooks::from_yaml(&serde_saphyr::to_string(&books).unwrap()).unwrap();
        }
    }

    #[test]
    fn test_validate_valid_playbooks() {
        let pb = Playbooks {
            playbooks: vec![valid_playbook()],
        };
        assert!(pb.validate().is_empty());
    }

    #[test]
    fn shipped_playbooks_cover_every_fastnetmon_vector_without_destination_ports() {
        let playbooks: Playbooks =
            crate::config::parse_yaml(include_str!("../../configs/playbooks.yaml")).unwrap();
        assert!(playbooks.validate().is_empty());
        // Every shipped playbook is one step, so startup has nothing to warn
        // about and no default install carries steps that never run.
        assert!(
            playbooks.unexecuted_steps_warnings().is_empty(),
            "{:?}",
            playbooks.unexecuted_steps_warnings()
        );
        // The notify script sends no top_dst_ports, so a vector without a
        // port-independent playbook would silently stop at accepted_no_playbook.
        for vector in [
            AttackVector::UdpFlood,
            AttackVector::SynFlood,
            AttackVector::AckFlood,
            AttackVector::IcmpFlood,
            AttackVector::Unknown,
        ] {
            assert!(
                playbooks
                    .find_playbook(&PlaybookQuery {
                        vector,
                        scope: EventScope::Host,
                        has_ports: false,
                        source: "fastnetmon",
                        customer_id: None,
                        service_id: None,
                        pps: None,
                        bps: None,
                    })
                    .is_some(),
                "no shipped playbook for {vector}"
            );
        }
    }

    #[test]
    fn test_validate_empty_playbooks() {
        let pb = Playbooks { playbooks: vec![] };
        let errors = pb.validate();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("at least one playbook"));
    }

    #[test]
    fn test_validate_duplicate_names() {
        let mut p1 = valid_playbook();
        let mut p2 = valid_playbook();
        p1.name = "dup".to_string();
        p2.name = "dup".to_string();
        p2.match_criteria.vector = AttackVector::SynFlood;
        let pb = Playbooks {
            playbooks: vec![p1, p2],
        };
        let errors = pb.validate();
        assert!(errors.iter().any(|e| e.contains("duplicate name")));
    }

    #[test]
    fn test_validate_empty_steps() {
        let mut p = valid_playbook();
        p.steps.clear();
        let pb = Playbooks { playbooks: vec![p] };
        let errors = pb.validate();
        assert!(errors.iter().any(|e| e.contains("at least one step")));
    }

    #[test]
    fn test_validate_police_requires_rate() {
        let mut p = valid_playbook();
        p.steps[0].rate_bps = None;
        let pb = Playbooks { playbooks: vec![p] };
        let errors = pb.validate();
        assert!(errors.iter().any(|e| e.contains("requires rate_bps")));
    }

    #[test]
    fn action_validation_covers_load_save_and_later_steps() {
        for (action, rate) in [
            (PlaybookAction::Police, None),
            (PlaybookAction::Police, Some(0)),
            (PlaybookAction::Police, Some(16_777_217)),
            (PlaybookAction::Police, Some(u64::MAX)),
            (PlaybookAction::Discard, Some(0)),
            (PlaybookAction::Discard, Some(8)),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("playbooks.yaml");
            let original = Playbooks {
                playbooks: vec![valid_playbook()],
            };
            original.save(&path).unwrap();
            let original_bytes = std::fs::read(&path).unwrap();
            let mut invalid = original;
            let mut step = invalid.playbooks[0].steps[0].clone();
            step.action = Some(action);
            step.rate_bps = rate;
            invalid.playbooks[0].steps.push(step);
            assert!(!invalid.validate().is_empty());
            assert!(invalid.save(&path).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), original_bytes);
            assert!(!path.with_extension("yaml.bak").exists());
            std::fs::write(&path, serde_saphyr::to_string(&invalid).unwrap()).unwrap();
            assert!(
                Playbooks::load(&path)
                    .unwrap_err()
                    .to_string()
                    .contains("step[1]")
            );
        }
        for rate in [1, 7, 8, 9, 16_777_216, 16_777_218, 1_000_000_000] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("playbooks.yaml");
            let mut valid = Playbooks {
                playbooks: vec![valid_playbook()],
            };
            valid.playbooks[0].steps[0].rate_bps = Some(rate);
            assert!(valid.validate().is_empty());
            valid.save(&path).unwrap();
            assert_eq!(
                Playbooks::load(&path).unwrap().playbooks[0].steps[0].rate_bps,
                Some(rate)
            );
        }
    }

    #[test]
    fn blackhole_step_parses_and_refuses_a_rate() {
        let yaml = |extra: &str| {
            format!(
                "playbooks:\n  - name: rtbh\n    match:\n      vector: udp_flood\n    steps:\n      - action: blackhole\n        ttl_seconds: 1800\n{extra}"
            )
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        std::fs::write(&path, yaml("")).unwrap();
        let loaded = Playbooks::load(&path).unwrap();
        let step = &loaded.playbooks[0].steps[0];
        assert_eq!(step.action, Some(PlaybookAction::Blackhole));
        assert_eq!(
            step.flowspec_action().unwrap().action_type,
            ActionType::Blackhole
        );
        assert!(loaded.validate().is_empty());
        loaded.save(&path).unwrap();
        // A rate is refused on load, validation and save.
        std::fs::write(&path, yaml("        rate_bps: 1000000\n")).unwrap();
        let error = Playbooks::load(&path).unwrap_err().to_string();
        assert!(
            error.contains("blackhole step takes no rate_bps"),
            "{error}"
        );
        let mut invalid = loaded.clone();
        invalid.playbooks[0].steps[0].rate_bps = Some(1_000_000);
        assert!(invalid.validate()[0].contains("takes no rate_bps"));
        assert!(invalid.save(&path).is_err());
        // An unknown action is refused.
        std::fs::write(&path, yaml("").replace("blackhole", "rtbh")).unwrap();
        assert!(Playbooks::load(&path).is_err());
    }

    /// An unknown key at any playbook level is refused on load and named: an
    /// ignored `match.detector` would apply a detector-scoped playbook to every
    /// detector.
    #[test]
    fn load_refuses_and_names_unknown_keys_at_every_level() {
        let base = "playbooks:\n  - name: udp\n    match:\n      vector: udp_flood\n      scope: prefix\n    correlation:\n      min_sources: 2\n    steps:\n      - action: police\n        rate_bps: 5000000\n        ttl_seconds: 120\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        std::fs::write(&path, base).unwrap();
        Playbooks::load(&path).unwrap();
        for (anchor, key) in [
            ("        ttl_seconds: 120\n", "default_playbook: {}\n"),
            ("  - name: udp\n", "    description: scoped\n"),
            ("      vector: udp_flood\n", "      detector: fastnetmon\n"),
            ("      vector: udp_flood\n", "      protocol: udp\n"),
            ("      min_sources: 2\n", "      min_source: 3\n"),
            ("        ttl_seconds: 120\n", "        ttl: 60\n"),
        ] {
            let name = key.trim().split(':').next().unwrap();
            let yaml = base.replacen(anchor, &format!("{anchor}{key}"), 1);
            std::fs::write(&path, &yaml).unwrap();
            let error = Playbooks::load(&path).unwrap_err().to_string();
            assert!(
                error.contains(&format!("unknown field `{name}`")),
                "{name}: {error}"
            );
        }
    }

    /// Negative control: the released `PlaybookMatch` shape, without
    /// `deny_unknown_fields`, accepts `detector:` and drops it.
    #[test]
    fn released_match_shape_silently_accepted_an_unknown_key() {
        #[derive(Debug, Deserialize)]
        #[allow(dead_code, reason = "fixture mirrors the released schema")]
        struct ReleasedMatch {
            vector: AttackVector,
            #[serde(default)]
            require_top_ports: bool,
        }
        let yaml = "vector: udp_flood\ndetector: fastnetmon\n";
        crate::config::parse_yaml::<ReleasedMatch>(yaml).unwrap();
        let error = crate::config::parse_yaml::<PlaybookMatch>(yaml)
            .unwrap_err()
            .to_string();
        assert!(error.contains("unknown field `detector`"), "{error}");
    }

    #[test]
    fn playbook_rules_cannot_select_icmp_type_or_code() {
        for field in ["icmp_type: 8", "icmp_code: 0"] {
            let yaml = format!(
                "playbooks:\n  - name: amp\n    match: {{vector: udp_amplification}}\n    steps:\n      - ttl_seconds: 300\n        rules:\n          - match: {{src_ports: [53], {field}}}\n            action: discard\n"
            );
            let error = Playbooks::from_yaml(&yaml).unwrap_err().to_string();
            let name = field.split(':').next().unwrap();
            assert!(
                error.contains(&format!("unknown field `{name}`")),
                "{field}: {error}"
            );
        }
    }

    /// A blackhole drops all traffic, so it never combines with `rules` or an
    /// amplification playbook, on load, validation and save.
    #[test]
    fn blackhole_never_combines_with_rules_or_amplification() {
        let rule =
            "        rules:\n          - match: {src_ports: [123]}\n            action: ACTION\n";
        let playbook = |vector: &str, step: &str| {
            format!(
                "playbooks:\n  - name: rtbh\n    match:\n      vector: {vector}\n    steps:\n      - ttl_seconds: 600\n{step}"
            )
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        for (yaml, expected) in [
            (
                playbook(
                    "udp_amplification",
                    &format!(
                        "        action: blackhole\n{}",
                        rule.replace("ACTION", "discard")
                    ),
                ),
                "an action or rules, not both",
            ),
            (
                playbook("udp_amplification", &rule.replace("ACTION", "blackhole")),
                "a rule cannot blackhole",
            ),
            (
                playbook("udp_amplification", "        action: blackhole\n"),
                "not valid in udp_amplification playbooks",
            ),
        ] {
            std::fs::write(&path, &yaml).unwrap();
            let error = Playbooks::load(&path).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
            let parsed: Playbooks = crate::config::parse_yaml(&yaml).unwrap();
            assert!(
                parsed.validate().iter().any(|e| e.contains(expected)),
                "{expected}"
            );
            assert!(parsed.save(dir.path().join("saved.yaml")).is_err());
        }
        // Negative control: the same rule with a FlowSpec action, and a blackhole
        // step in another vector, both load.
        std::fs::write(
            &path,
            playbook("udp_amplification", &rule.replace("ACTION", "discard")),
        )
        .unwrap();
        Playbooks::load(&path).unwrap();
        std::fs::write(&path, playbook("udp_flood", "        action: blackhole\n")).unwrap();
        Playbooks::load(&path).unwrap();
    }

    #[test]
    fn test_validate_ttl_bounds() {
        let mut p = valid_playbook();
        p.steps[0].ttl_seconds = 0;
        let pb = Playbooks { playbooks: vec![p] };
        let errors = pb.validate();
        assert!(errors.iter().any(|e| e.contains("ttl_seconds")));

        let mut p2 = valid_playbook();
        p2.steps[0].ttl_seconds = 86401;
        let pb2 = Playbooks {
            playbooks: vec![p2],
        };
        assert!(!pb2.validate().is_empty());
    }

    #[test]
    fn test_validate_confidence_bounds() {
        let mut p = valid_playbook();
        p.steps.push(PlaybookStep {
            action: Some(PlaybookAction::Discard),
            rate_bps: None,
            ttl_seconds: 300,
            require_confidence_at_least: Some(1.5),
            require_persistence_seconds: None,
            rules: Vec::new(),
        });
        let pb = Playbooks { playbooks: vec![p] };
        let errors = pb.validate();
        assert!(errors.iter().any(|e| e.contains("confidence")));
    }

    #[test]
    fn test_validate_first_step_no_escalation() {
        let mut p = valid_playbook();
        p.steps[0].require_confidence_at_least = Some(0.5);
        let pb = Playbooks { playbooks: vec![p] };
        let errors = pb.validate();
        assert!(errors.iter().any(|e| e.contains("first step")));
    }

    #[test]
    fn test_save_and_load_roundtrip() {
        let pb = Playbooks {
            playbooks: vec![valid_playbook()],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        pb.save(&path).unwrap();
        let loaded = Playbooks::load(&path).unwrap();
        assert_eq!(loaded.playbooks.len(), 1);
        assert_eq!(loaded.playbooks[0].name, "test_playbook");
    }

    #[test]
    fn test_save_creates_backup() {
        let pb = Playbooks {
            playbooks: vec![valid_playbook()],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        // First save (no backup yet)
        pb.save(&path).unwrap();
        assert!(!dir.path().join("playbooks.yaml.bak").exists());
        // Second save creates backup
        pb.save(&path).unwrap();
        assert!(dir.path().join("playbooks.yaml.bak").exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_save_rejects_symlink_target() {
        use std::os::unix::fs::symlink;

        let pb = Playbooks {
            playbooks: vec![valid_playbook()],
        };
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.yaml");
        std::fs::write(&target, "playbooks: []").unwrap();
        let link = dir.path().join("playbooks.yaml");
        symlink(&target, &link).unwrap();

        assert!(pb.save(&link).is_err());
    }

    #[test]
    fn test_playbook_without_correlation_override() {
        let yaml = r#"
playbooks:
  - name: test
    match:
      vector: udp_flood
    steps:
      - action: police
        rate_bps: 5000000
        ttl_seconds: 120
"#;
        let playbooks: Playbooks = crate::config::parse_yaml(yaml).unwrap();
        assert!(playbooks.playbooks[0].correlation.is_none());
    }

    #[test]
    fn test_playbook_with_correlation_override() {
        let yaml = r#"
playbooks:
  - name: corroborated_udp
    match:
      vector: udp_flood
    correlation:
      min_sources: 2
      confidence_threshold: 0.7
    steps:
      - action: police
        rate_bps: 5000000
        ttl_seconds: 120
"#;
        let playbooks: Playbooks = crate::config::parse_yaml(yaml).unwrap();
        let corr = playbooks.playbooks[0].correlation.as_ref().unwrap();
        assert_eq!(corr.min_sources, Some(2));
        assert_eq!(corr.confidence_threshold, Some(0.7));
    }

    #[test]
    fn test_playbook_with_partial_correlation_override() {
        let yaml = r#"
playbooks:
  - name: partial_override
    match:
      vector: syn_flood
    correlation:
      min_sources: 3
    steps:
      - action: discard
        ttl_seconds: 300
"#;
        let playbooks: Playbooks = crate::config::parse_yaml(yaml).unwrap();
        let corr = playbooks.playbooks[0].correlation.as_ref().unwrap();
        assert_eq!(corr.min_sources, Some(3));
        assert_eq!(corr.confidence_threshold, None);
    }

    #[test]
    fn test_playbook_roundtrip_with_correlation() {
        use crate::correlation::PlaybookCorrelationOverride;

        let pb = Playbooks {
            playbooks: vec![Playbook {
                name: "test_corr".to_string(),
                match_criteria: PlaybookMatch {
                    vector: AttackVector::UdpFlood,
                    require_top_ports: false,
                    scope: Default::default(),
                    ..PlaybookMatch::new(AttackVector::UdpFlood)
                },
                correlation: Some(PlaybookCorrelationOverride {
                    min_sources: Some(2),
                    confidence_threshold: Some(0.8),
                    ..Default::default()
                }),
                mode: None,
                unban_hold_seconds: None,
                steps: vec![PlaybookStep {
                    action: Some(PlaybookAction::Police),
                    rate_bps: Some(5_000_000),
                    ttl_seconds: 120,
                    require_confidence_at_least: None,
                    require_persistence_seconds: None,
                    rules: Vec::new(),
                }],
            }],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        pb.save(&path).unwrap();
        let loaded = Playbooks::load(&path).unwrap();
        let corr = loaded.playbooks[0].correlation.as_ref().unwrap();
        assert_eq!(corr.min_sources, Some(2));
        assert_eq!(corr.confidence_threshold, Some(0.8));
    }

    fn amplification(rules: &str) -> String {
        format!(
            "playbooks:\n  - name: amp\n    match: {{vector: udp_amplification}}\n    steps:\n      - ttl_seconds: 300\n        rules:\n{rules}"
        )
    }

    /// Parse, then the load/save check; errors from either are returned.
    fn check(yaml: &str) -> std::result::Result<Playbooks, String> {
        let playbooks: Playbooks = crate::config::parse_yaml(yaml).map_err(|e| e.to_string())?;
        let errors = playbooks.validate();
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(playbooks)
    }

    /// The commented examples in the shipped playbooks.yaml, uncommented.
    fn shipped_examples() -> Vec<String> {
        let shipped = include_str!("../../configs/playbooks.yaml");
        let mut examples = Vec::new();
        let mut current: Option<String> = None;
        for line in shipped.lines() {
            match (&mut current, line.strip_prefix("  # ")) {
                (None, Some(rest)) if rest.starts_with("- name:") => {
                    current = Some(format!("playbooks:\n  {rest}\n"));
                }
                (Some(example), Some(rest)) => example.push_str(&format!("  {rest}\n")),
                (Some(_), None) => examples.extend(current.take()),
                (None, None) => {}
                (None, Some(_)) => {}
            }
        }
        examples.extend(current);
        examples
    }

    #[test]
    fn shipped_amplification_examples_load_once_uncommented() {
        // The active shipped file has no multi-rule step, so default installs,
        // the dashboard editor and older releases see no change.
        let active: Playbooks =
            crate::config::parse_yaml(include_str!("../../configs/playbooks.yaml")).unwrap();
        assert!(
            active
                .playbooks
                .iter()
                .all(|p| p.steps.iter().all(|s| s.rules.is_empty()))
        );
        let examples = shipped_examples();
        assert_eq!(examples.len(), 2);
        let settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        let mut opted_in = settings.guardrails.clone();
        opted_in.allow_fragment_match = true;
        opted_in.allow_packet_length_match = true;
        for (example, flag) in examples
            .iter()
            .zip(["allow_fragment_match", "allow_packet_length_match"])
        {
            let playbooks = check(example).unwrap();
            assert_eq!(
                playbooks.playbooks[0].match_criteria.vector,
                AttackVector::UdpAmplification
            );
            // Shipped settings leave the opt-in off, so the example says to set it.
            let errors =
                playbooks.check_match_settings(&settings.guardrails, FlowSpecMatchSupport::ALL);
            assert!(errors.len() == 1 && errors[0].contains(flag), "{errors:?}");
            assert!(
                playbooks
                    .check_match_settings(&opted_in, FlowSpecMatchSupport::ALL)
                    .is_empty()
            );
        }
        // Decisions recorded: the source-port rule discards, fragments are policed.
        let rules = &check(&examples[0]).unwrap().playbooks[0].steps[0].rules;
        assert_eq!(
            rules[0].match_criteria.src_ports,
            Some(SrcPortsSpec::FromEvent(FromEvent::FromEvent))
        );
        assert_eq!(rules[0].action, PlaybookAction::Discard);
        assert_eq!(
            rules[1].match_criteria.fragment,
            Some(FragmentMatch::NonFirst)
        );
        assert_eq!(rules[1].action, PlaybookAction::Police);
    }

    #[test]
    fn rules_steps_fail_closed_at_load_and_save() {
        let valid = [
            "          - match: {src_ports: from_event}\n            action: discard\n",
            "          - match: {src_ports: [11211, 11211]}\n            action: discard\n",
            "          - match: {src_ports: [11211], packet_length: {min: 1000, max: 65535}}\n            action: discard\n",
            "          - match: {fragment: non_first}\n            action: police\n            rate_bps: 1000000\n",
        ];
        for rules in valid {
            let playbooks = check(&amplification(rules)).unwrap();
            // Save and load keep the step byte for byte.
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("playbooks.yaml");
            playbooks.save(&path).unwrap();
            let loaded = Playbooks::load(&path).unwrap();
            assert_eq!(
                serde_json::to_value(&loaded).unwrap(),
                serde_json::to_value(&playbooks).unwrap()
            );
        }
        let invalid = [
            (
                "          - match: {}\n            action: discard\n",
                "needs src_ports",
            ),
            (
                "          - match: {src_ports: []}\n            action: discard\n",
                "must not be empty",
            ),
            (
                "          - match: {src_ports: from_event, fragment: non_first}\n            action: discard\n",
                "cannot share a rule",
            ),
            (
                "          - match: {packet_length: {min: 1000, max: 65535}}\n            action: discard\n",
                "requires source ports",
            ),
            // Valid for IPv4 (floor 28) but not for IPv6 (floor 48).
            (
                "          - match: {src_ports: [123], packet_length: {min: 40, max: 65535}}\n            action: discard\n",
                "2001:db8::1/128",
            ),
            (
                "          - match: {src_ports: from_event}\n            action: police\n",
                "requires rate_bps",
            ),
            // Unknown keys fail closed: ignoring them would widen the rule.
            (
                "          - match: {src_ports: from_event, dst_ports: [80]}\n            action: discard\n",
                "dst_ports",
            ),
            (
                "          - match: {src_ports: from_event}\n            action: discard\n            ttl_seconds: 5\n",
                "ttl_seconds",
            ),
            (
                "          - match: {src_ports: any}\n            action: discard\n",
                "untagged enum SrcPortsSpec",
            ),
        ];
        for (rules, expected) in invalid {
            let error = check(&amplification(rules)).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
        // Step shape: rules replace the action, only under udp_amplification.
        let rules = "        rules:\n          - match: {src_ports: from_event}\n            action: discard\n";
        for (vector, step, expected) in [
            ("udp_flood", rules.to_string(), "only in udp_amplification"),
            (
                "udp_amplification",
                format!("        action: discard\n{rules}"),
                "not both",
            ),
            (
                "udp_amplification",
                "        rate_bps: 5\n".to_string() + rules,
                "each rule",
            ),
            (
                "udp_amplification",
                String::new(),
                "needs an action or rules",
            ),
        ] {
            let yaml = format!(
                "playbooks:\n  - name: p\n    match: {{vector: {vector}}}\n    steps:\n      - ttl_seconds: 300\n{step}"
            );
            let error = check(&yaml).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
            // Save refuses too, leaving nothing on disk.
            if let Ok(playbooks) = crate::config::parse_yaml::<Playbooks>(&yaml) {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("playbooks.yaml");
                assert!(playbooks.save(&path).is_err());
                assert!(!path.exists());
            }
        }
    }

    #[test]
    fn match_settings_refuse_opt_ins_port_caps_and_unsupported_speakers() {
        let yaml = amplification(
            "          - match: {fragment: non_first}\n            action: police\n            rate_bps: 1000000\n          - match: {src_ports: [1, 2, 3, 4, 5, 6], packet_length: {min: 100, max: 200}}\n            action: discard\n          - match: {src_ports: from_event}\n            action: discard\n",
        );
        let playbooks = check(&yaml).unwrap();
        let mut guardrails: crate::config::GuardrailsConfig =
            crate::config::parse_yaml("{}").unwrap();
        let errors = playbooks.check_match_settings(&guardrails, FlowSpecMatchSupport::ALL);
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(errors[0].contains("rule[0]: fragment needs guardrails.allow_fragment_match"));
        assert!(errors[1].contains("rule[1]: packet_length needs"));
        assert!(errors[2].contains("rule[1]: src_ports has 6 ports; guardrails.max_ports is 5"));
        // Accepting control: opted in and within the cap.
        guardrails.allow_fragment_match = true;
        guardrails.allow_packet_length_match = true;
        guardrails.max_ports = 6;
        assert!(
            playbooks
                .check_match_settings(&guardrails, FlowSpecMatchSupport::ALL)
                .is_empty()
        );
        // A speaker that cannot encode a component refuses every rule using it,
        // including from_event, whose ports are only known per event.
        let errors = playbooks.check_match_settings(&guardrails, FlowSpecMatchSupport::default());
        assert_eq!(errors.len(), 4, "{errors:?}");
        assert!(errors.iter().all(|e| e.contains("cannot encode")));
        assert!(errors[1].contains(
            "rule[1]: invalid request: the selected speaker cannot encode the source port match"
        ));
        assert!(errors[2].contains(
            "rule[1]: invalid request: the selected speaker cannot encode the packet length match"
        ));
        let legacy: Playbooks =
            crate::config::parse_yaml(include_str!("../../configs/playbooks.yaml")).unwrap();
        assert!(
            legacy
                .check_match_settings(&guardrails, FlowSpecMatchSupport::default())
                .is_empty()
        );
    }

    /// Older binaries must refuse rather than widen: their step requires
    /// `action`, and their vector enum lacks `udp_amplification`. These mirror
    /// the shapes released before multi-rule steps.
    #[test]
    fn older_binary_shapes_refuse_rules_and_the_new_vector() {
        #[derive(Debug, Deserialize)]
        #[allow(dead_code, reason = "fixture mirrors the released schema")]
        struct OldPlaybooks {
            playbooks: Vec<OldPlaybook>,
        }
        #[derive(Debug, Deserialize)]
        #[allow(dead_code, reason = "fixture mirrors the released schema")]
        struct OldPlaybook {
            name: String,
            #[serde(rename = "match")]
            match_criteria: OldMatch,
            steps: Vec<OldStep>,
        }
        #[derive(Debug, Deserialize)]
        #[allow(dead_code, reason = "fixture mirrors the released schema")]
        struct OldMatch {
            vector: OldVector,
        }
        #[derive(Debug, Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum OldVector {
            UdpFlood,
            SynFlood,
            AckFlood,
            IcmpFlood,
            Unknown,
        }
        #[derive(Debug, Deserialize)]
        #[allow(dead_code, reason = "fixture mirrors the released schema")]
        struct OldStep {
            action: PlaybookAction,
            ttl_seconds: u32,
        }
        for example in shipped_examples() {
            check(&example).unwrap();
            let error = crate::config::parse_yaml::<OldPlaybooks>(&example)
                .unwrap_err()
                .to_string();
            assert!(error.contains("udp_amplification"), "{error}");
            // Even under an old vector, a rules step has no action and is refused.
            let renamed = example.replace("vector: udp_amplification", "vector: udp_flood");
            let error = crate::config::parse_yaml::<OldPlaybooks>(&renamed)
                .unwrap_err()
                .to_string();
            assert!(error.contains("action"), "{error}");
        }
        // Control: the old shape reads the active shipped file and what this
        // binary saves for legacy steps.
        let shipped = include_str!("../../configs/playbooks.yaml");
        crate::config::parse_yaml::<OldPlaybooks>(shipped).unwrap();
        let legacy: Playbooks = crate::config::parse_yaml(shipped).unwrap();
        let saved = serde_saphyr::to_string(&legacy).unwrap();
        crate::config::parse_yaml::<OldPlaybooks>(&saved).unwrap();
    }
}

#[cfg(test)]
mod unban_hold_config_tests {
    use super::*;

    fn permissive_speaker() -> crate::bgp::SpeakerCapabilities {
        crate::bgp::SpeakerCapabilities {
            rule_reader: false,
            peer_observer: false,
            daemon_health: false,
            blackhole: false,
            blackhole_lease: true,
            blackhole_export: false,
            flowspec_export: false,
            flowspec_match: FlowSpecMatchSupport::ALL,
        }
    }

    fn settings() -> crate::config::Settings {
        crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap()
    }

    fn playbooks(hold: Option<u32>, ttl: u32) -> Playbooks {
        let hold = hold.map_or_else(String::new, |value| {
            format!("    unban_hold_seconds: {value}\n")
        });
        crate::config::parse_yaml(&format!(
            "playbooks:\n  - name: drop\n    match: {{vector: udp_flood}}\n{hold}    steps:\n      - {{action: discard, ttl_seconds: {ttl}}}\n"
        ))
        .unwrap()
    }

    #[test]
    fn an_override_above_the_first_step_is_refused_by_name() {
        let errors = playbooks(Some(301), 300).check_settings(&settings(), permissive_speaker());
        assert!(
            errors
                .iter()
                .any(|error| error.contains("playbook \"drop\"")
                    && error.contains("unban_hold_seconds 301")),
            "{errors:?}"
        );
        assert!(
            playbooks(Some(300), 300)
                .check_settings(&settings(), permissive_speaker())
                .is_empty()
        );
    }

    #[test]
    fn a_blackhole_override_must_also_fit_the_blackhole_ttl_cap() {
        let mut settings = settings();
        settings.blackhole.max_ttl_seconds = 200;
        let mut playbooks = playbooks(Some(200), 300);
        playbooks.playbooks[0].steps[0].action = Some(PlaybookAction::Blackhole);
        assert!(playbooks.unban_hold_errors(&settings).is_empty());
        playbooks.playbooks[0].unban_hold_seconds = Some(201);
        let errors = playbooks.unban_hold_errors(&settings);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("exceeds blackhole.max_ttl_seconds 200"));
    }

    #[test]
    fn an_inherited_global_above_the_step_warns_without_refusing() {
        let mut settings = settings();
        settings.timers.unban_hold_seconds = 301;
        let playbooks = playbooks(None, 300);
        assert!(
            playbooks
                .check_settings(&settings, permissive_speaker())
                .is_empty()
        );
        let warnings = playbooks.unban_hold_warnings(&settings);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("playbook \"drop\""));
    }
}

#[cfg(test)]
mod matcher_tests {
    use super::*;

    fn parsed(yaml: &str) -> Playbooks {
        crate::config::parse_yaml(yaml).unwrap()
    }

    /// One police playbook per `(name, match)` pair, in order.
    fn ordered(entries: &[(&str, &str)]) -> String {
        entries.iter().fold("playbooks:\n".into(), |yaml, (name, criteria)| {
            format!(
                "{yaml}  - name: {name}\n    match: {{vector: udp_flood{criteria}}}\n    steps:\n      - {{action: police, rate_bps: 5000000, ttl_seconds: 120}}\n"
            )
        })
    }

    fn query() -> PlaybookQuery<'static> {
        PlaybookQuery {
            vector: AttackVector::UdpFlood,
            scope: EventScope::Host,
            has_ports: false,
            source: "fastnetmon",
            customer_id: Some("cust"),
            service_id: Some("svc"),
            pps: Some(1000),
            bps: Some(2000),
        }
    }

    /// Every supplied field must match exactly; floors are inclusive and a
    /// missing or negative measurement never reaches one, not even 0.
    #[test]
    fn matchers_are_exact_inclusive_and_all_required() {
        let base = query();
        let none = PlaybookQuery {
            customer_id: None,
            service_id: None,
            pps: None,
            bps: None,
            ..base
        };
        let negative = PlaybookQuery {
            pps: Some(-1),
            ..base
        };
        for (criteria, event, selected) in [
            ("", none, true),
            (", source: fastnetmon", base, true),
            (", source: FastNetMon", base, false),
            (", source: fastnet", base, false),
            (", customer_id: cust", base, true),
            (", customer_id: other", base, false),
            (", customer_id: cust", none, false),
            (", service_id: svc", base, true),
            (", service_id: other", base, false),
            (", service_id: svc", none, false),
            (", min_pps: 1000", base, true),
            (", min_pps: 1001", base, false),
            (", min_bps: 2000", base, true),
            (", min_bps: 2001", base, false),
            (", min_pps: 0", none, false),
            (", min_bps: 0", none, false),
            (", min_pps: 0", negative, false),
            (", min_pps: 9007199254740991", base, false),
            (
                ", source: fastnetmon, customer_id: cust, service_id: svc, min_pps: 1000, min_bps: 2000",
                base,
                true,
            ),
            (
                ", source: fastnetmon, customer_id: cust, service_id: svc, min_pps: 1000, min_bps: 2001",
                base,
                false,
            ),
        ] {
            let books = Playbooks::from_yaml(&ordered(&[("only", criteria)])).unwrap();
            assert_eq!(
                books.find_playbook(&event).is_some(),
                selected,
                "{criteria} {event:?}"
            );
        }
    }

    /// File order decides, never how narrow an entry is.
    #[test]
    fn the_first_match_in_file_order_wins() {
        let books = Playbooks::from_yaml(&ordered(&[
            ("large", ", min_pps: 500"),
            ("customer", ", customer_id: cust, min_pps: 100"),
            ("default", ""),
        ]))
        .unwrap();
        let name = |event: PlaybookQuery<'_>| books.find_playbook(&event).unwrap().name.clone();
        assert_eq!(name(query()), "large");
        assert_eq!(
            name(PlaybookQuery {
                pps: Some(499),
                ..query()
            }),
            "customer"
        );
        assert_eq!(
            name(PlaybookQuery {
                pps: None,
                ..query()
            }),
            "default"
        );
    }

    /// An entry an earlier one covers is refused on load, validation and save,
    /// and the error names both. Overlap without coverage loads.
    #[test]
    fn a_covered_playbook_is_refused_and_names_both() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        for (first, second) in [
            ("", ""),
            ("", ", require_top_ports: true"),
            ("", ", source: fastnetmon, min_bps: 0"),
            (", source: a", ", source: a, customer_id: c"),
            (", customer_id: c", ", customer_id: c, service_id: s"),
            (", min_pps: 100", ", min_pps: 100"),
            (", min_pps: 100", ", min_pps: 101, min_bps: 5"),
        ] {
            let yaml = ordered(&[("wide", first), ("dead", second)]);
            let expected = "playbook[1] (\"dead\") can never be selected: playbook[0] (\"wide\") comes first and matches every event it matches; remove one, move \"dead\" first or narrow \"wide\"";
            assert_eq!(
                Playbooks::from_yaml(&yaml).unwrap_err().to_string(),
                expected,
                "{first} / {second}"
            );
            assert_eq!(parsed(&yaml).validate(), [expected]);
            assert!(parsed(&yaml).save(&path).is_err());
            assert!(!path.exists());
        }
        for (first, second) in [
            (", require_top_ports: true", ""),
            (", scope: prefix", ""),
            (", source: a", ", source: b"),
            (", source: a", ""),
            (", source: a", ", customer_id: a"),
            (", customer_id: c", ", service_id: s"),
            (", service_id: s", ""),
            (", service_id: s", ", service_id: t"),
            (", min_bps: 101", ", min_bps: 100"),
            (", min_bps: 101", ""),
            (", min_pps: 101", ", min_pps: 100"),
            // A floor of 0 still needs a value.
            (", min_pps: 0", ""),
            (", min_pps: 0", ", min_bps: 100"),
        ] {
            let yaml = ordered(&[("first", first), ("second", second)]);
            Playbooks::from_yaml(&yaml).unwrap_or_else(|e| panic!("{first} / {second}: {e}"));
        }
    }

    /// Startup, reload, `--check` and save refuse exactly what `PUT` refuses.
    #[test]
    fn load_and_save_run_the_validator_of_the_api() {
        let valid = ordered(&[("only", "")]);
        let first_step = "{action: police, rate_bps: 5000000, ttl_seconds: 120}";
        let dir = tempfile::tempdir().unwrap();
        for yaml in [
            "playbooks: []\n".to_string(),
            valid.replace("name: only", "name: ''"),
            valid.replace("ttl_seconds: 120", "ttl_seconds: 0"),
            valid.replace("ttl_seconds: 120", "ttl_seconds: 86401"),
            valid.replace(
                first_step,
                "{action: discard, ttl_seconds: 60, require_persistence_seconds: 5}",
            ),
            valid.replace(&format!("\n      - {first_step}"), " []"),
            ordered(&[("same", ", min_pps: 5"), ("same", "")]),
        ] {
            let errors = parsed(&yaml).validate();
            assert_eq!(errors.len(), 1, "{yaml}: {errors:?}");
            assert_eq!(
                Playbooks::from_yaml(&yaml).unwrap_err().to_string(),
                errors[0]
            );
            let error = parsed(&yaml).save(dir.path().join("p.yaml")).unwrap_err();
            assert_eq!(error.to_string(), errors[0]);
        }
    }

    /// A matcher without a usable value never loads as "not set".
    #[test]
    fn empty_matcher_values_are_refused() {
        for key in ["source", "customer_id", "service_id", "min_pps", "min_bps"] {
            for value in ["", "~", "null", "''", "' '"] {
                let yaml = format!(
                    "playbooks:\n  - name: only\n    match:\n      vector: udp_flood\n      {key}: {value}\n    steps:\n      - {{action: police, rate_bps: 5000000, ttl_seconds: 120}}\n"
                );
                assert!(Playbooks::from_yaml(&yaml).is_err(), "{key}: {value:?}");
            }
            let json = serde_json::json!({"vector": "udp_flood", key: null});
            assert!(
                serde_json::from_value::<PlaybookMatch>(json).is_err(),
                "{key}"
            );
        }
        for value in ["-1", "1.5"] {
            let yaml = ordered(&[("only", &format!(", min_pps: {value}"))]);
            assert!(Playbooks::from_yaml(&yaml).is_err(), "{value}");
        }
    }

    /// The dashboard's numbers are exact only up to 2^53 - 1.
    #[test]
    fn a_floor_the_dashboard_would_round_is_refused() {
        for key in ["min_pps", "min_bps"] {
            let books = |floor: u64| parsed(&ordered(&[("only", &format!(", {key}: {floor}"))]));
            assert!(books(9007199254740991).validate().is_empty(), "{key}");
            for floor in [9007199254740992, 9007199254740993, u64::MAX] {
                assert_eq!(
                    books(floor).validate(),
                    [format!(
                        "playbook[0] (\"only\"): match.{key} must be at most 9007199254740991"
                    )]
                );
            }
        }
    }

    /// A customer or service the inventory lacks warns, and never refuses.
    #[test]
    fn an_unknown_customer_or_service_warns() {
        let (inventory, _) = Inventory::from_yaml(
            "customers:
  - {customer_id: a, name: A, prefixes: [203.0.113.0/24], services: [{service_id: dns, name: DNS}]}
  - {customer_id: b, name: B, prefixes: [198.51.100.0/24]}
",
        )
        .unwrap();
        for (criteria, expected) in [
            ("", None),
            (", source: gone", None),
            (", customer_id: b", None),
            (", service_id: dns", None),
            (", customer_id: a, service_id: dns", None),
            (
                ", customer_id: gone",
                Some("customer_id \"gone\", which inventory.yaml does not contain;"),
            ),
            (
                ", customer_id: gone, service_id: dns",
                Some("customer_id \"gone\", which inventory.yaml does not contain;"),
            ),
            (
                ", service_id: web",
                Some("service_id \"web\", which inventory.yaml does not contain;"),
            ),
            (
                ", customer_id: b, service_id: dns",
                Some(
                    "service_id \"dns\", which inventory.yaml does not contain for customer \"b\";",
                ),
            ),
        ] {
            let books = Playbooks::from_yaml(&ordered(&[("only", criteria)])).unwrap();
            let warnings = books.inventory_warnings(&inventory);
            assert_eq!(
                warnings.len(),
                usize::from(expected.is_some()),
                "{criteria}: {warnings:?}"
            );
            if let Some(expected) = expected {
                assert!(
                    warnings[0].starts_with(&format!("playbook \"only\" matches {expected}")),
                    "{warnings:?}"
                );
            }
        }
    }

    #[test]
    fn a_prefix_playbook_refuses_a_service() {
        let error = Playbooks::from_yaml(&ordered(&[("p", ", scope: prefix, service_id: s")]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot set service_id"), "{error}");
    }

    #[test]
    fn only_an_unbounded_discard_or_blackhole_warns() {
        let warnings = |criteria: &str, step: &str| {
            parsed(&ordered(&[("only", criteria)]).replace(
                "{action: police, rate_bps: 5000000, ttl_seconds: 120}",
                step,
            ))
            .catch_all_warnings()
        };
        const DISCARD: &str = "{action: discard, ttl_seconds: 60}";
        const BLACKHOLE: &str = "{action: blackhole, ttl_seconds: 60}";
        for step in [DISCARD, BLACKHOLE] {
            assert_eq!(warnings("", step).len(), 1);
            assert!(warnings("", step)[0].contains("\"only\""));
            for bounded in [
                ", min_pps: 1",
                ", min_bps: 1",
                ", source: a",
                ", customer_id: a",
                ", require_top_ports: true",
            ] {
                assert!(warnings(bounded, step).is_empty(), "{bounded}");
            }
        }
        let police = "{action: police, rate_bps: 5000000, ttl_seconds: 120}";
        assert!(warnings("", police).is_empty());
    }

    #[test]
    fn an_unknown_vector_playbook_that_drops_an_address_warns_once() {
        const DISCARD: &str = "{action: discard, ttl_seconds: 60}";
        const BLACKHOLE: &str = "{action: blackhole, ttl_seconds: 60}";
        const POLICE: &str = "{action: police, rate_bps: 5000000, ttl_seconds: 60}";
        let warnings = |vector: &str, extra: &str, mode: &str, steps: &str| {
            let books = parsed(&format!(
                "playbooks:\n  - name: only\n    mode: {mode}\n    match: {{vector: {vector}{extra}}}\n    steps: [{steps}]\n"
            ));
            let mut warnings = books.unknown_drop_warnings();
            warnings.extend(books.catch_all_warnings());
            warnings
        };
        for (step, takes) in [
            (
                DISCARD,
                "discard step takes the whole address offline unless the report lists destination ports;",
            ),
            (BLACKHOLE, "blackhole step takes the whole address offline;"),
        ] {
            // A floor or a customer bounds who is hit, not what is dropped.
            for extra in ["", ", min_pps: 1", ", customer_id: a", ", source: a"] {
                let found = warnings("unknown", extra, "enforce", step);
                assert_eq!(found.len(), 1, "{extra}: {found:?}");
                for part in ["playbook \"only\"", takes, "use a police step"] {
                    assert!(found[0].contains(part), "{part}: {found:?}");
                }
            }
            assert!(warnings("unknown", "", "observe", step).is_empty());
            assert!(warnings("icmp_flood", ", min_pps: 1", "enforce", step).is_empty());
            // Only the first step runs.
            let later = format!("{POLICE}, {step}");
            assert!(warnings("unknown", "", "enforce", &later).is_empty());
        }
        assert!(warnings("unknown", "", "enforce", POLICE).is_empty());
        // Every rule of this discard names ports; a blackhole ignores them.
        let ports = ", require_top_ports: true";
        assert!(warnings("unknown", ports, "enforce", DISCARD).is_empty());
        assert_eq!(warnings("unknown", ports, "enforce", BLACKHOLE).len(), 1);
        // Another vector keeps its own warning.
        let icmp = warnings("icmp_flood", "", "enforce", DISCARD);
        assert_eq!(icmp.len(), 1);
        assert!(icmp[0].contains("of any size from every source"));
        let shipped = Playbooks::from_yaml(include_str!("../../configs/playbooks.yaml")).unwrap();
        assert!(shipped.unknown_drop_warnings().is_empty());
    }

    /// Every playbooks.yaml this repository ships, or shipped, still loads.
    #[test]
    fn shipped_and_lab_playbooks_pass_the_validator() {
        for yaml in [
            include_str!("../../configs/playbooks.yaml"),
            include_str!("../../lab/interop/configs/playbooks.yaml"),
            include_str!("../../lab/interop/configs/playbooks-fastnetmon.yaml"),
            include_str!("../../tests/fixtures/playbooks/shipped-0.27.0.yaml"),
        ] {
            Playbooks::from_yaml(yaml).unwrap();
        }
    }

    #[test]
    fn nul_in_playbook_name_or_matchers_is_refused_without_echoing_it() {
        fn valid_playbook() -> Playbook {
            crate::config::parse_yaml::<Playbooks>(
                "playbooks:\n  - name: test\n    match: {vector: udp_flood}\n    steps:\n      - {action: police, rate_bps: 5000000, ttl_seconds: 120}\n",
            )
            .unwrap()
            .playbooks
            .remove(0)
        }
        let marker = "seed-nul-playbook";
        let bad = format!("name\0{marker}");
        let mut book = valid_playbook();
        book.name = format!("{}\0{}", "a".repeat(200), marker);
        let errors = Playbooks {
            playbooks: vec![book.clone()],
        }
        .validate();
        assert_eq!(
            errors,
            vec!["playbook[0]: name must not contain a NUL character"]
        );
        assert!(!errors.join("\n").contains(marker));
        let yaml = serde_json::to_string(&Playbooks {
            playbooks: vec![book],
        })
        .unwrap();
        let error = Playbooks::from_yaml(&yaml).unwrap_err().to_string();
        assert!(
            error.contains("playbook[0]: name must not contain a NUL character"),
            "{error}"
        );
        assert!(!error.contains(marker), "{error}");

        for key in ["source", "customer_id", "service_id"] {
            let mut book = valid_playbook();
            let value = Some(bad.clone());
            match key {
                "source" => book.match_criteria.source = value,
                "customer_id" => book.match_criteria.customer_id = value,
                "service_id" => book.match_criteria.service_id = value,
                _ => unreachable!(),
            }
            let errors = Playbooks {
                playbooks: vec![book],
            }
            .validate();
            assert_eq!(
                errors,
                vec![format!(
                    "playbook[0]: match.{key} must not contain a NUL character"
                )]
            );
            assert!(!errors.join("\n").contains(marker));
        }
    }

    #[test]
    fn matchers_survive_save_and_unset_ones_stay_out_of_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        let books = Playbooks::from_yaml(&ordered(&[
            (
                "large",
                ", source: a, customer_id: c, service_id: s, min_pps: 5, min_bps: 6",
            ),
            ("default", ""),
        ]))
        .unwrap();
        books.save(&path).unwrap();
        let loaded = Playbooks::load(&path).unwrap();
        let criteria = &loaded.playbooks[0].match_criteria;
        assert_eq!(criteria.source.as_deref(), Some("a"));
        assert_eq!(criteria.customer_id.as_deref(), Some("c"));
        assert_eq!(criteria.service_id.as_deref(), Some("s"));
        assert_eq!((criteria.min_pps, criteria.min_bps), (Some(5), Some(6)));
        let saved = std::fs::read_to_string(&path).unwrap();
        assert_eq!(saved.matches("min_pps").count(), 1, "{saved}");
    }
}
