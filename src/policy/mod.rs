use crate::config::{
    AmplificationConfig, EventScope, IpContext, Playbook, PlaybookQuery, PlaybookStep, Playbooks,
    SrcPortsSpec,
};

use crate::domain::{
    ActionParams, ActionType, AttackEvent, AttackVector, FlowSpecAction, MatchCriteria,
    MitigationIntent, PolicyFallback, PolicySelection, canonical_ports,
};
use crate::error::{GuardrailError, PrefixdError, Result};

mod observe;
mod preparation;
pub(crate) use observe::*;
pub(crate) use preparation::*;

#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct Attempt {
    vector: AttackVector,
    fallback_reason: Option<PolicyFallback>,
    entries: Vec<MatchEntry>,
    pub selected: Option<usize>,
    /// What the service's allowed ports removed. The preview reports it once,
    /// for the attempt that decided.
    #[serde(skip)]
    pub disallowed: Option<DisallowedPorts>,
}

/// Reported destination ports missing from the service's list for `protocol`.
#[derive(Debug, PartialEq)]
pub(crate) struct DisallowedPorts {
    pub protocol: &'static str,
    pub ports: Vec<u16>,
}

#[allow(
    dead_code,
    reason = "documentation-only schema enum for hand-built string fields"
)]
#[derive(serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MatchResult {
    Observing,
    Failed,
    Selected,
    Shadowed,
    NotReached,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct MatchEntry {
    playbook: String,
    #[schema(value_type = MatchResult)]
    result: &'static str,
    failure: Option<&'static str>,
    /// One-based position in file order.
    shadowed_by: Option<usize>,
}

/// One selected rule intent and the policy path that chose it.
#[derive(Debug, Clone)]
pub struct SelectedIntent {
    pub intent: MitigationIntent,
    pub selection: PolicySelection,
}

/// Policy output for one event: one intent per rule, admitted per rule (ADR 028).
#[derive(Debug)]
pub struct PolicyDecision {
    /// The vector the mitigations record: `udp_flood` when an amplification
    /// event fell back.
    pub vector: AttackVector,
    pub intents: Vec<SelectedIntent>,
    /// Eligible destinations beyond the detector selection limit, in report order.
    pub omitted_dst_ports: Vec<u16>,
    /// Port 0 was reported (fragments or unknown ports) and the selected rules
    /// match destination ports, which cannot cover non-first fragments.
    pub port_zero_reported: bool,
}

/// Destination ports reported by the detector, without port 0. Port 0 is the
/// detector convention for fragments or unknown ports, never a port a FlowSpec
/// rule can match.
fn reported_destination_ports(event: &AttackEvent) -> (Vec<u16>, bool) {
    let mut ports = event.top_dst_ports();
    let port_zero_reported = ports.contains(&0);
    ports.retain(|port| *port != 0);
    (ports, port_zero_reported)
}

pub(crate) const MAX_DETECTOR_DESTINATIONS: usize = 8;

/// Keep service-eligible ports in detector order until the cutoff. Repeats
/// cannot displace another port and are canonicalized later for small reports.
fn select_destinations(mut ports: Vec<u16>) -> (Vec<u16>, Vec<u16>) {
    if ports.len() <= MAX_DETECTOR_DESTINATIONS {
        return (ports, Vec::new());
    }
    let mut seen = std::collections::HashSet::new();
    ports.retain(|port| seen.insert(*port));
    let omitted = ports.split_off(ports.len().min(MAX_DETECTOR_DESTINATIONS));
    (ports, omitted)
}

/// Divide before admission, never redistributing an unsuccessful share.
/// Dividing by eight for the wire changes the exponent, not the significand.
pub(crate) fn police_share(rate: u64, count: usize) -> u64 {
    let share = rate / count as u64;
    let shift = (u64::BITS - share.leading_zeros()).saturating_sub(f32::MANTISSA_DIGITS);
    (share >> shift) << shift
}

struct IntentTimers {
    ttl_seconds: u32,
    unban_hold_seconds: u32,
}

pub struct PolicyEngine {
    playbooks: Playbooks,
    pop: String,
    default_ttl: u32,
    /// Global `timers.unban_hold_seconds` (ADR 036); a playbook may override it.
    unban_hold_seconds: u32,
    reflector_ports: Vec<u16>,
    max_ports: usize,
    log_dropped_ports: bool,
}

impl PolicyEngine {
    pub fn new(playbooks: Playbooks, pop: String, default_ttl: u32) -> Self {
        Self {
            playbooks,
            pop,
            default_ttl,
            unban_hold_seconds: 0,
            reflector_ports: AmplificationConfig::default().library_ports(),
            max_ports: crate::config::default_max_ports(),
            log_dropped_ports: true,
        }
    }

    /// The reflector-port library `from_event` rules intersect with, and the
    /// per-rule source-port cap (`guardrails.max_ports`) they are split by.
    pub fn with_amplification(mut self, reflector_ports: Vec<u16>, max_ports: usize) -> Self {
        self.reflector_ports = reflector_ports;
        self.max_ports = max_ports;
        self
    }

    /// Set the global detector-unban hold; a playbook override wins (ADR 036).
    pub fn with_unban_hold(mut self, seconds: u32) -> Self {
        self.unban_hold_seconds = seconds;
        self
    }

    /// Renewal evaluates stored bans again on every check. Admission has already
    /// logged their dropped ports.
    pub(crate) fn without_dropped_port_log(mut self) -> Self {
        self.log_dropped_ports = false;
        self
    }

    pub fn evaluate(
        &self,
        event: &AttackEvent,
        context: Option<&IpContext>,
    ) -> Result<PolicyDecision> {
        self.evaluate_with_trace(event, context, None)
    }

    pub(crate) fn evaluate_with_trace(
        &self,
        event: &AttackEvent,
        context: Option<&IpContext>,
        mut trace: Option<&mut Vec<Attempt>>,
    ) -> Result<PolicyDecision> {
        let destination =
            crate::domain::parse_flowspec_destination(&event.victim_ip).map_err(|error| {
                PrefixdError::InvalidPrefix(format!("{}: {error}", event.victim_ip))
            })?;
        let scope = EventScope::for_destination(&destination);
        let vector = event.attack_vector();
        let why = match self.evaluate_as(
            event,
            context,
            destination,
            vector,
            scope,
            None,
            trace.as_deref_mut(),
        ) {
            Ok(Some(decision)) => return Ok(decision),
            Ok(None) => PolicyFallback::NoReflectorPorts,
            Err(PrefixdError::NoPlaybookFound(_)) if vector == AttackVector::UdpAmplification => {
                PolicyFallback::NoMatchingPlaybook
            }
            Err(error) => return Err(error),
        };
        // An amplification event is never less mitigated than a UDP flood (ADR 028).
        let fallback = AttackVector::UdpFlood;
        let mut decision = self
            .evaluate_as(
                event,
                context,
                destination,
                fallback,
                scope,
                Some(why),
                trace,
            )?
            .ok_or_else(|| PrefixdError::NoPlaybookFound(fallback.to_string()))?;
        for selected in &mut decision.intents {
            selected
                .intent
                .reason
                .push_str(&format!(" [udp_amplification fallback: {why}]"));
        }
        Ok(decision)
    }

    /// `None` when a `from_event` rule has no library ports to match.
    #[allow(
        clippy::too_many_arguments,
        reason = "private helper sharing evaluate's resolved inputs"
    )]
    fn evaluate_as(
        &self,
        event: &AttackEvent,
        context: Option<&IpContext>,
        destination: ipnet::IpNet,
        vector: AttackVector,
        scope: EventScope,
        fallback_reason: Option<PolicyFallback>,
        mut trace: Option<&mut Vec<Attempt>>,
    ) -> Result<Option<PolicyDecision>> {
        let dst_prefix = destination.to_string();
        let protocol = vector.to_protocol_for(destination.addr());
        let (mut ports, reported_port_zero) = reported_destination_ports(event);
        if !crate::domain::protocol_has_ports(protocol) {
            // Some exporters send the ICMP type and code as a port.
            ports.clear();
        }
        let has_ports = !ports.is_empty();

        let query = PlaybookQuery {
            vector,
            scope,
            has_ports,
            source: &event.source,
            customer_id: context.map(|c| c.customer_id.as_str()),
            service_id: context.and_then(|c| c.service_id.as_deref()),
            pps: event.pps,
            bps: event.bps,
        };
        let preview = trace.is_some();
        let playbook = if let Some(trace) = trace.as_deref_mut() {
            let mut selected = None;
            let entries = self
                .playbooks
                .playbooks
                .iter()
                .enumerate()
                .map(|(i, book)| {
                    let failure = if book.is_observing() {
                        None
                    } else {
                        book.match_criteria.first_failure(&query)
                    };
                    let (result, shadowed_by) = match (selected, failure) {
                        // Real selection skips it, wherever it is in the file.
                        _ if book.is_observing() => ("observing", None),
                        (None, Some(_)) => ("failed", None),
                        (None, None) => {
                            selected = Some(i + 1);
                            ("selected", None)
                        }
                        (Some(n), None) => ("shadowed", Some(n)),
                        (Some(_), Some(_)) => ("not_reached", None),
                    };
                    MatchEntry {
                        playbook: book.name.clone(),
                        result,
                        failure,
                        shadowed_by,
                    }
                })
                .collect();
            trace.push(Attempt {
                vector,
                fallback_reason,
                entries,
                selected,
                disallowed: None,
            });
            selected.map(|n| &self.playbooks.playbooks[n - 1])
        } else {
            self.playbooks.find_playbook(&query)
        }
        .ok_or_else(|| PrefixdError::NoPlaybookFound(vector.to_string()))?;

        // Get initial step
        let step = self
            .playbooks
            .get_initial_step(playbook)
            .ok_or_else(|| PrefixdError::NoPlaybookFound(format!("{} (no steps)", vector)))?;
        let service = context
            .and_then(|c| c.service_name.as_deref())
            .unwrap_or("unknown service");

        if !step.rules.is_empty() {
            let intents = self.rule_intents(
                event,
                context,
                dst_prefix,
                vector,
                scope,
                playbook,
                step,
                service,
                fallback_reason,
                preview,
            )?;
            // Load refuses other prefix rules; this keeps a bypassed file from
            // producing a prefix discard or fragment rule (ADR 033).
            if scope == EventScope::Prefix {
                for selected in intents.iter().flatten() {
                    let intent = &selected.intent;
                    crate::guardrails::check_prefix_l4(intent.action_type, &intent.match_criteria)?;
                }
            }
            return Ok(intents.map(|intents| PolicyDecision {
                vector,
                intents,
                omitted_dst_ports: Vec::new(),
                port_zero_reported: false,
            }));
        }
        let action = step.flowspec_action().ok_or_else(|| {
            PrefixdError::NoPlaybookFound(format!("{vector} (step has no action)"))
        })?;
        if scope == EventScope::Prefix && action.action_type == ActionType::Blackhole {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::PrefixBlackholeNotAllowed,
            ));
        }

        let reason = format!("{} to {} (playbook: {})", vector, service, playbook.name);
        // A blackhole matches only the host prefix: no protocol, ports or rate (ADR 027).
        if action.action_type == ActionType::Blackhole {
            let host = MatchCriteria {
                dst_prefix,
                ..Default::default()
            };
            let intent = self.intent(
                event,
                context,
                host,
                action,
                self.timers(playbook, step),
                reason,
            )?;
            let selection = PolicySelection {
                playbook: playbook.name.clone(),
                step_index: 0,
                rule_index: None,
                chunk_index: 0,
                original_vector: event.attack_vector(),
                effective_vector: vector,
                fallback_reason,
                matched: playbook.match_criteria.constraints(event.pps, event.bps),
            };
            return Ok(Some(PolicyDecision {
                vector,
                intents: vec![SelectedIntent { intent, selection }],
                omitted_dst_ports: Vec::new(),
                port_zero_reported: false,
            }));
        }

        let (eligible, disallowed) = self.compute_port_intersection(ports, context, vector);
        if let Some(attempt) = trace.and_then(|attempts| attempts.last_mut()) {
            attempt.disallowed = disallowed;
        }
        // An empty intersection must not turn explicit detector ports into a wildcard.
        if has_ports && eligible.is_empty() {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::NoAllowedPorts,
            ));
        }
        let (ranked, omitted_dst_ports) = select_destinations(eligible);
        let dst_ports = canonical_ports(&ranked);
        if self.max_ports == 0 && !dst_ports.is_empty() {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::TooManyPorts {
                    count: dst_ports.len(),
                    max: 0,
                },
            ));
        }
        let port_zero_reported = reported_port_zero && !dst_ports.is_empty();
        let criteria = MatchCriteria {
            dst_prefix,
            protocol,
            dst_ports,
            ..Default::default()
        };
        if scope == EventScope::Prefix {
            crate::guardrails::check_prefix_l4(action.action_type, &criteria)?;
        }
        crate::guardrails::check_detector_discard_scope(action.action_type, &criteria)?;
        let intent = self.intent(
            event,
            context,
            criteria,
            action,
            self.timers(playbook, step),
            reason,
        )?;
        let selection = PolicySelection {
            playbook: playbook.name.clone(),
            step_index: 0,
            rule_index: None,
            chunk_index: 0,
            original_vector: event.attack_vector(),
            effective_vector: vector,
            fallback_reason,
            matched: playbook.match_criteria.constraints(event.pps, event.bps),
        };
        let intents = self.destination_intents(SelectedIntent { intent, selection }, &ranked)?;
        Ok(Some(PolicyDecision {
            vector,
            intents,
            omitted_dst_ports,
            port_zero_reported,
        }))
    }

    /// Partition by value for stable identities, then rank whole chunks for
    /// quota admission. Never apply this to source rules or fragment tails.
    fn destination_intents(
        &self,
        selected: SelectedIntent,
        ranked: &[u16],
    ) -> Result<Vec<SelectedIntent>> {
        if selected.intent.match_criteria.dst_ports.len() <= self.max_ports {
            return Ok(vec![selected]);
        }
        let SelectedIntent {
            mut intent,
            selection,
        } = selected;
        let ports = std::mem::take(&mut intent.match_criteria.dst_ports);
        let count = ports.len().div_ceil(self.max_ports);
        if let Some(rate) = intent.action_params.rate_bps {
            let share = police_share(rate, count);
            if share == 0 {
                return Err(PrefixdError::GuardrailViolation(
                    GuardrailError::InvalidAction(
                        crate::domain::FlowSpecActionError::PoliceShareTooSmall,
                    ),
                ));
            }
            intent.action_params.rate_bps = Some(share);
        }
        let mut intents = Vec::with_capacity(count);
        for (chunk_index, chunk) in ports.chunks(self.max_ports).enumerate() {
            let mut rule = intent.clone();
            rule.match_criteria.dst_ports = chunk.to_vec();
            let mut chunk_selection = selection.clone();
            chunk_selection.chunk_index = chunk_index;
            intents.push(SelectedIntent {
                intent: rule,
                selection: chunk_selection,
            });
        }
        intents.sort_unstable_by_key(|selected| {
            ranked
                .iter()
                .position(|p| selected.intent.match_criteria.dst_ports.contains(p))
        });
        Ok(intents)
    }

    /// One intent per rule of a `rules` step, in admission priority. At host
    /// scope a `from_event` rule yields one intent per chunk of at most
    /// `max_ports` sorted reported library ports, so a repeated port set maps to
    /// the same identities. At prefix scope it yields each fixed library group
    /// the report touches, whole, so shifting or decoy ports extend the same
    /// bounded set of identities instead of filling the prefix budget (ADR 033).
    #[allow(
        clippy::too_many_arguments,
        reason = "private helper sharing evaluate_as's resolved inputs"
    )]
    fn rule_intents(
        &self,
        event: &AttackEvent,
        context: Option<&IpContext>,
        dst_prefix: String,
        vector: AttackVector,
        scope: EventScope,
        playbook: &Playbook,
        step: &PlaybookStep,
        service: &str,
        fallback_reason: Option<PolicyFallback>,
        preview: bool,
    ) -> Result<Option<Vec<SelectedIntent>>> {
        let event_ports = self.library_ports(event, preview);
        let ranked_ports = event.top_src_ports();
        let mut intents = Vec::new();
        for (k, rule) in step.rules.iter().enumerate() {
            let port_sets: Vec<(usize, Vec<u16>)> = match &rule.match_criteria.src_ports {
                None => vec![(0, Vec::new())],
                Some(SrcPortsSpec::Static(ports)) => vec![(0, canonical_ports(ports))],
                Some(SrcPortsSpec::FromEvent(_)) if event_ports.is_empty() => return Ok(None),
                Some(SrcPortsSpec::FromEvent(_)) if scope == EventScope::Prefix => {
                    // Chunk identity is the fixed library group, kept even when
                    // other groups are filtered out of this event's selection.
                    canonical_ports(&self.reflector_ports)
                        .chunks(self.max_ports.max(1))
                        .enumerate()
                        .filter(|(_, group)| group.iter().any(|port| event_ports.contains(port)))
                        .map(|(chunk, group)| (chunk, group.to_vec()))
                        .collect()
                }
                Some(SrcPortsSpec::FromEvent(_)) => event_ports
                    .chunks(self.max_ports.max(1))
                    .enumerate()
                    .map(|(chunk, group)| (chunk, group.to_vec()))
                    .collect(),
            };
            if preview && intents.len() + port_sets.len() > 256 {
                return Err(PrefixdError::InvalidRequest(
                    "preview exceeds 256 rules".into(),
                ));
            }
            for (chunk_index, ports) in port_sets {
                let reason = format!(
                    "{} to {} (playbook: {}, rule {})",
                    vector, service, playbook.name, k
                );
                let rank = ports
                    .iter()
                    .filter_map(|port| ranked_ports.iter().position(|ranked| ranked == port))
                    .min()
                    .unwrap_or(usize::MAX);
                let from_event = matches!(
                    rule.match_criteria.src_ports,
                    Some(SrcPortsSpec::FromEvent(_))
                );
                let fragment = rule.match_criteria.fragment.is_some();
                let intent = self.intent(
                    event,
                    context,
                    rule.match_for(dst_prefix.clone(), ports),
                    rule.flowspec_action(),
                    self.timers(playbook, step),
                    reason,
                )?;
                let selection = PolicySelection {
                    playbook: playbook.name.clone(),
                    step_index: 0,
                    rule_index: Some(k),
                    chunk_index,
                    original_vector: event.attack_vector(),
                    effective_vector: vector,
                    fallback_reason,
                    matched: playbook.match_criteria.constraints(event.pps, event.bps),
                };
                let original = intents.len();
                intents.push((
                    SelectedIntent { intent, selection },
                    from_event,
                    fragment,
                    rank,
                    original,
                ));
            }
        }
        // Rank the already-canonical chunks, never repartition them by share:
        // a repeated port set must extend the same stored identities.
        let dominant = intents
            .iter()
            .filter(|(_, from_event, _, _, _)| *from_event)
            .map(|(_, _, _, rank, original)| (*rank, *original))
            .min();
        if let Some((_, dominant)) = dominant {
            intents.sort_by_key(|(_, from_event, fragment, rank, original)| {
                if *original == dominant {
                    (0, *rank)
                } else if *fragment {
                    (1, 0)
                } else if *from_event {
                    (2, *rank)
                } else {
                    // Stable sort preserves static rules' relative playbook order.
                    (3, 0)
                }
            });
        }
        // Equal matches share the stored scope hash and admit one rule. Keep
        // the first in ranked order so an existing playbook keeps today's
        // winner, regardless of differing actions.
        let mut kept = std::collections::HashMap::new();
        let mut unique = Vec::with_capacity(intents.len());
        for (selected, ..) in intents {
            let scope_hash = selected
                .intent
                .match_criteria
                .scope_hash_for(selected.intent.action_type);
            if let Some((kept_rule, kept_chunk)) = kept.get(&scope_hash) {
                tracing::debug!(
                    event_id = %event.event_id,
                    playbook = %playbook.name,
                    scope_hash = %scope_hash,
                    kept_rule = ?kept_rule,
                    kept_chunk = *kept_chunk,
                    dropped_rule = ?selected.selection.rule_index,
                    dropped_chunk = selected.selection.chunk_index,
                    "dropping duplicate rule intent with the same match identity"
                );
                continue;
            }
            kept.insert(
                scope_hash,
                (
                    selected.selection.rule_index,
                    selected.selection.chunk_index,
                ),
            );
            unique.push(selected);
        }
        Ok(Some(unique))
    }

    /// The event's source ports in the reflector-port library, sorted and
    /// deduplicated. Ports outside it are dropped: the library is the operator's
    /// statement of which source ports are safe to match.
    fn library_ports(&self, event: &AttackEvent, preview: bool) -> Vec<u16> {
        let (kept, dropped): (Vec<u16>, Vec<u16>) = event
            .top_src_ports()
            .into_iter()
            .filter(|port| *port != 0)
            .partition(|port| self.reflector_ports.contains(port));
        if self.log_dropped_ports && !preview && !dropped.is_empty() {
            tracing::info!(event_id = %event.event_id, dropped = ?canonical_ports(&dropped),
                "source ports outside the reflector-port library dropped");
        }
        canonical_ports(&kept)
    }

    fn timers(&self, playbook: &Playbook, step: &PlaybookStep) -> IntentTimers {
        IntentTimers {
            ttl_seconds: if step.ttl_seconds > 0 {
                step.ttl_seconds
            } else {
                self.default_ttl
            },
            unban_hold_seconds: playbook
                .unban_hold_seconds
                .unwrap_or(self.unban_hold_seconds),
        }
    }

    fn intent(
        &self,
        event: &AttackEvent,
        context: Option<&IpContext>,
        match_criteria: MatchCriteria,
        action: FlowSpecAction,
        timers: IntentTimers,
        reason: String,
    ) -> Result<MitigationIntent> {
        if action.action_type != ActionType::Blackhole {
            action.traffic_rate_bytes_per_second().map_err(|error| {
                PrefixdError::GuardrailViolation(GuardrailError::InvalidAction(error))
            })?;
        }
        Ok(MitigationIntent {
            event_id: event.event_id,
            customer_id: context.map(|c| c.customer_id.clone()),
            service_id: context.and_then(|c| c.service_id.clone()),
            pop: self.pop.clone(),
            match_criteria,
            action_type: action.action_type,
            action_params: ActionParams {
                rate_bps: action.rate_bps,
                ..Default::default()
            },
            ttl_seconds: timers.ttl_seconds,
            unban_hold_seconds: timers.unban_hold_seconds,
            reason,
        })
    }

    /// The event's destination ports the service allows, and any it does not.
    fn compute_port_intersection(
        &self,
        event_ports: Vec<u16>,
        context: Option<&IpContext>,
        vector: AttackVector,
    ) -> (Vec<u16>, Option<DisallowedPorts>) {
        let Some(context) = context else {
            return (event_ports, None);
        };
        let (protocol, allowed) = match vector {
            AttackVector::UdpFlood | AttackVector::UdpAmplification => {
                ("udp", &context.allowed_ports.udp)
            }
            AttackVector::SynFlood | AttackVector::AckFlood => ("tcp", &context.allowed_ports.tcp),
            _ => return (event_ports, None),
        };
        let (eligible, removed): (Vec<u16>, Vec<u16>) = event_ports
            .into_iter()
            .partition(|port| allowed.is_empty() || allowed.contains(port));
        let disallowed = (!removed.is_empty()).then(|| DisallowedPorts {
            protocol,
            ports: canonical_ports(&removed),
        });
        (eligible, disallowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AllowedPorts, Playbook, PlaybookAction, PlaybookMatch, PlaybookStep};
    use crate::domain::{ActionType, AttackVector};
    use uuid::Uuid;

    fn make_event(victim_ip: &str, vector: &str, ports: &[u16]) -> AttackEvent {
        AttackEvent {
            event_id: Uuid::new_v4(),
            external_event_id: None,
            source: "test_detector".to_string(),
            event_timestamp: jiff::Timestamp::now(),
            ingested_at: jiff::Timestamp::now(),
            victim_ip: victim_ip.to_string(),
            vector: vector.to_string(),
            protocol: Some(17),
            bps: Some(100_000_000),
            pps: Some(50_000),
            top_dst_ports_json: serde_json::to_string(ports).unwrap(),
            top_src_ports_json: None,
            confidence: Some(0.9),
            action: "ban".to_string(),
            raw_details: None,
            outcome: Default::default(),
            ban_admission_pop: None,
            attack_mode: None,
            customer_id: None,
            sent_bps: None,
            sent_pps: None,
        }
    }

    fn assert_same_intent(left: &MitigationIntent, right: &MitigationIntent) {
        assert_eq!(left.pop, right.pop);
        assert_eq!(left.match_criteria, right.match_criteria);
        assert_eq!(left.action_type, right.action_type);
        assert_eq!(left.action_params, right.action_params);
        assert_eq!(left.ttl_seconds, right.ttl_seconds);
        assert_eq!(left.unban_hold_seconds, right.unban_hold_seconds);
        assert_eq!(left.reason, right.reason);
    }

    fn make_context(customer_id: &str, udp_ports: Vec<u16>, tcp_ports: Vec<u16>) -> IpContext {
        IpContext {
            customer_id: customer_id.to_string(),
            customer_name: format!("Customer {}", customer_id),
            service_id: Some("svc_1".to_string()),
            service_name: Some("Test Service".to_string()),
            interface: None,
            allowed_ports: AllowedPorts {
                udp: udp_ports,
                tcp: tcp_ports,
            },
        }
    }

    fn disallowed(protocol: &'static str, ports: &[u16]) -> Option<DisallowedPorts> {
        Some(DisallowedPorts {
            protocol,
            ports: ports.to_vec(),
        })
    }

    fn test_playbooks() -> Playbooks {
        Playbooks {
            playbooks: vec![
                Playbook {
                    name: "udp_flood_police".to_string(),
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
                },
                Playbook {
                    name: "syn_flood_discard".to_string(),
                    match_criteria: PlaybookMatch {
                        vector: AttackVector::SynFlood,
                        require_top_ports: false,
                        scope: Default::default(),
                        ..PlaybookMatch::new(AttackVector::SynFlood)
                    },
                    correlation: None,
                    mode: None,
                    unban_hold_seconds: None,
                    steps: vec![PlaybookStep {
                        action: Some(PlaybookAction::Discard),
                        rate_bps: None,
                        ttl_seconds: 60,
                        require_confidence_at_least: None,
                        require_persistence_seconds: None,
                        rules: Vec::new(),
                    }],
                },
            ],
        }
    }

    #[test]
    fn policy_uses_canonical_host_scope_and_family_correct_protocol() {
        for (vector, v4_protocol, v6_protocol) in [
            (AttackVector::UdpFlood, 17, 17),
            (AttackVector::SynFlood, 6, 6),
            (AttackVector::AckFlood, 6, 6),
            (AttackVector::IcmpFlood, 1, 58),
        ] {
            let mut playbooks = test_playbooks();
            playbooks.playbooks[0].match_criteria.vector = vector;
            let engine = PolicyEngine::new(playbooks, "iad1".into(), 120);
            for (ip, prefix, protocol) in [
                ("203.0.113.10", "203.0.113.10/32", v4_protocol),
                ("2001:db8::10", "2001:db8::10/128", v6_protocol),
                (
                    "2001:0DB8:0000:0000:0000:0000:0000:0010",
                    "2001:db8::10/128",
                    v6_protocol,
                ),
            ] {
                let event = make_event(ip, vector.as_str(), &[]);
                let selected = engine.evaluate(&event, None).unwrap().intents.remove(0);
                assert_eq!(
                    selected.selection,
                    PolicySelection {
                        playbook: "udp_flood_police".into(),
                        step_index: 0,
                        rule_index: None,
                        chunk_index: 0,
                        original_vector: vector,
                        effective_vector: vector,
                        fallback_reason: None,
                        matched: None,
                    }
                );
                let intent = selected.intent;
                assert_eq!(intent.match_criteria.dst_prefix, prefix);
                assert_eq!(intent.match_criteria.protocol, Some(protocol));
            }
        }
    }

    #[test]
    fn prefix_playbook_uses_the_canonical_covering_prefix_and_l4_match() {
        let mut playbooks = test_playbooks();
        playbooks.playbooks.push(Playbook {
            name: "carpet_udp".into(),
            match_criteria: PlaybookMatch {
                vector: AttackVector::UdpFlood,
                require_top_ports: true,
                scope: crate::config::EventScope::Prefix,
                ..PlaybookMatch::new(AttackVector::UdpFlood)
            },
            correlation: None,
            mode: None,
            unban_hold_seconds: None,
            steps: vec![PlaybookStep {
                action: Some(PlaybookAction::Discard),
                rate_bps: None,
                ttl_seconds: 120,
                require_confidence_at_least: None,
                require_persistence_seconds: None,
                rules: Vec::new(),
            }],
        });
        let engine = PolicyEngine::new(playbooks, "iad1".into(), 120);
        let event = make_event("203.0.113.0/24", "udp_flood", &[53]);
        let decision = engine.evaluate(&event, None).unwrap();
        assert_eq!(decision.vector, AttackVector::UdpFlood);
        let intent = &decision.intents[0].intent;
        assert_eq!(intent.match_criteria.dst_prefix, "203.0.113.0/24");
        assert_eq!(intent.match_criteria.protocol, Some(17));
        assert_eq!(intent.match_criteria.dst_ports, vec![53]);
        assert_eq!(intent.action_type, ActionType::Discard);
    }

    #[test]
    fn prefix_police_may_be_protocol_only_but_prefix_discard_may_not() {
        let mut playbooks = test_playbooks();
        playbooks.playbooks.push(Playbook {
            name: "carpet_police".into(),
            match_criteria: PlaybookMatch {
                vector: AttackVector::UdpFlood,
                require_top_ports: false,
                scope: crate::config::EventScope::Prefix,
                ..PlaybookMatch::new(AttackVector::UdpFlood)
            },
            correlation: None,
            mode: None,
            unban_hold_seconds: None,
            steps: vec![PlaybookStep {
                action: Some(PlaybookAction::Police),
                rate_bps: Some(50_000_000),
                ttl_seconds: 120,
                require_confidence_at_least: None,
                require_persistence_seconds: None,
                rules: Vec::new(),
            }],
        });
        let engine = PolicyEngine::new(playbooks, "iad1".into(), 120);
        let event = make_event("203.0.113.0/24", "udp_flood", &[]);
        let decision = engine.evaluate(&event, None).unwrap();
        assert_eq!(
            decision.intents[0].intent.match_criteria.dst_prefix,
            "203.0.113.0/24"
        );
        assert!(
            decision.intents[0]
                .intent
                .match_criteria
                .dst_ports
                .is_empty()
        );
        assert_eq!(decision.intents[0].intent.action_type, ActionType::Police);
    }

    #[test]
    fn host_events_do_not_select_prefix_playbooks() {
        let mut playbooks = test_playbooks();
        playbooks
            .playbooks
            .retain(|playbook| playbook.name != "udp_flood_police");
        playbooks.playbooks.push(Playbook {
            name: "carpet_udp".into(),
            match_criteria: PlaybookMatch {
                vector: AttackVector::UdpFlood,
                require_top_ports: true,
                scope: crate::config::EventScope::Prefix,
                ..PlaybookMatch::new(AttackVector::UdpFlood)
            },
            correlation: None,
            mode: None,
            unban_hold_seconds: None,
            steps: vec![PlaybookStep {
                action: Some(PlaybookAction::Discard),
                rate_bps: None,
                ttl_seconds: 120,
                require_confidence_at_least: None,
                require_persistence_seconds: None,
                rules: Vec::new(),
            }],
        });
        let engine = PolicyEngine::new(playbooks, "iad1".into(), 120);
        let event = make_event("203.0.113.10", "udp_flood", &[53]);
        assert!(matches!(
            engine.evaluate(&event, None),
            Err(PrefixdError::NoPlaybookFound(_))
        ));
    }

    #[test]
    fn prefix_blackhole_is_refused_by_the_policy_scope() {
        let mut playbooks = test_playbooks();
        playbooks.playbooks.push(Playbook {
            name: "carpet_blackhole".into(),
            match_criteria: PlaybookMatch {
                vector: AttackVector::UdpFlood,
                require_top_ports: true,
                scope: crate::config::EventScope::Prefix,
                ..PlaybookMatch::new(AttackVector::UdpFlood)
            },
            correlation: None,
            mode: None,
            unban_hold_seconds: None,
            steps: vec![PlaybookStep {
                action: Some(PlaybookAction::Blackhole),
                rate_bps: None,
                ttl_seconds: 120,
                require_confidence_at_least: None,
                require_persistence_seconds: None,
                rules: Vec::new(),
            }],
        });
        let engine = PolicyEngine::new(playbooks, "iad1".into(), 120);
        let event = make_event("203.0.113.0/24", "udp_flood", &[53]);
        assert!(matches!(
            engine.evaluate(&event, None),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::PrefixBlackholeNotAllowed
            ))
        ));
    }

    #[test]
    fn policy_rejects_invalid_or_prefixed_victims() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".into(), 120);
        for ip in [
            "invalid",
            "203.0.113.10/24",
            "2001:db8::10/32",
            "fe80::1%eth0",
        ] {
            let event = make_event(ip, "udp_flood", &[53]);
            assert!(matches!(
                engine.evaluate(&event, None),
                Err(PrefixdError::InvalidPrefix(_))
            ));
        }
    }

    #[test]
    fn blackhole_step_builds_a_bare_host_intent() {
        let mut playbooks = test_playbooks();
        playbooks.playbooks[0].steps[0] = PlaybookStep {
            action: Some(PlaybookAction::Blackhole),
            rate_bps: None,
            ttl_seconds: 1800,
            rules: vec![],
            require_confidence_at_least: None,
            require_persistence_seconds: None,
        };
        let engine = PolicyEngine::new(playbooks, "iad1".into(), 120);
        // Detector ports outside the allowed set would refuse a FlowSpec step.
        let context = make_context("cust_123", vec![123], vec![]);
        let event = make_event("2001:db8::10", "udp_flood", &[53]);
        let decision = engine.evaluate(&event, Some(&context)).unwrap();
        assert_eq!(decision.intents.len(), 1);
        assert_eq!(
            decision.intents[0].selection,
            PolicySelection {
                playbook: "udp_flood_police".into(),
                step_index: 0,
                rule_index: None,
                chunk_index: 0,
                original_vector: AttackVector::UdpFlood,
                effective_vector: AttackVector::UdpFlood,
                fallback_reason: None,
                matched: None,
            }
        );
        let intent = &decision.intents[0].intent;
        assert_eq!(intent.action_type, ActionType::Blackhole);
        let criteria = &intent.match_criteria;
        assert_eq!(criteria.dst_prefix, "2001:db8::10/128");
        assert!(criteria.protocol.is_none() && criteria.dst_ports.is_empty());
        assert!(criteria.src_ports.is_empty() && criteria.fragment.is_none());
        assert_eq!(intent.action_params.rate_bps, None);
        assert_eq!(intent.ttl_seconds, 1800);
    }

    // ==========================================================================
    // Basic Evaluation Tests
    // ==========================================================================

    #[test]
    fn test_evaluate_udp_flood_police() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 120);
        let event = make_event("203.0.113.10", "udp_flood", &[53]);

        let intent = engine
            .evaluate(&event, None)
            .unwrap()
            .intents
            .remove(0)
            .intent;

        assert_eq!(intent.match_criteria.dst_prefix, "203.0.113.10/32");
        assert_eq!(intent.action_type, ActionType::Police);
        assert_eq!(intent.action_params.rate_bps, Some(5_000_000));
        assert_eq!(intent.ttl_seconds, 120);
        assert_eq!(intent.pop, "iad1");
    }

    #[test]
    fn test_evaluate_syn_flood_discard() {
        let engine = PolicyEngine::new(test_playbooks(), "lax1".to_string(), 120);
        let event = make_event("10.0.0.1", "syn_flood", &[443]);

        let intent = engine
            .evaluate(&event, None)
            .unwrap()
            .intents
            .remove(0)
            .intent;

        assert_eq!(intent.match_criteria.dst_prefix, "10.0.0.1/32");
        assert_eq!(intent.action_type, ActionType::Discard);
        assert_eq!(intent.action_params.rate_bps, None);
        assert_eq!(intent.ttl_seconds, 60);
        assert_eq!(intent.pop, "lax1");
    }

    #[test]
    fn test_evaluate_with_context() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 120);
        let event = make_event("192.168.1.1", "udp_flood", &[53, 80, 443]);
        let context = make_context("cust_123", vec![53, 123], vec![]);

        let intent = engine
            .evaluate(&event, Some(&context))
            .unwrap()
            .intents
            .remove(0)
            .intent;

        assert_eq!(intent.customer_id, Some("cust_123".to_string()));
        assert_eq!(intent.service_id, Some("svc_1".to_string()));
        // Port intersection: event [53,80,443] ∩ allowed [53,123] = [53]
        assert_eq!(intent.match_criteria.dst_ports, vec![53]);
    }

    #[test]
    fn test_evaluate_no_matching_playbook() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 120);
        let event = make_event("10.0.0.1", "icmp_flood", &[]);

        let result = engine.evaluate(&event, None);
        assert!(result.is_err());
    }

    // ==========================================================================
    // Port Intersection Tests
    // ==========================================================================

    #[test]
    fn test_port_intersection_with_allowed_ports() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 120);

        // Event has ports [53, 80, 443], service allows [53, 123]
        let event_ports = vec![53, 80, 443];
        let context = make_context("cust", vec![53, 123], vec![]);

        let result =
            engine.compute_port_intersection(event_ports, Some(&context), AttackVector::UdpFlood);
        assert_eq!(result, (vec![53], disallowed("udp", &[80, 443])));
    }

    #[test]
    fn test_port_intersection_no_overlap() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 120);

        // Event has ports [80, 443], service allows [53, 123] - no overlap
        let event_ports = vec![80, 443];
        let context = make_context("cust", vec![53, 123], vec![]);

        let result =
            engine.compute_port_intersection(event_ports, Some(&context), AttackVector::UdpFlood);
        assert_eq!(result, (vec![], disallowed("udp", &[80, 443])));
    }

    #[test]
    fn test_port_intersection_no_service_restriction() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 120);

        // Service has no port restrictions - use event ports
        let event_ports = vec![53, 80, 443];
        let context = make_context("cust", vec![], vec![]);

        let result =
            engine.compute_port_intersection(event_ports, Some(&context), AttackVector::UdpFlood);
        assert_eq!(result, (vec![53, 80, 443], None));
    }

    #[test]
    fn test_port_intersection_no_event_ports() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 120);

        // A service list is not evidence of the attack's destination ports.
        let event_ports: Vec<u16> = vec![];
        let context = make_context("cust", vec![53, 123], vec![]);

        let result =
            engine.compute_port_intersection(event_ports, Some(&context), AttackVector::UdpFlood);
        assert_eq!(result, (vec![], None));
    }

    #[test]
    fn portless_police_covers_the_attack_without_inventing_service_ports() {
        for vector in [
            AttackVector::UdpFlood,
            AttackVector::SynFlood,
            AttackVector::AckFlood,
        ] {
            let mut playbooks = test_playbooks();
            playbooks.playbooks[0].match_criteria.vector = vector;
            let engine = PolicyEngine::new(playbooks, "test".into(), 120);
            let context = make_context("customer", vec![53, 123], vec![53, 123]);
            for ip in ["203.0.113.10", "2001:db8::10"] {
                let event = make_event(ip, vector.as_str(), &[]);
                let intent = engine
                    .evaluate(&event, Some(&context))
                    .unwrap()
                    .intents
                    .remove(0)
                    .intent;
                assert_eq!(intent.match_criteria.protocol, vector.to_protocol());
                assert!(intent.match_criteria.dst_ports.is_empty(), "{intent:?}");
                assert_eq!(intent.action_type, ActionType::Police);
            }
        }
    }

    #[test]
    fn portless_detector_discard_is_refused_without_inferred_service_ports() {
        for vector in [
            AttackVector::UdpFlood,
            AttackVector::SynFlood,
            AttackVector::AckFlood,
        ] {
            let mut playbooks = test_playbooks();
            playbooks.playbooks[0].match_criteria.vector = vector;
            playbooks.playbooks[0].steps[0].action = Some(PlaybookAction::Discard);
            playbooks.playbooks[0].steps[0].rate_bps = None;
            let engine = PolicyEngine::new(playbooks, "test".into(), 120);
            for service_ports in [vec![53, 123], vec![]] {
                let context = make_context("customer", service_ports.clone(), service_ports);
                for ip in ["203.0.113.10", "2001:db8::10"] {
                    let event = make_event(ip, vector.as_str(), &[]);
                    assert!(matches!(
                        engine.evaluate(&event, Some(&context)),
                        Err(PrefixdError::GuardrailViolation(
                            GuardrailError::DestinationPortsRequired
                        ))
                    ));
                }
            }
        }
    }

    #[test]
    fn reported_port_zero_is_not_a_destination_port() {
        let engine = PolicyEngine::new(test_playbooks(), "test".into(), 120);
        for ip in ["203.0.113.10", "2001:db8::10"] {
            let none = make_event(ip, "udp_flood", &[]);
            let none_decision = engine.evaluate(&none, None).unwrap();
            for ports in [vec![0], vec![0, 0]] {
                let event = make_event(ip, "udp_flood", &ports);
                let decision = engine.evaluate(&event, None).unwrap();
                assert!(
                    decision.intents[0]
                        .intent
                        .match_criteria
                        .dst_ports
                        .is_empty()
                );
                assert_same_intent(
                    &decision.intents[0].intent,
                    &none_decision.intents[0].intent,
                );
                assert!(!decision.port_zero_reported);
            }
        }
        let mut discard = test_playbooks();
        discard.playbooks[0].steps[0].action = Some(PlaybookAction::Discard);
        discard.playbooks[0].steps[0].rate_bps = None;
        let discard_engine = PolicyEngine::new(discard, "test".into(), 120);
        for ports in [vec![], vec![0], vec![0, 0]] {
            let event = make_event("203.0.113.10", "udp_flood", &ports);
            assert!(matches!(
                discard_engine.evaluate(&event, None),
                Err(PrefixdError::GuardrailViolation(
                    GuardrailError::DestinationPortsRequired
                ))
            ));
        }
        let prefix_police = Playbooks::from_yaml(
            "playbooks:
  - name: prefix_police
    match: {vector: udp_flood, scope: prefix}
    steps:
      - action: police
        rate_bps: 5000000
        ttl_seconds: 60
",
        )
        .unwrap();
        let engine = PolicyEngine::new(prefix_police, "test".into(), 120);
        for ports in [vec![], vec![0], vec![0, 0]] {
            let event = make_event("203.0.113.0/24", "udp_flood", &ports);
            let decision = engine.evaluate(&event, None).unwrap();
            let intent = &decision.intents[0].intent;
            assert_eq!(intent.match_criteria.dst_prefix, "203.0.113.0/24");
            assert_eq!(intent.match_criteria.protocol, Some(17));
            assert_eq!(intent.match_criteria.dst_ports, Vec::<u16>::new());
            assert_eq!(intent.action_type, ActionType::Police);
            assert!(!decision.port_zero_reported);
        }
    }

    #[test]
    fn port_zero_skips_a_prefix_discard_that_requires_ports() {
        let books = Playbooks::from_yaml(
            "playbooks:
  - name: prefix_discard
    match: {vector: udp_flood, scope: prefix, require_top_ports: true}
    steps:
      - action: discard
        ttl_seconds: 60
",
        )
        .unwrap();
        let engine = PolicyEngine::new(books, "test".into(), 120);
        for ports in [vec![], vec![0], vec![0, 0]] {
            let event = make_event("203.0.113.0/24", "udp_flood", &ports);
            let result = engine.evaluate(&event, None);
            assert!(
                matches!(&result, Err(PrefixdError::NoPlaybookFound(vector)) if vector == "udp_flood"),
                "{ports:?}: {result:?}"
            );
        }
        let event = make_event("203.0.113.0/24", "udp_flood", &[53]);
        let decision = engine.evaluate(&event, None).unwrap();
        assert_eq!(decision.intents.len(), 1);
        assert_eq!(decision.intents[0].intent.action_type, ActionType::Discard);
        assert_eq!(decision.intents[0].intent.match_criteria.dst_ports, [53]);
        assert_eq!(decision.intents[0].selection.playbook, "prefix_discard");
        assert!(!decision.port_zero_reported);
    }

    #[test]
    fn port_zero_uses_no_slot_and_does_not_trigger_no_allowed_ports() {
        let engine = PolicyEngine::new(test_playbooks(), "test".into(), 120)
            .with_amplification(AmplificationConfig::default().library_ports(), 3);
        let allowed = make_context("cust", vec![53], vec![53]);
        let zero = make_event("203.0.113.10", "udp_flood", &[0]);
        let none = make_event("203.0.113.10", "udp_flood", &[]);
        let zero_decision = engine.evaluate(&zero, Some(&allowed)).unwrap();
        let none_decision = engine.evaluate(&none, Some(&allowed)).unwrap();
        assert_same_intent(
            &zero_decision.intents[0].intent,
            &none_decision.intents[0].intent,
        );
        assert!(!zero_decision.port_zero_reported);
        let mixed = make_event("203.0.113.10", "udp_flood", &[0, 53, 0]);
        let mixed_decision = engine.evaluate(&mixed, Some(&allowed)).unwrap();
        assert_eq!(
            mixed_decision.intents[0].intent.match_criteria.dst_ports,
            [53]
        );
        assert!(mixed_decision.port_zero_reported);
        let denied = make_event("203.0.113.10", "udp_flood", &[0, 80]);
        assert!(matches!(
            engine.evaluate(&denied, Some(&allowed)),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::NoAllowedPorts
            ))
        ));
        let many = make_event("203.0.113.10", "udp_flood", &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let decision = engine.evaluate(&many, None).unwrap();
        assert_eq!(decision.omitted_dst_ports, [9]);
        let chunks: Vec<_> = decision
            .intents
            .iter()
            .map(|selected| selected.intent.match_criteria.dst_ports.clone())
            .collect();
        assert_eq!(chunks, [vec![1, 2, 3], vec![4, 5, 6], vec![7, 8]]);
        assert!(decision.port_zero_reported);
    }

    #[test]
    fn amplification_ignores_reported_port_zero_and_portless_matching_uses_filtered_ports() {
        let playbooks = Playbooks::from_yaml(
            "playbooks:
  - name: amp
    match: {vector: udp_amplification}
    steps:
      - ttl_seconds: 60
        rules:
          - match: {src_ports: from_event}
            action: police
            rate_bps: 1000000
  - name: flood
    match: {vector: udp_flood}
    steps:
      - action: police
        rate_bps: 5000000
        ttl_seconds: 60
",
        )
        .unwrap();
        let engine = PolicyEngine::new(playbooks, "test".into(), 120)
            .with_amplification(vec![0, 53, 123], 2);
        let mut event = make_event("203.0.113.10", "udp_amplification", &[0]);
        event.top_src_ports_json = Some("[0, 123, 53]".into());
        let decision = engine.evaluate(&event, None).unwrap();
        assert_eq!(decision.vector, AttackVector::UdpAmplification);
        assert_eq!(decision.intents.len(), 1);
        assert!(
            decision.intents[0]
                .intent
                .match_criteria
                .dst_ports
                .is_empty()
        );
        assert_eq!(
            decision.intents[0].intent.match_criteria.src_ports,
            [53, 123]
        );
        assert!(!decision.port_zero_reported);
        let mut fallback = make_event(
            "203.0.113.10",
            "udp_amplification",
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        );
        fallback.top_src_ports_json = Some("[0]".into());
        let decision = engine.evaluate(&fallback, None).unwrap();
        assert_eq!(decision.vector, AttackVector::UdpFlood);
        assert_eq!(decision.omitted_dst_ports, [9]);
        let chunks: Vec<_> = decision
            .intents
            .iter()
            .map(|selected| selected.intent.match_criteria.dst_ports.clone())
            .collect();
        assert_eq!(chunks, [vec![1, 2], vec![3, 4], vec![5, 6], vec![7, 8]]);
        assert!(decision.port_zero_reported);

        let requires_ports = Playbooks::from_yaml(
            "playbooks:
  - name: flood
    match: {vector: udp_flood, require_top_ports: true}
    steps:
      - action: police
        rate_bps: 5000000
        ttl_seconds: 60
",
        )
        .unwrap();
        let engine = PolicyEngine::new(requires_ports, "test".into(), 120);
        let zero = make_event("203.0.113.10", "udp_flood", &[0]);
        assert!(matches!(
            engine.evaluate(&zero, None),
            Err(PrefixdError::NoPlaybookFound(_))
        ));
        assert!(engine.evaluate(&none_event(), None).is_err());
        let ported = make_event("203.0.113.10", "udp_flood", &[53]);
        assert_eq!(engine.evaluate(&ported, None).unwrap().intents.len(), 1);
    }

    fn none_event() -> AttackEvent {
        make_event("203.0.113.10", "udp_flood", &[])
    }

    #[test]
    fn test_port_intersection_tcp_vector() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 120);

        // TCP vector should use TCP ports from context
        let event_ports = vec![80, 443, 8080];
        let context = make_context("cust", vec![53], vec![80, 443]);

        let result =
            engine.compute_port_intersection(event_ports, Some(&context), AttackVector::SynFlood);
        assert_eq!(result, (vec![80, 443], disallowed("tcp", &[8080])));
    }

    #[test]
    fn test_port_intersection_no_context() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 120);

        // No context - use event ports directly
        let event_ports = vec![53, 80, 443];

        let result = engine.compute_port_intersection(event_ports, None, AttackVector::UdpFlood);
        assert_eq!(result, (vec![53, 80, 443], None));
    }

    #[test]
    fn policy_port_scope_preserves_constraints_and_intentional_wildcards() {
        for vector in [
            AttackVector::UdpFlood,
            AttackVector::SynFlood,
            AttackVector::AckFlood,
        ] {
            let mut playbooks = test_playbooks();
            playbooks.playbooks[0].match_criteria.vector = vector;
            let engine = PolicyEngine::new(playbooks, "test".into(), 120);
            for ip in ["203.0.113.10", "2001:db8::10"] {
                for (event_ports, service_ports, expected) in [
                    (vec![80, 443], vec![53, 123], None),
                    (vec![53, 80], vec![53, 123], Some(vec![53])),
                    (vec![53, 123], vec![], Some(vec![53, 123])),
                    (vec![123, 53, 123], vec![], Some(vec![53, 123])),
                    (vec![], vec![53, 123], Some(vec![])),
                    (vec![], vec![], Some(vec![])),
                ] {
                    let context = make_context("customer", service_ports.clone(), service_ports);
                    let event = make_event(ip, vector.as_str(), &event_ports);
                    let result = engine.evaluate(&event, Some(&context));
                    match expected {
                        Some(ports) => assert_eq!(
                            result.unwrap().intents[0].intent.match_criteria.dst_ports,
                            ports
                        ),
                        None => assert!(matches!(
                            result,
                            Err(PrefixdError::GuardrailViolation(
                                GuardrailError::NoAllowedPorts
                            ))
                        )),
                    }
                }
                for ports in [vec![53, 123], vec![]] {
                    let event = make_event(ip, vector.as_str(), &ports);
                    assert_eq!(
                        engine.evaluate(&event, None).unwrap().intents[0]
                            .intent
                            .match_criteria
                            .dst_ports,
                        ports
                    );
                }
            }
        }
    }

    /// RFC 8955 matches a port only in TCP and UDP packets, so ICMP ports would
    /// make a rule that matches nothing. Without a protocol they stay.
    #[test]
    fn only_protocols_with_ports_keep_the_reported_ports() {
        let many: Vec<u16> = (1..=9).collect();
        for (vector, ip, protocol, ports, expected) in [
            ("icmp_flood", "203.0.113.10", Some(1), vec![2048], vec![]),
            ("icmp_flood", "2001:db8::10", Some(58), vec![32768], vec![]),
            ("icmp_flood", "203.0.113.10", Some(1), vec![0, 2048], vec![]),
            ("icmp_flood", "203.0.113.10", Some(1), many, vec![]),
            ("icmp_flood", "203.0.113.10", Some(1), vec![], vec![]),
            (
                "unknown",
                "203.0.113.10",
                None,
                vec![80, 443],
                vec![80, 443],
            ),
        ] {
            for action in [PlaybookAction::Police, PlaybookAction::Discard] {
                let mut playbooks = test_playbooks();
                playbooks.playbooks[0].match_criteria.vector = vector.parse().unwrap();
                playbooks.playbooks[0].steps[0].action = Some(action);
                if action == PlaybookAction::Discard {
                    playbooks.playbooks[0].steps[0].rate_bps = None;
                }
                let engine = PolicyEngine::new(playbooks, "test".into(), 120);
                let context = make_context("customer", vec![53], vec![53]);
                let decision = engine
                    .evaluate(&make_event(ip, vector, &ports), Some(&context))
                    .unwrap();
                assert_eq!(decision.intents.len(), 1, "{vector} {ports:?}");
                let criteria = &decision.intents[0].intent.match_criteria;
                assert_eq!(criteria.protocol, protocol);
                assert_eq!(criteria.dst_ports, expected);
                assert!(decision.omitted_dst_ports.is_empty());
                assert!(!decision.port_zero_reported);
            }
        }
    }

    /// The rule would cover all ICMP, which `require_top_ports` declines.
    #[test]
    fn icmp_ports_do_not_satisfy_require_top_ports() {
        for (vector, selected) in [("icmp_flood", false), ("unknown", true)] {
            let mut playbooks = test_playbooks();
            playbooks.playbooks[0].match_criteria.vector = vector.parse().unwrap();
            playbooks.playbooks[0].match_criteria.require_top_ports = true;
            let engine = PolicyEngine::new(playbooks, "test".into(), 120);
            let result = engine.evaluate(&make_event("203.0.113.10", vector, &[2048]), None);
            match result {
                Ok(_) => assert!(selected),
                Err(PrefixdError::NoPlaybookFound(_)) => assert!(!selected),
                Err(error) => panic!("{error}"),
            }
        }
    }

    // ==========================================================================
    // Protocol Detection Tests
    // ==========================================================================

    #[test]
    fn test_match_criteria_protocol() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 120);

        // UDP flood should have protocol 17
        let udp_event = make_event("10.0.0.1", "udp_flood", &[53]);
        let udp_intent = engine
            .evaluate(&udp_event, None)
            .unwrap()
            .intents
            .remove(0)
            .intent;
        assert_eq!(udp_intent.match_criteria.protocol, Some(17));

        // SYN flood should have protocol 6
        let syn_event = make_event("10.0.0.1", "syn_flood", &[443]);
        let syn_intent = engine
            .evaluate(&syn_event, None)
            .unwrap()
            .intents
            .remove(0)
            .intent;
        assert_eq!(syn_intent.match_criteria.protocol, Some(6));
    }

    // ==========================================================================
    // Default TTL Tests
    // ==========================================================================

    #[test]
    fn test_default_ttl_used_when_step_ttl_zero() {
        let playbooks = Playbooks {
            playbooks: vec![Playbook {
                name: "test".to_string(),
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
                    action: Some(PlaybookAction::Discard),
                    rate_bps: None,
                    ttl_seconds: 0, // Zero - should use default
                    require_confidence_at_least: None,
                    require_persistence_seconds: None,
                    rules: Vec::new(),
                }],
            }],
        };

        let engine = PolicyEngine::new(playbooks, "iad1".to_string(), 300);
        let event = make_event("10.0.0.1", "udp_flood", &[53]);

        let intent = engine
            .evaluate(&event, None)
            .unwrap()
            .intents
            .remove(0)
            .intent;
        assert_eq!(intent.ttl_seconds, 300); // Uses default
    }

    #[test]
    fn test_step_ttl_overrides_default() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".to_string(), 300);
        let event = make_event("10.0.0.1", "udp_flood", &[53]);

        let intent = engine
            .evaluate(&event, None)
            .unwrap()
            .intents
            .remove(0)
            .intent;
        assert_eq!(intent.ttl_seconds, 120); // Uses step TTL, not default 300
    }

    #[test]
    fn destination_cutoff_keeps_the_only_allowed_port_after_eight_ineligible_ports() {
        let engine = PolicyEngine::new(test_playbooks(), "test".into(), 120);
        let event = make_event("203.0.113.10", "udp_flood", &[1, 2, 3, 4, 5, 6, 7, 8, 53]);
        let context = make_context("cust", vec![53], vec![]);
        let decision = engine.evaluate(&event, Some(&context)).unwrap();
        assert!(decision.omitted_dst_ports.is_empty());
        assert_eq!(decision.intents.len(), 1);
        assert_eq!(decision.intents[0].intent.match_criteria.dst_ports, [53]);
    }

    #[test]
    fn destination_cutoff_never_narrows_a_service_match_that_fits_one_rule() {
        let engine = PolicyEngine::new(test_playbooks(), "test".into(), 120);
        let event = make_event(
            "203.0.113.10",
            "udp_flood",
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        );
        let context = make_context("cust", vec![7, 8, 9, 10], vec![]);
        let decision = engine.evaluate(&event, Some(&context)).unwrap();
        assert_eq!(decision.intents.len(), 1);
        assert_eq!(
            decision.intents[0].intent.match_criteria.dst_ports,
            [7, 8, 9, 10]
        );
        assert!(decision.omitted_dst_ports.is_empty());
    }

    #[test]
    fn destination_cutoff_counts_only_distinct_eligible_ports_in_report_order() {
        let engine = PolicyEngine::new(test_playbooks(), "test".into(), 120);
        let event = make_event(
            "203.0.113.10",
            "udp_flood",
            &[99, 10, 10, 9, 8, 7, 6, 5, 4, 3, 2, 98, 2, 1],
        );
        let allowed = make_context("cust", (1..=10).collect(), vec![]);
        let decision = engine.evaluate(&event, Some(&allowed)).unwrap();
        assert_eq!(decision.omitted_dst_ports, [2, 1]);
        assert_eq!(decision.intents.len(), 2);
        assert_eq!(
            decision.intents[0].intent.match_criteria.dst_ports,
            [8, 9, 10]
        );
        assert_eq!(
            decision.intents[1].intent.match_criteria.dst_ports,
            [3, 4, 5, 6, 7]
        );
        let none = make_context("cust", vec![53], vec![]);
        assert!(matches!(
            engine.evaluate(&event, Some(&none)),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::NoAllowedPorts
            ))
        ));
    }

    #[test]
    fn destination_share_below_one_bit_per_second_explains_the_split() {
        let mut books = test_playbooks();
        books.playbooks[0].steps[0].rate_bps = Some(1);
        let engine = PolicyEngine::new(books, "test".into(), 120);
        let event = make_event("203.0.113.10", "udp_flood", &[1, 2, 3, 4, 5, 6]);
        let error = engine.evaluate(&event, None).unwrap_err();
        assert_eq!(error.status_code().as_u16(), 422);
        assert!(
            error
                .public_message()
                .contains("per-rule share is below the smallest encodable rate of 1 bps"),
            "{error}"
        );
    }

    #[test]
    fn destination_shares_round_down_to_exact_positive_wire_rates() {
        let event = make_event("2001:db8::1", "udp_flood", &[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        for (max, rate, expected) in [
            (3, 100_000_000, 33_333_332),
            (1, 9, 1),
            (8, 7, 7),
            (16, 7, 7),
        ] {
            let mut books = test_playbooks();
            books.playbooks[0].steps[0].rate_bps = Some(rate);
            let engine =
                PolicyEngine::new(books, "test".into(), 120).with_amplification(vec![], max);
            let decision = engine.evaluate(&event, None).unwrap();
            assert_eq!(decision.intents.len(), 8_usize.div_ceil(max));
            assert_eq!(decision.omitted_dst_ports, [9]);
            for selected in decision.intents {
                let intent = selected.intent;
                assert_eq!(intent.action_params.rate_bps, Some(expected));
                assert!(!intent.match_criteria.dst_ports.is_empty());
                assert!(intent.match_criteria.dst_ports.len() <= max);
            }
        }
        for (max, rate) in [(0, 8), (1, 7), (4, 16_777_217)] {
            let mut books = test_playbooks();
            books.playbooks[0].steps[0].rate_bps = Some(rate);
            let engine =
                PolicyEngine::new(books, "test".into(), 120).with_amplification(vec![], max);
            assert!(matches!(
                engine.evaluate(&event, None),
                Err(PrefixdError::GuardrailViolation(
                    GuardrailError::InvalidAction(_) | GuardrailError::TooManyPorts { .. }
                ))
            ));
        }
    }

    #[test]
    fn destination_prefix_fallback_splits_only_when_source_rules_do_not_apply() {
        let engine = PolicyEngine::new(
            prefix_amplification_playbooks("police\n            rate_bps: 20000000"),
            "test".into(),
            120,
        )
        .with_amplification(vec![53, 123], 1);
        let mut event = make_event(
            "203.0.113.0/24",
            "udp_amplification",
            &[9, 8, 7, 6, 5, 4, 3, 2, 1],
        );
        event.top_src_ports_json = Some("[123,53]".into());
        let source = engine.evaluate(&event, None).unwrap();
        assert_eq!(source.intents.len(), 2);
        assert!(source.omitted_dst_ports.is_empty());
        assert!(
            source
                .intents
                .iter()
                .all(|rule| rule.intent.match_criteria.dst_ports.is_empty()
                    && rule.intent.action_params.rate_bps == Some(20_000_000))
        );
        assert_eq!(
            source.intents[0].selection,
            PolicySelection {
                playbook: "carpet_reflection".into(),
                step_index: 0,
                rule_index: Some(0),
                chunk_index: 1,
                original_vector: AttackVector::UdpAmplification,
                effective_vector: AttackVector::UdpAmplification,
                fallback_reason: None,
                matched: None,
            }
        );
        assert_eq!(
            source.intents[1].selection,
            PolicySelection {
                playbook: "carpet_reflection".into(),
                step_index: 0,
                rule_index: Some(0),
                chunk_index: 0,
                original_vector: AttackVector::UdpAmplification,
                effective_vector: AttackVector::UdpAmplification,
                fallback_reason: None,
                matched: None,
            }
        );
        event.top_src_ports_json = None;
        let fallback = engine.evaluate(&event, None).unwrap();
        assert_eq!(fallback.vector, AttackVector::UdpFlood);
        assert_eq!(
            fallback.intents[0].selection,
            PolicySelection {
                playbook: "carpet_udp".into(),
                step_index: 0,
                rule_index: None,
                chunk_index: 7,
                original_vector: AttackVector::UdpAmplification,
                effective_vector: AttackVector::UdpFlood,
                fallback_reason: Some(PolicyFallback::NoReflectorPorts),
                matched: None,
            }
        );
        assert_eq!(fallback.intents.len(), 8);
        assert_eq!(fallback.omitted_dst_ports, [1]);
        for (selected, port) in fallback.intents.iter().zip((2..=9).rev()) {
            // Each port has its own chunk in canonical order, starting at port 2.
            assert_eq!(selected.selection.chunk_index, usize::from(port - 2u16));
            let intent = &selected.intent;
            assert_eq!(intent.match_criteria.dst_ports, [port]);
            assert_eq!(intent.action_params.rate_bps, Some(6_250_000));
            assert!(intent.match_criteria.src_ports.is_empty());
        }
    }

    #[test]
    fn ranked_admission_preserves_static_order_and_canonical_chunk_identities() {
        let playbooks: Playbooks = crate::config::parse_yaml(
            r#"
playbooks:
  - name: amp
    match: {vector: udp_amplification}
    steps:
      - ttl_seconds: 120
        rules:
          - match: {src_ports: [11211]}
            action: discard
          - match: {src_ports: from_event}
            action: discard
          - match: {src_ports: [1900]}
            action: discard
          - match: {fragment: non_first}
            action: police
            rate_bps: 20000000
"#,
        )
        .unwrap();
        let engine = PolicyEngine::new(playbooks.clone(), "iad1".into(), 120)
            .with_amplification(vec![17, 19, 53, 123, 389], 2);
        let mut event = make_event("203.0.113.10", "udp_amplification", &[1, 2, 3, 4, 5, 6]);
        event.top_src_ports_json = Some("[4444,389,389,53,17,123,19]".into());
        let first = engine.evaluate(&event, None).unwrap().intents;
        assert!(
            first
                .iter()
                .all(|rule| rule.intent.match_criteria.dst_ports.is_empty())
        );
        assert_eq!(
            first
                .iter()
                .map(|i| i.intent.match_criteria.src_ports.clone())
                .collect::<Vec<_>>(),
            [
                vec![389],
                vec![],
                vec![53, 123],
                vec![17, 19],
                vec![11211],
                vec![1900]
            ]
        );
        assert_eq!(
            first[1].intent.match_criteria.fragment,
            Some(crate::domain::FragmentMatch::NonFirst)
        );
        let hashes = |intents: &[SelectedIntent]| {
            let mut hashes = intents
                .iter()
                .map(|i| i.intent.match_criteria.scope_hash_for(i.intent.action_type))
                .collect::<Vec<_>>();
            hashes.sort();
            hashes
        };
        let expected_selections = [(1, 2), (3, 0), (1, 1), (1, 0), (0, 0), (2, 0)];
        assert_eq!(
            first
                .iter()
                .map(|i| (i.selection.rule_index.unwrap(), i.selection.chunk_index))
                .collect::<Vec<_>>(),
            expected_selections
        );
        event.top_src_ports_json = Some("[17,19,53,123,389]".into());
        let reranked = engine.evaluate(&event, None).unwrap().intents;
        assert_eq!(reranked[0].intent.match_criteria.src_ports, [17, 19]);
        assert_eq!(
            reranked
                .iter()
                .map(|i| (i.selection.rule_index.unwrap(), i.selection.chunk_index))
                .collect::<Vec<_>>(),
            [(1, 0), (3, 0), (1, 1), (1, 2), (0, 0), (2, 0)]
        );
        assert_eq!(hashes(&first), hashes(&reranked));

        // Without detector chunks, all static rules retain playbook order,
        // including the fragment rule.
        let mut static_only = playbooks;
        static_only.playbooks[0].steps[0].rules.remove(1);
        let static_engine = PolicyEngine::new(static_only, "iad1".into(), 120);
        let static_intents = static_engine.evaluate(&event, None).unwrap().intents;
        assert_eq!(static_intents[0].intent.match_criteria.src_ports, [11211]);
        assert_eq!(static_intents[1].intent.match_criteria.src_ports, [1900]);
        assert!(static_intents[2].intent.match_criteria.fragment.is_some());
    }

    #[test]
    fn rules_steps_chunk_by_max_ports_and_keep_static_lists_whole() {
        let playbooks: Playbooks = crate::config::parse_yaml(
            "playbooks:\n  - name: amp\n    match: {vector: udp_amplification}\n    steps:\n      - ttl_seconds: 0\n        rules:\n          - match: {src_ports: from_event}\n            action: discard\n          - match: {src_ports: [11211, 11211], packet_length: {min: 1000, max: 65535}}\n            action: discard\n",
        )
        .unwrap();
        let engine = PolicyEngine::new(playbooks, "iad1".into(), 90)
            .with_amplification(vec![17, 19, 53, 123, 389], 2);
        let mut event = make_event("2001:db8::10", "udp_amplification", &[80]);
        event.top_src_ports_json = Some("[389, 9, 123, 17, 53, 19, 53]".into());
        let decision = engine.evaluate(&event, None).unwrap();
        assert_eq!(decision.vector, AttackVector::UdpAmplification);
        let ports: Vec<_> = decision
            .intents
            .iter()
            .map(|i| i.intent.match_criteria.src_ports.clone())
            .collect();
        assert_eq!(ports, [vec![389], vec![53, 123], vec![17, 19], vec![11211]]);
        for (k, selected) in decision.intents.iter().enumerate() {
            let intent = &selected.intent;
            // Reflection rules never match the spoofed destination ports.
            assert!(intent.match_criteria.dst_ports.is_empty());
            assert_eq!(intent.match_criteria.dst_prefix, "2001:db8::10/128");
            assert_eq!(intent.match_criteria.protocol, Some(17));
            assert_eq!(intent.ttl_seconds, 90);
            let rule = if k < 3 { 0 } else { 1 };
            assert!(
                intent
                    .reason
                    .ends_with(&format!("(playbook: amp, rule {rule})"))
            );
        }
        assert!(
            decision.intents[3]
                .intent
                .match_criteria
                .packet_length
                .is_some()
        );
    }

    fn prefix_amplification_playbooks(action: &str) -> Playbooks {
        crate::config::parse_yaml(&format!(
            r#"
playbooks:
  - name: carpet_reflection
    match: {{vector: udp_amplification, scope: prefix}}
    steps:
      - ttl_seconds: 300
        rules:
          - match: {{src_ports: from_event}}
            action: {action}
  - name: carpet_udp
    match: {{vector: udp_flood, scope: prefix}}
    steps:
      - action: police
        rate_bps: 50000000
        ttl_seconds: 120
"#
        ))
        .unwrap()
    }

    /// A prefix amplification event polices the canonical prefix, UDP and every
    /// fixed library group its report touches, whole, top-ranked group first,
    /// with no destination port.
    #[test]
    fn prefix_amplification_polices_whole_library_groups_of_the_prefix() {
        let engine = PolicyEngine::new(
            prefix_amplification_playbooks("police\n            rate_bps: 20000000"),
            "iad1".into(),
            120,
        )
        .with_amplification(vec![17, 19, 53, 123, 389], 2);
        for (victim, canonical) in [
            ("203.0.113.0/24", "203.0.113.0/24"),
            ("2001:db8:100::/48", "2001:db8:100::/48"),
        ] {
            // Groups are [17, 19], [53, 123] and [389]; rank order is not sorted
            // order, and 53 is policed although only 123 was reported.
            let mut event = make_event(victim, "udp_amplification", &[4444]);
            event.top_src_ports_json = Some("[389, 9999, 123]".into());
            let decision = engine.evaluate(&event, None).unwrap();
            assert_eq!(decision.vector, AttackVector::UdpAmplification);
            let ports: Vec<_> = decision
                .intents
                .iter()
                .map(|i| i.intent.match_criteria.src_ports.clone())
                .collect();
            assert_eq!(ports, [vec![389], vec![53, 123]]);
            assert_eq!(
                decision
                    .intents
                    .iter()
                    .map(|i| i.selection.chunk_index)
                    .collect::<Vec<_>>(),
                [2, 1]
            );
            for selected in &decision.intents {
                let intent = &selected.intent;
                assert_eq!(intent.match_criteria.dst_prefix, canonical);
                assert_eq!(intent.match_criteria.protocol, Some(17));
                assert!(intent.match_criteria.dst_ports.is_empty());
                assert_eq!(intent.action_type, ActionType::Police);
                assert_eq!(intent.action_params.rate_bps, Some(20_000_000));
            }
        }
    }

    /// No library port: the operator's udp_flood prefix playbook runs, with the
    /// fallback recorded. Without one there is no playbook, never a new rule.
    #[test]
    fn prefix_amplification_without_library_ports_falls_back_to_the_udp_flood_playbook() {
        let playbooks = prefix_amplification_playbooks("police\n            rate_bps: 20000000");
        let mut event = make_event("203.0.113.0/24", "udp_amplification", &[]);
        event.top_src_ports_json = Some("[9999]".into());
        let decision = PolicyEngine::new(playbooks.clone(), "iad1".into(), 120)
            .evaluate(&event, None)
            .unwrap();
        assert_eq!(decision.vector, AttackVector::UdpFlood);
        assert_eq!(decision.intents.len(), 1);
        assert_eq!(
            decision.intents[0].selection,
            PolicySelection {
                playbook: "carpet_udp".into(),
                step_index: 0,
                rule_index: None,
                chunk_index: 0,
                original_vector: AttackVector::UdpAmplification,
                effective_vector: AttackVector::UdpFlood,
                fallback_reason: Some(PolicyFallback::NoReflectorPorts),
                matched: None,
            }
        );
        let intent = &decision.intents[0].intent;
        assert!(intent.match_criteria.src_ports.is_empty());
        assert!(intent.match_criteria.dst_ports.is_empty());
        assert_eq!(intent.action_type, ActionType::Police);
        assert!(
            intent
                .reason
                .ends_with("[udp_amplification fallback: no reflector source ports]"),
            "{}",
            intent.reason
        );

        let mut no_flood = playbooks;
        no_flood.playbooks.retain(|p| p.name != "carpet_udp");
        assert!(matches!(
            PolicyEngine::new(no_flood, "iad1".into(), 120).evaluate(&event, None),
            Err(PrefixdError::NoPlaybookFound(_))
        ));
    }

    /// Load refuses prefix source-port discard; policy refuses it too, so a
    /// bypassed playbook cannot discard a service's replies across a prefix.
    #[test]
    fn prefix_source_port_discard_is_refused_by_the_policy_scope() {
        let engine = PolicyEngine::new(
            prefix_amplification_playbooks("discard"),
            "iad1".into(),
            120,
        );
        let mut event = make_event("203.0.113.0/24", "udp_amplification", &[]);
        event.top_src_ports_json = Some("[123]".into());
        assert!(matches!(
            engine.evaluate(&event, None),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::PrefixMatchRequiresPorts
            ))
        ));
        // Control: the same host event discards, as ADR 028 allows.
        let mut host = prefix_amplification_playbooks("discard");
        host.playbooks[0].match_criteria.scope = crate::config::EventScope::Host;
        let mut event = make_event("203.0.113.10", "udp_amplification", &[]);
        event.top_src_ports_json = Some("[123]".into());
        let decision = PolicyEngine::new(host, "iad1".into(), 120)
            .evaluate(&event, None)
            .unwrap();
        assert_eq!(decision.intents[0].intent.action_type, ActionType::Discard);
    }

    /// Shifting or decoy reflector ports map onto at most ceil(L / max_ports)
    /// prefix identities; the host scope control keeps one identity per
    /// reported subset (ADR 028), which this bound would fail.
    #[test]
    fn churned_prefix_reports_stay_within_the_library_group_bound() {
        let library = AmplificationConfig::default().library_ports();
        let max_ports = crate::config::default_max_ports();
        let bound = library.len().div_ceil(max_ports);
        assert_eq!((library.len(), max_ports, bound), (20, 5, 4));
        let identities = |victim: &str, scope| {
            let mut playbooks =
                prefix_amplification_playbooks("police\n            rate_bps: 20000000");
            playbooks.playbooks[0].match_criteria.scope = scope;
            let engine = PolicyEngine::new(playbooks, "iad1".into(), 120)
                .with_amplification(library.clone(), max_ports);
            let mut hashes = std::collections::BTreeSet::new();
            for port in &library {
                let mut event = make_event(victim, "udp_amplification", &[]);
                event.top_src_ports_json = Some(format!("[{port}]"));
                for selected in engine.evaluate(&event, None).unwrap().intents {
                    let intent = selected.intent;
                    hashes.insert(intent.match_criteria.scope_hash_for(intent.action_type));
                }
            }
            hashes.len()
        };
        assert_eq!(
            identities("203.0.113.0/24", crate::config::EventScope::Prefix),
            bound
        );
        assert_eq!(
            identities("203.0.113.10", crate::config::EventScope::Host),
            library.len()
        );
    }

    #[test]
    fn amplification_fallback_without_a_matching_playbook_records_the_reason() {
        let engine = PolicyEngine::new(test_playbooks(), "iad1".into(), 120);
        let mut event = make_event("203.0.113.10", "udp_amplification", &[53]);
        event.top_src_ports_json = Some("[53]".into());
        let decision = engine.evaluate(&event, None).unwrap();
        assert_eq!(decision.vector, AttackVector::UdpFlood);
        assert_eq!(decision.intents.len(), 1);
        assert_eq!(
            decision.intents[0].selection,
            PolicySelection {
                playbook: "udp_flood_police".into(),
                step_index: 0,
                rule_index: None,
                chunk_index: 0,
                original_vector: AttackVector::UdpAmplification,
                effective_vector: AttackVector::UdpFlood,
                fallback_reason: Some(PolicyFallback::NoMatchingPlaybook),
                matched: None,
            }
        );
        assert!(
            decision.intents[0]
                .intent
                .reason
                .ends_with("[udp_amplification fallback: no matching udp_amplification playbook]"),
            "{}",
            decision.intents[0].intent.reason
        );
    }

    #[test]
    fn destination_chunks_keep_value_order_identity_after_ranking() {
        for victim in ["203.0.113.10", "2001:db8::10"] {
            let engine = PolicyEngine::new(test_playbooks(), "iad1".into(), 120)
                .with_amplification(vec![], 3);
            let event = make_event(victim, "udp_flood", &[9, 8, 7, 6, 5, 4, 3, 2, 1]);
            let decision = engine.evaluate(&event, None).unwrap();
            assert_eq!(decision.omitted_dst_ports, [1]);
            assert_eq!(
                decision
                    .intents
                    .iter()
                    .map(|i| (
                        i.intent.match_criteria.dst_ports.clone(),
                        i.selection.chunk_index,
                        i.selection.rule_index,
                    ))
                    .collect::<Vec<_>>(),
                [
                    (vec![8, 9], 2, None),
                    (vec![5, 6, 7], 1, None),
                    (vec![2, 3, 4], 0, None),
                ]
            );
            for selected in &decision.intents {
                assert_eq!(
                    selected.selection,
                    PolicySelection {
                        playbook: "udp_flood_police".into(),
                        step_index: 0,
                        rule_index: None,
                        chunk_index: selected.selection.chunk_index,
                        original_vector: AttackVector::UdpFlood,
                        effective_vector: AttackVector::UdpFlood,
                        fallback_reason: None,
                        matched: None,
                    }
                );
            }
        }
    }

    #[test]
    fn rule_intents_keep_distinct_rules_that_share_a_port_in_order() {
        let playbooks: Playbooks = crate::config::parse_yaml(
            "playbooks:\n  - name: amp\n    match: {vector: udp_amplification}\n    steps:\n      - ttl_seconds: 120\n        rules:\n          - match: {src_ports: [53]}\n            action: discard\n          - match: {src_ports: [53, 123]}\n            action: police\n            rate_bps: 20000000\n",
        )
        .unwrap();
        let engine = PolicyEngine::new(playbooks, "iad1".into(), 120)
            .with_amplification(vec![17, 19, 53, 123], 2);
        let mut event = make_event("203.0.113.10", "udp_amplification", &[]);
        event.top_src_ports_json = Some("[123, 53]".into());
        let decision = engine.evaluate(&event, None).unwrap();
        assert_eq!(
            decision
                .intents
                .iter()
                .map(|i| (
                    i.intent.match_criteria.src_ports.clone(),
                    i.intent.action_type,
                    i.intent.action_params.rate_bps,
                    i.selection.rule_index,
                    i.selection.chunk_index,
                ))
                .collect::<Vec<_>>(),
            [
                (vec![53], ActionType::Discard, None, Some(0), 0),
                (
                    vec![53, 123],
                    ActionType::Police,
                    Some(20_000_000),
                    Some(1),
                    0
                ),
            ]
        );
    }

    #[test]
    fn source_chunks_keep_playbook_rule_and_chunk_identity_after_ranking() {
        let playbooks: Playbooks = crate::config::parse_yaml(
            "playbooks:\n  - name: amp\n    match: {vector: udp_amplification}\n    steps:\n      - ttl_seconds: 120\n        rules:\n          - match: {src_ports: [11211]}\n            action: discard\n          - match: {src_ports: from_event}\n            action: discard\n",
        )
        .unwrap();
        let engine = PolicyEngine::new(playbooks, "iad1".into(), 120)
            .with_amplification(vec![17, 53, 123, 389], 2);
        let mut event = make_event("203.0.113.10", "udp_amplification", &[]);
        event.top_src_ports_json = Some("[389, 17, 123, 53]".into());
        let decision = engine.evaluate(&event, None).unwrap();
        assert_eq!(
            decision
                .intents
                .iter()
                .map(|i| (
                    i.intent.match_criteria.src_ports.clone(),
                    i.selection.rule_index,
                    i.selection.chunk_index,
                ))
                .collect::<Vec<_>>(),
            [
                (vec![123, 389], Some(1), 1),
                (vec![17, 53], Some(1), 0),
                (vec![11211], Some(0), 0),
            ]
        );
        for selected in &decision.intents {
            assert_eq!(
                selected.selection.playbook, "amp",
                "unexpected selection {:?}",
                selected.selection
            );
            assert_eq!(selected.selection.step_index, 0);
            assert_eq!(
                selected.selection.original_vector,
                AttackVector::UdpAmplification
            );
            assert_eq!(
                selected.selection.effective_vector,
                AttackVector::UdpAmplification
            );
            assert_eq!(selected.selection.fallback_reason, None);
        }
    }

    const MATCHERS: &str = "
playbooks:
  - name: amp_customer
    match: {vector: udp_amplification, customer_id: cust, min_bps: 100}
    steps:
      - ttl_seconds: 300
        rules:
          - {match: {src_ports: from_event}, action: discard}
  - name: large
    match: {vector: udp_flood, source: fastnetmon, min_bps: 100}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 120}]
  - name: hole
    match: {vector: icmp_flood, service_id: svc_1, min_pps: 10}
    steps: [{action: blackhole, ttl_seconds: 120}]
  - name: service
    match: {vector: udp_flood, customer_id: cust, service_id: svc_1}
    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 120}]
";

    fn matcher_event(ip: &str, vector: &str, source: &str, bps: Option<i64>) -> AttackEvent {
        let mut event = make_event(ip, vector, &[]);
        event.source = source.into();
        event.bps = bps;
        event.pps = None;
        event.top_src_ports_json = Some("[53]".into());
        event
    }

    /// Both address families, matched, unmatched and unknown-customer events,
    /// and an amplification fallback that applies the udp_flood matchers too.
    #[test]
    fn selection_applies_matchers_before_and_after_the_fallback() {
        use crate::domain::{MatchedConstraints, MatchedFloor};
        let engine = PolicyEngine::new(Playbooks::from_yaml(MATCHERS).unwrap(), "p".into(), 120);
        let known = make_context("cust", vec![], vec![]);
        let other = make_context("other", vec![], vec![]);
        for ip in ["203.0.113.10", "2001:db8::10"] {
            for (vector, source, bps, context, expected) in [
                ("udp_flood", "fastnetmon", Some(100), None, Some("large")),
                (
                    "udp_flood",
                    "fastnetmon",
                    Some(99),
                    Some(&known),
                    Some("service"),
                ),
                (
                    "udp_flood",
                    "fastnetmon",
                    None,
                    Some(&known),
                    Some("service"),
                ),
                (
                    "udp_flood",
                    "radware",
                    Some(100),
                    Some(&known),
                    Some("service"),
                ),
                ("udp_flood", "radware", Some(100), Some(&other), None),
                ("udp_flood", "fastnetmon", None, None, None),
                (
                    "udp_amplification",
                    "x",
                    Some(100),
                    Some(&known),
                    Some("amp_customer"),
                ),
                // Fallback: the size, customer or inventory context is missing.
                (
                    "udp_amplification",
                    "x",
                    None,
                    Some(&known),
                    Some("service"),
                ),
                (
                    "udp_amplification",
                    "fastnetmon",
                    Some(100),
                    Some(&other),
                    Some("large"),
                ),
                ("udp_amplification", "x", Some(100), Some(&other), None),
                ("udp_amplification", "x", Some(100), None, None),
            ] {
                let event = matcher_event(ip, vector, source, bps);
                let case = format!("{ip} {vector} {source} {bps:?}");
                match (engine.evaluate(&event, context), expected) {
                    (Ok(decision), Some(name)) => {
                        assert_eq!(decision.intents[0].selection.playbook, name, "{case}")
                    }
                    (Err(PrefixdError::NoPlaybookFound(_)), None) => {}
                    (other, _) => panic!("{case}: {other:?}"),
                }
            }
        }
        // The record carries what matched, with the measured value.
        let event = matcher_event("203.0.113.10", "udp_flood", "fastnetmon", Some(250));
        let decision = engine.evaluate(&event, Some(&known)).unwrap();
        assert_eq!(
            decision.intents[0].selection.matched,
            Some(MatchedConstraints {
                source: Some("fastnetmon".into()),
                bps: Some(MatchedFloor {
                    minimum: 100,
                    actual: 250
                }),
                ..Default::default()
            })
        );
    }

    /// Blackhole and `rules` steps build their records separately from a
    /// single-action step, and must carry the matched values too.
    #[test]
    fn blackhole_and_rules_steps_record_what_matched() {
        use crate::domain::{MatchedConstraints, MatchedFloor};
        let engine = PolicyEngine::new(Playbooks::from_yaml(MATCHERS).unwrap(), "p".into(), 120);
        let known = make_context("cust", vec![], vec![]);
        let mut event = matcher_event("203.0.113.10", "icmp_flood", "x", None);
        event.pps = Some(12);
        let hole = engine.evaluate(&event, Some(&known)).unwrap().intents;
        assert_eq!(hole[0].intent.action_type, ActionType::Blackhole);
        let event = matcher_event("203.0.113.10", "udp_amplification", "x", Some(250));
        let rules = engine.evaluate(&event, Some(&known)).unwrap().intents;
        assert_eq!(rules[0].selection.rule_index, Some(0));
        assert_eq!(
            [&hole[0], &rules[0]].map(|selected| selected.selection.matched.clone()),
            [
                Some(MatchedConstraints {
                    service_id: Some("svc_1".into()),
                    pps: Some(MatchedFloor {
                        minimum: 10,
                        actual: 12
                    }),
                    ..Default::default()
                }),
                Some(MatchedConstraints {
                    customer_id: Some("cust".into()),
                    bps: Some(MatchedFloor {
                        minimum: 100,
                        actual: 250
                    }),
                    ..Default::default()
                }),
            ]
        );
    }

    /// A guardrail refusal of the selected playbook is final: the next entry,
    /// which would police the event, is never tried.
    #[test]
    fn a_guardrail_refusal_never_falls_through_to_the_next_playbook() {
        let books = Playbooks::from_yaml(
            "
playbooks:
  - name: large
    match: {vector: udp_flood, min_bps: 100}
    steps: [{action: discard, ttl_seconds: 120}]
  - name: default
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 120}]
",
        )
        .unwrap();
        let engine = PolicyEngine::new(books, "p".into(), 120);
        let mut event = matcher_event("203.0.113.10", "udp_flood", "a", Some(100));
        assert!(matches!(
            engine.evaluate(&event, None),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::DestinationPortsRequired
            ))
        ));
        // Control: below the floor the second playbook answers.
        event.bps = Some(99);
        let decision = engine.evaluate(&event, None).unwrap();
        assert_eq!(decision.intents[0].selection.playbook, "default");
    }

    /// The inventory decides the customer and service, for both families.
    #[test]
    fn inventory_context_feeds_the_matchers() {
        use crate::config::{Asset, Customer, Inventory, Service};
        let inventory = Inventory::new(vec![Customer {
            customer_id: "cust".into(),
            name: "Customer".into(),
            prefixes: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
            services: vec![Service {
                service_id: "svc_1".into(),
                name: "Service".into(),
                assets: ["203.0.113.10", "2001:db8::10"]
                    .map(|ip| Asset {
                        ip: ip.into(),
                        role: None,
                        interface: None,
                    })
                    .into(),
                allowed_ports: AllowedPorts::default(),
            }],
        }]);
        let engine = PolicyEngine::new(Playbooks::from_yaml(MATCHERS).unwrap(), "p".into(), 120);
        for (ip, selected) in [
            ("203.0.113.10", true),
            ("2001:db8::10", true),
            // The customer's address without a service, and nobody's address.
            ("203.0.113.11", false),
            ("2001:db8::11", false),
            ("198.51.100.1", false),
        ] {
            let event = matcher_event(ip, "udp_flood", "radware", Some(1));
            let context = inventory.lookup_ip(ip);
            assert_eq!(
                engine.evaluate(&event, context.as_ref()).is_ok(),
                selected,
                "{ip}"
            );
        }
    }
}
