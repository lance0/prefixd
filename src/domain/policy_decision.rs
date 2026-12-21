use super::AttackVector;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// The selected step and rule, not their positions in the admission queue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PolicySelection {
    pub playbook: String,
    /// Zero-based position in the playbook at admission. Only step zero executes.
    pub step_index: usize,
    /// Zero-based position in `rules`, null for a single-action step.
    #[schema(required = true)]
    #[serde(deserialize_with = "present_nullable")]
    pub rule_index: Option<usize>,
    /// Zero-based canonical partition within this rule, before admission ranking.
    pub chunk_index: usize,
    pub original_vector: AttackVector,
    pub effective_vector: AttackVector,
    #[schema(required = true)]
    #[serde(deserialize_with = "present_nullable")]
    pub fallback_reason: Option<PolicyFallback>,
    /// The playbook's source, inventory and size matchers that this event
    /// satisfied; absent when it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched: Option<MatchedConstraints>,
}

/// Matchers beyond vector, scope and ports. Only configured ones are present.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MatchedConstraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pps: Option<MatchedFloor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bps: Option<MatchedFloor>,
}

/// A configured `min_pps` or `min_bps` and the event's value that reached it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MatchedFloor {
    pub minimum: u64,
    pub actual: i64,
}

impl std::fmt::Display for MatchedConstraints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let exact = [
            ("source", &self.source),
            ("customer", &self.customer_id),
            ("service", &self.service_id),
        ];
        let floors = [("pps", self.pps), ("bps", self.bps)];
        let parts: Vec<String> = exact
            .into_iter()
            .filter_map(|(name, value)| Some(format!("{name} {}", value.as_ref()?)))
            .chain(floors.into_iter().filter_map(|(name, floor)| {
                let MatchedFloor { minimum, actual } = floor?;
                Some(format!("{name} {actual} (minimum {minimum})"))
            }))
            .collect();
        f.write_str(&parts.join(", "))
    }
}

/// A required key that may be null. Without `default`, a record missing the
/// key fails to decode, so a stored row reads as unreadable, never as `None`.
fn present_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyFallback {
    NoMatchingPlaybook,
    NoReflectorPorts,
}

impl std::fmt::Display for PolicyFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoMatchingPlaybook => "no matching udp_amplification playbook",
            Self::NoReflectorPorts => "no reflector source ports",
        })
    }
}

/// Evidence used at admission, never a gate for a later event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AdmissionCorrelation {
    Disabled,
    Recorded {
        signal_group_id: Uuid,
        min_sources: u32,
        confidence_threshold: f32,
        derived_confidence: f32,
        source_count: i32,
        /// Distinct sources in first-seen order, at most
        /// `MAX_RECORDED_SOURCES`; `source_count` counts them all.
        contributing_sources: Vec<String>,
        explanation: String,
        /// Playbook whose correlation override sets `min_sources` or
        /// `confidence_threshold`; null when both thresholds are global. The
        /// gate is the selected playbook's, after any fallback.
        #[schema(required = true)]
        #[serde(deserialize_with = "present_nullable")]
        gate_playbook: Option<String>,
    },
}

/// Bounds the sources stored in each record and named in its explanation.
pub const MAX_RECORDED_SOURCES: usize = 8;

impl AdmissionCorrelation {
    pub fn signal_group_id(&self) -> Option<Uuid> {
        match self {
            Self::Disabled => None,
            Self::Recorded {
                signal_group_id, ..
            } => Some(*signal_group_id),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DecisionVersion {
    V1,
}

/// Stored once with detector intent. Beyond the matched constraints it holds
/// no event payload, configuration or operator text.
///
/// Rows are immutable, so only additive changes (a new optional field) may
/// keep `V1`. Renaming or removing a field, or adding an enum variant that an
/// older controller cannot read, needs a version bump.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PolicyDecisionRecord {
    pub version: DecisionVersion,
    pub selection: PolicySelection,
    pub correlation: AdmissionCorrelation,
}

/// A row's stored decision. Reading a row never fails on this column: a
/// record from a newer controller or a damaged value is `Unreadable`, so
/// expiry, withdrawal and reconciliation never depend on decoding it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StoredPolicyDecision {
    Recorded(Box<PolicyDecisionRecord>),
    /// Kept as stored, so a rewrite of the row cannot lose it.
    Unreadable(serde_json::Value),
}

impl StoredPolicyDecision {
    pub fn record(&self) -> Option<&PolicyDecisionRecord> {
        match self {
            Self::Recorded(record) => Some(record),
            Self::Unreadable(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn stored(rule_index: Option<Value>, gate_playbook: Option<Value>) -> StoredPolicyDecision {
        let mut value = json!({
            "version": "v1",
            "selection": {
                "playbook": "udp_flood_police", "step_index": 0, "chunk_index": 0,
                "original_vector": "udp_amplification", "effective_vector": "udp_flood",
                "fallback_reason": "no_reflector_ports"
            },
            "correlation": {
                "status": "recorded",
                "signal_group_id": "00000000-0000-4000-8000-0000000000c1",
                "min_sources": 1, "confidence_threshold": 0.5,
                "derived_confidence": 0.9, "source_count": 1,
                "contributing_sources": ["a"], "explanation": "met"
            }
        });
        if let Some(rule_index) = rule_index {
            value["selection"]["rule_index"] = rule_index;
        }
        if let Some(gate_playbook) = gate_playbook {
            value["correlation"]["gate_playbook"] = gate_playbook;
        }
        serde_json::from_value(value).unwrap()
    }

    /// A present null is a value; a missing key makes the whole record unreadable.
    #[test]
    fn missing_nullable_keys_make_the_record_unreadable() {
        let complete = stored(Some(Value::Null), Some(json!("udp_amplification")));
        let record = complete.record().expect("complete record is readable");
        assert_eq!(record.selection.rule_index, None);
        assert!(matches!(
            &record.correlation,
            AdmissionCorrelation::Recorded { gate_playbook: Some(name), .. }
                if name == "udp_amplification"
        ));
        assert!(
            stored(Some(Value::Null), Some(Value::Null))
                .record()
                .is_some()
        );
        for missing in [
            stored(None, Some(Value::Null)),
            stored(Some(json!(1)), None),
        ] {
            assert!(
                matches!(missing, StoredPolicyDecision::Unreadable(_)),
                "{missing:?}"
            );
        }
    }
}
