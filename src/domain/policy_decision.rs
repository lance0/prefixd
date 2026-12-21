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
    pub rule_index: Option<usize>,
    /// Zero-based canonical partition within this rule, before admission ranking.
    pub chunk_index: usize,
    pub original_vector: AttackVector,
    pub effective_vector: AttackVector,
    #[schema(required = true)]
    pub fallback_reason: Option<PolicyFallback>,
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
            Self::NoMatchingPlaybook => "no udp_amplification playbook",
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
        contributing_sources: Vec<String>,
        explanation: String,
    },
}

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

/// Stored once with detector intent. No event payload, configuration or operator text.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PolicyDecisionRecord {
    pub version: DecisionVersion,
    pub selection: PolicySelection,
    pub correlation: AdmissionCorrelation,
}
