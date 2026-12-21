use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::api::handlers::MitigationResponse;

/// One operations incident frame, carrying the full current snapshot.
#[derive(Clone, Debug, Serialize)]
pub struct OperationsIncidentEvent {
    pub incident_id: Uuid,
    pub pop: String,
    pub status: String,
    pub causes: Vec<String>,
    pub opened_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

/// WebSocket message types for real-time updates.
///
/// Event ingestion is deliberately not a frame type: the feed carries
/// mitigation and scrubber lifecycle changes, while event lists keep their API
/// refresh. Add a frame type only together with a sender.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsMessage {
    /// A new mitigation was created
    MitigationCreated { mitigation: MitigationResponse },

    /// An existing mitigation was updated
    MitigationUpdated { mitigation: MitigationResponse },

    /// A mitigation expired due to TTL
    MitigationExpired { mitigation_id: String },

    /// A mitigation was manually withdrawn
    MitigationWithdrawn { mitigation_id: String },

    /// A durable diversion admission or lifecycle transition.
    DiversionUpdated {
        diversion: Box<crate::scrubber::Diversion>,
    },

    /// Current bounded readiness and re-arm state for a configured profile.
    ScrubberUpdated {
        profile: String,
        state: crate::scrubber::ProfileState,
    },

    /// An operations incident opened, changed causes or resolved.
    OperationsIncident { incident: OperationsIncidentEvent },

    /// Client fell behind, needs to resync
    ResyncRequired {},
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operations_incident_frame_carries_status_and_episode_identity() {
        let id = Uuid::nil();
        let now = Utc::now();
        let value = serde_json::to_value(WsMessage::OperationsIncident {
            incident: OperationsIncidentEvent {
                incident_id: id,
                pop: "pop-a".into(),
                status: "open".into(),
                causes: vec!["speaker_observation".into()],
                opened_at: now,
                updated_at: now,
                resolved_at: None,
            },
        })
        .unwrap();
        assert_eq!(value["type"], "operations_incident");
        assert_eq!(value["incident"]["incident_id"], id.to_string());
        assert_eq!(value["incident"]["status"], "open");
        assert_eq!(value["incident"]["pop"], "pop-a");
        assert_eq!(
            value["incident"]["causes"],
            serde_json::json!(["speaker_observation"])
        );
        assert!(value["incident"]["resolved_at"].is_null());
    }
}
