use jiff::Timestamp;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::api::handlers::MitigationResponse;

#[allow(
    dead_code,
    reason = "documentation-only schema enum for hand-built string fields"
)]
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperationsIncidentStatus {
    Open,
    Resolved,
}

#[allow(
    dead_code,
    reason = "documentation-only schema enum for hand-built string fields"
)]
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperationsIncidentCause {
    WithdrawalPending,
    SpeakerObservation,
    ReconciliationFailing,
    RouterSessionDown,
    DetectorSilent,
    DetectorTrafficStale,
}

/// One operations incident frame, carrying the full current snapshot.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct OperationsIncidentEvent {
    pub incident_id: Uuid,
    pub pop: String,
    pub kind: crate::domain::OperationsIncidentKind,
    #[schema(value_type = OperationsIncidentStatus)]
    pub status: String,
    #[schema(value_type = Vec<OperationsIncidentCause>)]
    pub causes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub opened_at: Timestamp,
    pub updated_at: Timestamp,
    pub resolved_at: Option<Timestamp>,
}

/// WebSocket message types for real-time updates.
///
/// Event ingestion is deliberately not a frame type: the feed carries
/// mitigation and scrubber lifecycle changes, while event lists keep their API
/// refresh. Add a frame type only together with a sender.
#[derive(Clone, Debug, Serialize, ToSchema)]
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
    use std::collections::BTreeSet;

    use utoipa::OpenApi;

    use super::*;

    fn sample_mitigation() -> MitigationResponse {
        MitigationResponse {
            announcement_outcome: None,
            withdrawal_pending: None,
            mitigation_id: Uuid::nil(),
            status: "active".into(),
            customer_id: None,
            service_id: None,
            pop: "pop-a".into(),
            victim_ip: "203.0.113.10".into(),
            vector: "udp_flood".into(),
            action_type: "police".into(),
            rate_bps: Some(8_000_000),
            dscp: None,
            vpn_scope: None,
            dst_prefix: "203.0.113.10/32".into(),
            src_prefix: None,
            protocol: Some(17),
            dst_ports: vec![53],
            src_ports: vec![],
            fragment: None,
            packet_length: None,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2026-01-01T00:05:00Z".into(),
            withdrawn_at: None,
            triggering_event_id: Uuid::nil(),
            last_event_id: Uuid::nil(),
            scope_hash: "scope".into(),
            reason: "test".into(),
            policy_decision: None,
            acknowledged_at: None,
            acknowledged_by: None,
            origin_mode: None,
            unban_hold_until: None,
            deferred_by: None,
            correlation: None,
            blackhole: None,
            upstreams: Vec::new(),
            export_evidence: None,
        }
    }

    fn sample_diversion() -> crate::scrubber::Diversion {
        serde_json::from_value(serde_json::json!({
            "id": Uuid::nil(),
            "controller_incarnation": Uuid::nil(),
            "controller_epoch": 0,
            "pop": "pop-a",
            "customer_id": "cust-a",
            "profile": {
                "id": "scrubber-a",
                "revision": "rev-1",
                "router_peers": ["192.0.2.1"],
                "policy_binding": "binding",
                "qualification_receipt": "receipt",
                "destinations": ["192.0.2.2"]
            },
            "rule": {
                "nlri": {
                    "dst_prefix": "203.0.113.10/32",
                    "protocol": 17,
                    "dst_ports": [53]
                },
                "owner": "scrubber-a",
                "revision": 1
            },
            "created_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-01T00:01:00Z",
            "actor": "alice",
            "reason": "test",
            "dry_run": false,
            "status": "active",
            "windows": []
        }))
        .unwrap()
    }

    fn frame_shape(message: &WsMessage) -> (&'static str, &'static [&'static str]) {
        match message {
            WsMessage::MitigationCreated { .. } => ("mitigation_created", &["mitigation"]),
            WsMessage::MitigationUpdated { .. } => ("mitigation_updated", &["mitigation"]),
            WsMessage::MitigationExpired { .. } => ("mitigation_expired", &["mitigation_id"]),
            WsMessage::MitigationWithdrawn { .. } => ("mitigation_withdrawn", &["mitigation_id"]),
            WsMessage::DiversionUpdated { .. } => ("diversion_updated", &["diversion"]),
            WsMessage::ScrubberUpdated { .. } => ("scrubber_updated", &["profile", "state"]),
            WsMessage::OperationsIncident { .. } => ("operations_incident", &["incident"]),
            WsMessage::ResyncRequired {} => ("resync_required", &[]),
        }
    }

    #[test]
    fn every_websocket_frame_matches_the_openapi_schema() {
        let incident = OperationsIncidentEvent {
            incident_id: Uuid::nil(),
            pop: "pop-a".into(),
            kind: crate::domain::OperationsIncidentKind::Controller,
            status: "open".into(),
            causes: vec!["speaker_observation".into()],
            detail: None,
            opened_at: Timestamp::now(),
            updated_at: Timestamp::now(),
            resolved_at: None,
        };
        let messages = vec![
            WsMessage::MitigationCreated {
                mitigation: sample_mitigation(),
            },
            WsMessage::MitigationUpdated {
                mitigation: sample_mitigation(),
            },
            WsMessage::MitigationExpired {
                mitigation_id: Uuid::nil().to_string(),
            },
            WsMessage::MitigationWithdrawn {
                mitigation_id: Uuid::nil().to_string(),
            },
            WsMessage::DiversionUpdated {
                diversion: Box::new(sample_diversion()),
            },
            WsMessage::ScrubberUpdated {
                profile: "scrubber-a".into(),
                state: crate::scrubber::ProfileState::default(),
            },
            WsMessage::OperationsIncident { incident },
            WsMessage::ResyncRequired {},
        ];

        let doc = serde_json::to_value(crate::api::ApiDoc::openapi()).unwrap();
        let variants = doc["components"]["schemas"]["WsMessage"]["oneOf"]
            .as_array()
            .unwrap();
        assert_eq!(variants.len(), messages.len());
        let mut seen = BTreeSet::new();

        for message in &messages {
            let (tag, fields) = frame_shape(message);
            let value = serde_json::to_value(message).unwrap();
            let object = value.as_object().unwrap();
            assert_eq!(object["type"], tag);
            let mut actual_fields: Vec<_> = object
                .keys()
                .filter(|field| field.as_str() != "type")
                .map(String::as_str)
                .collect();
            actual_fields.sort_unstable();
            let mut expected_fields = fields.to_vec();
            expected_fields.sort_unstable();
            assert_eq!(actual_fields, expected_fields, "{tag}");

            let variant = variants
                .iter()
                .find(|variant| {
                    variant["properties"]["type"]["enum"]
                        .as_array()
                        .is_some_and(|values| values.iter().any(|value| value == tag))
                })
                .unwrap_or_else(|| panic!("{tag} has no schema variant"));
            assert!(seen.insert(tag), "{tag} appears twice");
            let mut schema_fields: Vec<_> = variant["properties"]
                .as_object()
                .unwrap()
                .keys()
                .filter(|field| field.as_str() != "type")
                .map(String::as_str)
                .collect();
            schema_fields.sort_unstable();
            assert_eq!(schema_fields, expected_fields, "{tag} schema fields");
            let mut required: Vec<_> = variant["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|field| field.as_str().unwrap())
                .filter(|field| *field != "type")
                .collect();
            required.sort_unstable();
            assert_eq!(required, expected_fields, "{tag} required fields");
        }
        assert_eq!(seen.len(), variants.len());

        let schemas = &doc["components"]["schemas"];
        assert_eq!(
            schemas["OperationsIncidentEvent"]["properties"]["kind"]["$ref"],
            "#/components/schemas/OperationsIncidentKind"
        );
        assert_eq!(
            schemas["OperationsIncidentKind"]["enum"],
            serde_json::json!(["controller", "detector"])
        );
        assert_eq!(
            schemas["OperationsIncidentEvent"]["properties"]["status"]["$ref"],
            "#/components/schemas/OperationsIncidentStatus"
        );
        assert_eq!(
            schemas["OperationsIncidentStatus"]["enum"],
            serde_json::json!(["open", "resolved"])
        );
        assert_eq!(
            schemas["OperationsIncidentEvent"]["properties"]["causes"]["items"]["$ref"],
            "#/components/schemas/OperationsIncidentCause"
        );
        assert_eq!(
            schemas["OperationsIncidentCause"]["enum"],
            serde_json::json!([
                "withdrawal_pending",
                "speaker_observation",
                "reconciliation_failing",
                "router_session_down",
                "detector_silent",
                "detector_traffic_stale"
            ])
        );

        let feed = &doc["paths"]["/v1/ws/feed"]["get"];
        let mut responses: Vec<_> = feed["responses"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        responses.sort_unstable();
        assert_eq!(responses, ["101", "401", "503"]);
        assert!(
            feed["responses"]["101"]["description"]
                .as_str()
                .unwrap()
                .contains("`WsMessage`")
        );
    }

    #[test]
    fn operations_incident_frame_carries_status_and_episode_identity() {
        let id = Uuid::nil();
        let now = Timestamp::now();
        let value = serde_json::to_value(WsMessage::OperationsIncident {
            incident: OperationsIncidentEvent {
                incident_id: id,
                pop: "pop-a".into(),
                kind: crate::domain::OperationsIncidentKind::Controller,
                status: "open".into(),
                causes: vec!["speaker_observation".into()],
                detail: None,
                opened_at: now,
                updated_at: now,
                resolved_at: None,
            },
        })
        .unwrap();
        assert_eq!(value["type"], "operations_incident");
        assert_eq!(value["incident"]["incident_id"], id.to_string());
        assert_eq!(value["incident"]["kind"], "controller");
        assert_eq!(value["incident"]["status"], "open");
        assert_eq!(value["incident"]["pop"], "pop-a");
        assert_eq!(
            value["incident"]["causes"],
            serde_json::json!(["speaker_observation"])
        );
        assert!(value["incident"]["resolved_at"].is_null());
    }
}
