import type { Mitigation, OperationsIncidentKind, ScrubberDiversion, ScrubberState } from "@/lib/api"

export type OperationsIncidentStatus = "open" | "resolved"
export type OperationsIncidentCause =
  | "withdrawal_pending"
  | "speaker_observation"
  | "reconciliation_failing"
  | "router_session_down"
  | "detector_silent"
  | "detector_traffic_stale"

export interface OperationsIncidentEvent {
  incident_id: string
  pop: string
  kind: OperationsIncidentKind
  status: OperationsIncidentStatus
  causes: OperationsIncidentCause[]
  detail?: string
  opened_at: string
  updated_at: string
  resolved_at: string | null
}

// Event ingestion is not a frame type: event lists keep their API refresh.
export type WsMessage =
  | { type: "mitigation_created"; mitigation: Mitigation }
  | { type: "mitigation_updated"; mitigation: Mitigation }
  | { type: "mitigation_expired"; mitigation_id: string }
  | { type: "mitigation_withdrawn"; mitigation_id: string }
  | { type: "diversion_updated"; diversion: ScrubberDiversion }
  | { type: "scrubber_updated"; profile: string; state: ScrubberState }
  | { type: "operations_incident"; incident: OperationsIncidentEvent }
  | { type: "resync_required" }

export type ConnectionState = "connecting" | "connected" | "polling" | "disconnected" | "error"
