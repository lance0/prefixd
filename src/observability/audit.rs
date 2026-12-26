use jiff::Timestamp;
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;
use uuid::Uuid;

/// Actor types for audit log entries
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    System,
    Detector,
    Operator,
}

impl ActorType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Detector => "detector",
            Self::Operator => "operator",
        }
    }

    /// The persisted `actor_type` of a withdrawal, deferral or audit record.
    /// An unknown value falls back to `System`, never a privileged kind.
    pub fn from_recorded(value: &str) -> Self {
        match value {
            "operator" => Self::Operator,
            "detector" => Self::Detector,
            _ => Self::System,
        }
    }
}

/// Who created a mitigation. `Operator` is a manual mitigation by that
/// actor. `Detector` is admitted on the detector path for the event's bound
/// `source`, and `actor_type` and `actor_id` name the credential (ADR 034 §6):
/// `token:<name>` or `webhook:<adapter>` as a detector, or the Admin who
/// claimed the source as an operator. Admission reads only the variant.
#[derive(Debug, Clone)]
pub enum CreationActor {
    Operator(String),
    Detector {
        source: String,
        actor_type: ActorType,
        actor_id: String,
        /// The pause revision the ban read; admission refuses any other (ADR 039).
        automation_revision: i64,
    },
}

impl CreationActor {
    /// A detector actor named by its source, for tests and fixtures. It read the
    /// pause state of a POP that was never paused.
    pub fn detector(source: &str) -> Self {
        Self::Detector {
            source: source.into(),
            actor_type: ActorType::Detector,
            actor_id: source.into(),
            automation_revision: 0,
        }
    }
}

/// Audit log entry
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct AuditEntry {
    pub audit_id: Uuid,
    pub timestamp: Timestamp,
    pub schema_version: u32,
    pub actor_type: ActorType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    pub details: serde_json::Value,
}

impl AuditEntry {
    pub fn new(
        actor_type: ActorType,
        actor_id: Option<String>,
        action: &str,
        target_type: Option<&str>,
        target_id: Option<String>,
        details: serde_json::Value,
    ) -> Self {
        Self {
            audit_id: Uuid::new_v4(),
            timestamp: Timestamp::now(),
            schema_version: 1,
            actor_type,
            actor_id,
            action: action.to_string(),
            target_type: target_type.map(String::from),
            target_id,
            details,
        }
    }

    pub(crate) fn attack_already_ended(
        event: &crate::domain::AttackEvent,
        actor: (ActorType, &str),
        unban: Option<Uuid>,
    ) -> Self {
        Self::new(
            actor.0,
            Some(actor.1.into()),
            event.outcome.outcome.as_str(),
            Some("event"),
            Some(event.event_id.to_string()),
            serde_json::json!({
                "source": event.source,
                "victim_ip": event.victim_ip,
                "unban_event_id": unban,
                "reason": event.outcome.outcome_reason,
            }),
        )
    }

    /// Create entry for event ingestion
    pub fn event_ingested(source: &str, event_id: Uuid, victim_ip: &str, vector: &str) -> Self {
        Self::new(
            ActorType::Detector,
            Some(source.to_string()),
            "ingest",
            Some("event"),
            Some(event_id.to_string()),
            serde_json::json!({
                "victim_ip": victim_ip,
                "vector": vector
            }),
        )
    }

    /// Create entry for mitigation announcement
    pub fn mitigation_announced(mitigation_id: Uuid, victim_ip: &str, action_type: &str) -> Self {
        Self::new(
            ActorType::System,
            None,
            "announce",
            Some("mitigation"),
            Some(mitigation_id.to_string()),
            serde_json::json!({
                "victim_ip": victim_ip,
                "action_type": action_type
            }),
        )
    }

    /// Entry for a pause or resume of automatic mitigations, written in the
    /// transaction that changes the control row (ADR 039).
    pub fn automation_changed(
        before: &crate::domain::AutomationControl,
        after: &crate::domain::AutomationControl,
        actor: &str,
        reason: Option<&str>,
    ) -> Self {
        let mut details = serde_json::json!({
            "pop": after.pop,
            "revision": after.revision,
            "reason": reason,
        });
        let pause = if after.paused { after } else { before };
        details["paused_at"] = serde_json::json!(pause.paused_at);
        if !after.paused {
            details["paused_by"] = serde_json::json!(pause.paused_by);
            details["pause_reason"] = serde_json::json!(pause.reason);
        }
        Self::new(
            ActorType::Operator,
            Some(actor.to_string()),
            if after.paused {
                "pause_automation"
            } else {
                "resume_automation"
            },
            Some("pop"),
            Some(after.pop.clone()),
            details,
        )
    }

    /// Entry for an admitted mitigation, written in its admission transaction.
    pub fn mitigation_created(m: &crate::domain::Mitigation, actor: &CreationActor) -> Self {
        let (actor_type, actor_id, detector) = match actor {
            CreationActor::Operator(id) => (ActorType::Operator, id, None),
            CreationActor::Detector {
                source,
                actor_type,
                actor_id,
                ..
            } => (*actor_type, actor_id, Some((m.triggering_event_id, source))),
        };
        let mut action_params = m.action_params.clone();
        if let (Some(rule), Some(stored)) = (&mut action_params.blackhole, &m.upstreams) {
            // Markers are internal, and the audit log is readable by operators.
            rule.large_communities
                .retain(|community| !stored.has_marker(*community));
        }
        let mut details = serde_json::json!({
            "pop": m.pop,
            "customer_id": m.customer_id,
            "victim_ip": m.victim_ip,
            "scope": m.match_criteria,
            "action_type": m.action_type,
            "action_params": action_params,
            "ttl_seconds": (m.expires_at - m.created_at).as_secs(),
            "expires_at": m.expires_at,
            "origin_mode": m.origin_mode.map(crate::config::OperationMode::as_str),
            "reason": m.reason,
        });
        if let Some(stored) = &m.upstreams {
            let names: Vec<_> = stored.providers.iter().map(|p| &p.name).collect();
            details["upstreams"] = serde_json::json!(names);
        }
        if !m.match_criteria.dst_prefix.is_empty() {
            details["destination_owned"] = serde_json::json!(m.customer_id.is_some());
        }
        if let Some((event_id, source)) = detector {
            details["event_id"] = serde_json::json!(event_id);
            details["source"] = serde_json::json!(source);
        }
        Self::new(
            actor_type,
            Some(actor_id.clone()),
            "create",
            Some("mitigation"),
            Some(m.mitigation_id.to_string()),
            details,
        )
    }

    /// The unban recorded inside the ban's hold (ADR 036). It keeps the
    /// credential's kind: an Admin claiming the source is an operator, not a
    /// detector.
    pub fn unban_deferred(
        mitigation: &crate::domain::Mitigation,
        deferred: &crate::domain::DeferredUnban,
        hold_until: jiff::Timestamp,
    ) -> Self {
        Self::new(
            ActorType::from_recorded(&deferred.actor_type),
            Some(deferred.actor.clone()),
            "unban_deferred",
            Some("mitigation"),
            Some(mitigation.mitigation_id.to_string()),
            serde_json::json!({
                "operation_id": deferred.operation_id,
                "source": deferred.source,
                "unban_event_id": deferred.event_id,
                "hold_until": hold_until,
            }),
        )
    }

    /// A re-ban or operator extension cleared a deferral (ADR 036 §3).
    pub fn unban_deferral_cleared(
        mitigation: &crate::domain::Mitigation,
        deferred: &crate::domain::DeferredUnban,
        actor_type: ActorType,
        actor: &str,
        cleared_by: &str,
    ) -> Self {
        Self::new(
            actor_type,
            Some(actor.to_string()),
            "unban_deferral_cleared",
            Some("mitigation"),
            Some(mitigation.mitigation_id.to_string()),
            serde_json::json!({
                "operation_id": deferred.operation_id,
                "unban_event_id": deferred.event_id,
                "cleared_by": cleared_by,
            }),
        )
    }

    /// Create entry for mitigation withdrawal
    pub fn mitigation_withdrawn(
        mitigation_id: Uuid,
        reason: &str,
        operator_id: Option<&str>,
    ) -> Self {
        let actor_type = if operator_id.is_some() {
            ActorType::Operator
        } else {
            ActorType::System
        };

        Self::new(
            actor_type,
            operator_id.map(String::from),
            "withdraw",
            Some("mitigation"),
            Some(mitigation_id.to_string()),
            serde_json::json!({ "reason": reason }),
        )
    }

    /// Create entry for mitigation escalation
    pub fn mitigation_escalated(mitigation_id: Uuid, from_action: &str, to_action: &str) -> Self {
        Self::new(
            ActorType::System,
            None,
            "escalate",
            Some("mitigation"),
            Some(mitigation_id.to_string()),
            serde_json::json!({
                "from_action": from_action,
                "to_action": to_action
            }),
        )
    }

    /// Entry for a local operator created by an Admin session or `prefixdctl`.
    pub fn operator_created(actor: &str, operator_id: Uuid, username: &str, role: &str) -> Self {
        Self::new(
            ActorType::Operator,
            Some(actor.to_string()),
            "operator.create",
            Some("operator"),
            Some(operator_id.to_string()),
            serde_json::json!({
                "username": username,
                "role": role
            }),
        )
    }

    /// Entry for a local operator deleted by an Admin session.
    pub fn operator_deleted(actor: &str, operator_id: Uuid, username: &str, role: &str) -> Self {
        Self::new(
            ActorType::Operator,
            Some(actor.to_string()),
            "operator.delete",
            Some("operator"),
            Some(operator_id.to_string()),
            serde_json::json!({
                "username": username,
                "role": role
            }),
        )
    }

    /// Entry for a local password changed by its account or reset by an Admin.
    /// `own` is true for a self-change. Neither password nor hash is recorded.
    pub fn operator_password_changed(
        actor: &str,
        operator_id: Uuid,
        username: &str,
        own: bool,
    ) -> Self {
        Self::new(
            ActorType::Operator,
            Some(actor.to_string()),
            "operator.password_change",
            Some("operator"),
            Some(operator_id.to_string()),
            serde_json::json!({
                "username": username,
                "self": own
            }),
        )
    }

    /// The sign-in itself creates or restores the account. Keep identity
    /// claims out of the audit log, including the user-chosen display name.
    pub(crate) fn sso_account_activated(identity_id: Uuid, restored: bool) -> Self {
        let actor = crate::domain::directory_actor(identity_id);
        Self::new(
            ActorType::Operator,
            Some(actor.clone()),
            if restored {
                "sso_account.restore"
            } else {
                "sso_account.create"
            },
            Some("sso_account"),
            Some(actor),
            serde_json::json!({}),
        )
    }

    /// Entry for a directory account deleted by an Admin session. The target
    /// is the account's permanent audit ID, `oidc:<account_id>`. Details are
    /// empty: issuer and subject stay in the Admin-only directory account list.
    pub fn sso_account_deleted(actor: &str, identity_id: Uuid) -> Self {
        Self::new(
            ActorType::Operator,
            Some(actor.to_string()),
            "sso_account.delete",
            Some("sso_account"),
            Some(crate::domain::directory_actor(identity_id)),
            serde_json::json!({}),
        )
    }

    /// Entry for a refused detector event. `stored` is false when the refusal
    /// came before the event was stored: `target_id` then names no event row.
    pub fn guardrail_rejected(
        event: &crate::domain::AttackEvent,
        actor: (ActorType, &str),
        outcome: &str,
        guardrail: &str,
        reason: &str,
        stored: bool,
    ) -> Self {
        Self::new(
            actor.0,
            Some(actor.1.to_string()),
            "reject",
            Some("event"),
            Some(event.event_id.to_string()),
            serde_json::json!({
                "source": event.source,
                "external_event_id": event.external_event_id,
                "victim_ip": event.victim_ip,
                "customer_id": event.customer_id,
                "vector": event.vector,
                "outcome": outcome,
                "guardrail": guardrail,
                "reason": reason,
                "stored": stored,
            }),
        )
    }

    /// Create entry for safelist change
    pub fn safelist_added(prefix: &str, operator_id: &str, reason: Option<&str>) -> Self {
        Self::new(
            ActorType::Operator,
            Some(operator_id.to_string()),
            "safelist_add",
            Some("safelist"),
            Some(prefix.to_string()),
            serde_json::json!({ "reason": reason }),
        )
    }

    pub fn safelist_removed(prefix: &str, operator_id: &str, reason: Option<&str>) -> Self {
        Self::new(
            ActorType::Operator,
            Some(operator_id.to_string()),
            "safelist_remove",
            Some("safelist"),
            Some(prefix.to_string()),
            serde_json::json!({ "reason": reason }),
        )
    }
}

/// Audit log writer (JSON Lines format)
pub struct AuditLogWriter {
    writer: Mutex<BufWriter<File>>,
}

impl AuditLogWriter {
    pub fn new<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;

        Ok(Self {
            writer: Mutex::new(BufWriter::new(file)),
        })
    }

    pub fn write(&self, entry: &AuditEntry) -> std::io::Result<()> {
        let json = serde_json::to_string(entry)?;
        let mut writer = self.writer.lock().unwrap();
        writeln!(writer, "{}", json)?;
        writer.flush()?;
        Ok(())
    }

    pub fn write_batch(&self, entries: &[AuditEntry]) -> std::io::Result<()> {
        let mut writer = self.writer.lock().unwrap();
        for entry in entries {
            let json = serde_json::to_string(entry)?;
            writeln!(writer, "{}", json)?;
        }
        writer.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_audit_entry_serialization() {
        let entry =
            AuditEntry::event_ingested("fastnetmon", Uuid::new_v4(), "203.0.113.10", "udp_flood");

        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("\"action\":\"ingest\""));
        assert!(json.contains("\"actor_type\":\"detector\""));
    }

    /// A deferred unban keeps the authenticated credential's kind; an Admin
    /// claiming the source is an operator, not a detector (ADR 036).
    #[test]
    fn deferred_unban_audit_preserves_actor_kind() {
        use crate::domain::{
            ActionParams, ActionType, AttackVector, DeferredUnban, MatchCriteria, MitigationIntent,
        };
        let mitigation = crate::domain::Mitigation::from_intent(
            MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "test".into(),
                match_criteria: MatchCriteria::default(),
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 60,
                reason: "test".into(),
                unban_hold_seconds: 300,
            },
            "192.0.2.1".into(),
            AttackVector::UdpFlood,
        );
        for (actor_type, expected) in [
            ("operator", ActorType::Operator),
            ("detector", ActorType::Detector),
            ("system", ActorType::System),
            ("unknown", ActorType::System),
        ] {
            let deferred = DeferredUnban {
                operation_id: Uuid::new_v4(),
                event_id: Uuid::new_v4(),
                source: "hold-test".into(),
                actor_type: actor_type.into(),
                actor: "anonymous".into(),
                reason: "Detector unban: hold-test".into(),
                deferred_at: Timestamp::now(),
            };
            let entry = AuditEntry::unban_deferred(&mitigation, &deferred, mitigation.expires_at);
            assert_eq!(entry.actor_type, expected, "{actor_type}");
            assert_eq!(entry.actor_id.as_deref(), Some("anonymous"));
            assert_eq!(entry.action, "unban_deferred");
        }
    }

    #[test]
    fn test_audit_log_writer() {
        let temp_file = NamedTempFile::new().unwrap();
        let writer = AuditLogWriter::new(temp_file.path()).unwrap();

        let entry = AuditEntry::event_ingested("test", Uuid::new_v4(), "203.0.113.10", "udp_flood");

        writer.write(&entry).unwrap();

        let contents = std::fs::read_to_string(temp_file.path()).unwrap();
        assert!(contents.contains("ingest"));
        assert!(contents.ends_with('\n'));
    }
}
