use thiserror::Error;
use uuid::Uuid;

/// The answer when a manual admission committed before a later database
/// failure. The mitigation row exists and must be refreshed before retrying.
pub(crate) fn manual_saved_unconfirmed(id: Uuid) -> PrefixdError {
    PrefixdError::Internal(format!(
        "mitigation {id} was saved and may be active; refresh the mitigation and audit before retrying"
    ))
}

/// Bounded reasons for a speaker's refusal to mutate an injection key or lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectionRefusalReason {
    OwnerMismatch,
    KeyUnowned,
    GenerationNotLive,
    Unspecified,
}

impl InjectionRefusalReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OwnerMismatch => "owner_mismatch",
            Self::KeyUnowned => "key_unowned",
            Self::GenerationNotLive => "generation_not_live",
            Self::Unspecified => "unspecified",
        }
    }
}

impl std::fmt::Display for InjectionRefusalReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Error, Debug)]
pub enum PrefixdError {
    // API errors
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("conflict: {0}")]
    Conflict(String),

    /// The speaker refused an admitted row's add, and the row was retired
    /// locally. Unlike the other conflicts this reports committed work, so it
    /// stays the answer after the controller's turn ended.
    #[error("conflict: {0}")]
    RetiredAtAdmission(String),

    /// Ownership is unavailable until immutable withdrawal intent completes.
    /// Manual operations retain 409; detector admission maps this to retryable 503.
    #[error("conflict: {route} has a pending withdrawal")]
    PendingWithdrawal { route: &'static str },

    /// The speaker refused a route mutation because another injection owner, or
    /// none, holds the key (rustbgpd ADR-0141). Nothing changed.
    #[error("untracked local route ({reason}): {message}")]
    InjectionOwnerMismatch {
        reason: InjectionRefusalReason,
        message: String,
    },

    #[error("rate limited, retry after {retry_after_seconds}s")]
    RateLimited { retry_after_seconds: u32 },

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    /// An ingest request claimed a source its credential is not bound to
    /// (ADR 034 §4). The message names the claimed source and, for a token,
    /// the bound one, and echoes no other request field.
    #[error(
        "forbidden: source {claimed:?} is not bound to this credential{}",
        match bound {
            Some(bound) => format!(" (bound to {bound:?})"),
            None => "; ingest routes need an ingest token bound to the source, or an Admin".into(),
        }
    )]
    SourceNotBound {
        claimed: String,
        bound: Option<String>,
    },

    #[error("not found: {0}")]
    NotFound(String),

    #[error("service shutting down")]
    ShuttingDown,

    #[error(
        "controller is in standby: another controller holds this POP's fence; retry against the active controller"
    )]
    Standby,

    /// A detector unban recorded withdrawal intent for every mitigation it
    /// selected, but at least one delete failed or its outcome is unknown.
    /// The intents stay pending for reconciliation; a retry is idempotent.
    #[error("withdrawal incomplete; the pending intent is retained and reconciled: {0}")]
    WithdrawalIncomplete(String),

    /// A detector unban could not read or write its storage: its replay
    /// record, its targets or a withdrawal intent. It deleted nothing; any
    /// intent it recorded stays pending. A resend is safe.
    #[error("detector unban storage unavailable; nothing was deleted, resend it")]
    UnbanStorageUnavailable,

    /// The detector's selected row changed while storage finished an earlier
    /// operation. No extension committed; the same event can be retried.
    #[error("mitigation changed during detector admission; retry the event")]
    BanAdmissionChanged,

    #[error("storage unavailable")]
    StorageUnavailable,

    /// Only the initial withdrawal transaction can leave recording uncertain.
    #[error("withdrawal commit outcome unknown")]
    WithdrawalCommitUnknown(#[source] sqlx::Error),

    /// Automatic mitigations are paused at this POP (ADR 039), so this detector
    /// rule was not created or extended. Not a failure: the ban path records the
    /// event as `paused`, or as partial when an earlier rule was admitted.
    #[error("automatic mitigations are paused at this POP")]
    AutomationPaused,

    /// Automatic mitigations were paused or resumed after this ban read their
    /// state. Nothing was admitted; a resend reads the new state.
    #[error("automatic mitigations were paused or resumed during this ban; retry the event")]
    AutomationChanged,

    /// The pause state could not be read or its change could not be confirmed.
    /// Never read as "not paused".
    #[error("{0}")]
    AutomationStateUnavailable(&'static str),

    /// The credential store could not be read. Distinct from 401 so a storage
    /// outage does not look like a credential problem.
    #[error("credential store unavailable; retry")]
    CredentialStoreUnavailable,

    // Domain errors
    #[error("duplicate event from {detector_source}: {external_id}")]
    DuplicateEvent {
        detector_source: String,
        external_id: String,
        outcome: crate::domain::EventOutcomeRecord,
    },

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("mitigation not found: {0}")]
    MitigationNotFound(Uuid),

    #[error("invalid IP address: {0}")]
    InvalidIpAddress(String),

    #[error("invalid prefix: {0}")]
    InvalidPrefix(String),

    // Guardrail errors
    #[error("guardrail violation: {0}")]
    GuardrailViolation(GuardrailError),

    // Policy errors
    #[error("no playbook found for vector: {0}")]
    NoPlaybookFound(String),

    #[error("IP not owned by any customer: {0}")]
    IpNotOwned(String),

    // BGP errors
    #[error("{backend} does not support FlowSpec family {family}")]
    UnsupportedFlowSpecScope { backend: &'static str, family: i32 },

    #[error("BGP announcement failed: {0}")]
    BgpAnnouncementFailed(String),

    #[error("BGP withdrawal failed: {0}")]
    BgpWithdrawalFailed(String),

    #[error("BGP session error: peer={peer}, error={error}")]
    BgpSessionError { peer: String, error: String },

    // Storage errors
    #[error("database work timed out before commit")]
    DatabaseBudgetExceeded,

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// The database was migrated by a newer release. This binary would write
    /// against a schema it does not understand, so startup refuses instead.
    #[error(
        "database schema is newer than this binary: it records migration {found}, this binary knows up to {known}; start a release that includes that migration, or restore the pre-upgrade database backup"
    )]
    SchemaNewerThanBinary { found: i32, known: i32 },

    #[error(
        "another prefixd instance is applying database migrations; start this one after it finishes"
    )]
    MigrationInProgress,

    /// A migration failed and rolled back; the next start retries it.
    #[error("database migration {version} ({name}) failed and rolled back{hint}")]
    MigrationFailed {
        version: i32,
        name: &'static str,
        hint: &'static str,
        #[source]
        source: sqlx::Error,
    },

    // Config errors
    #[error("configuration error: {0}")]
    Config(String),

    // Internal errors
    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Error, Debug, Clone)]
pub enum GuardrailError {
    #[error("invalid FlowSpec action: {0}")]
    InvalidAction(#[source] crate::domain::FlowSpecActionError),

    #[error("TTL required but not provided")]
    TtlRequired,

    #[error("TTL {ttl}s out of bounds (min={min}, max={max})")]
    TtlOutOfBounds { ttl: u32, min: u32, max: u32 },

    #[error("total FlowSpec lifetime exceeds {max_seconds}s from original creation")]
    LifetimeCapExceeded { max_seconds: u32 },

    #[error("destination prefix /{len} violates length constraint (min=/{min}, max=/{max})")]
    PrefixLengthViolation { len: u8, min: u8, max: u8 },

    #[error("IP {ip} is safelisted")]
    Safelisted { ip: String },

    #[error("IP {ip} not owned by any customer")]
    NotOwned { ip: String },

    #[error("too many ports: {count} (max={max})")]
    TooManyPorts { count: usize, max: usize },

    #[error("too many source ports: {count} (max={max})")]
    TooManySourcePorts { count: usize, max: usize },

    #[error("invalid FlowSpec match: {reason}")]
    InvalidMatch {
        reason: crate::domain::FlowSpecMatchError,
    },

    #[error("fragment matching not allowed (guardrails.allow_fragment_match=false)")]
    FragmentMatchNotAllowed,

    #[error("packet length matching not allowed (guardrails.allow_packet_length_match=false)")]
    PacketLengthMatchNotAllowed,

    #[error("TCP flags matching not allowed (guardrails.allow_tcp_flags_match=false)")]
    TcpFlagsMatchNotAllowed,

    #[error("quota exceeded: {quota_type} ({current}/{max})")]
    QuotaExceeded {
        quota_type: String,
        current: u32,
        max: u32,
    },

    #[error(
        "new mitigation rate exceeded: {current} created at this POP in the last 60s (max_new_per_minute={max})"
    )]
    NewMitigationRateExceeded { current: u32, max: u32 },

    #[error("source prefix matching requires guardrails.allow_src_prefix_match=true")]
    SrcPrefixNotAllowed,

    #[error("detector prefix matching requires guardrails.allow_detector_prefix=true")]
    DetectorPrefixNotAllowed,

    #[error("source {source_name:?} is not in guardrails.detector_prefix_sources")]
    DetectorPrefixSourceNotAllowed { source_name: String },

    #[error("prefix rules require a protocol and at least one destination port, except UDP police")]
    PrefixMatchRequiresPorts,

    #[error("prefix events cannot select a blackhole action")]
    PrefixBlackholeNotAllowed,

    #[error("no allowed ports for service")]
    NoAllowedPorts,

    #[error("UDP/TCP detector discard requires destination ports")]
    DestinationPortsRequired,

    #[error("blackhole mitigations are disabled (blackhole.enabled=false)")]
    BlackholeDisabled,

    #[error("blackhole refused: {reason}")]
    InvalidBlackhole { reason: String },

    #[error("source {source_name:?} is not in blackhole.detector_sources")]
    BlackholeSourceNotAllowed { source_name: String },
}

pub type Result<T> = std::result::Result<T, PrefixdError>;

impl PrefixdError {
    /// Operator-facing text for API answers. Database driver text stays in the
    /// log; every database failure kind shares one message that does not claim
    /// that nothing was saved.
    pub fn public_message(&self) -> String {
        match self {
            Self::Database(_)
            | Self::WithdrawalCommitUnknown(_)
            | Self::DatabaseBudgetExceeded
            | Self::StorageUnavailable => {
                "The database could not complete the request; check the current state before retrying."
                    .to_string()
            }
            _ => self.to_string(),
        }
    }

    pub fn status_code(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode;
        match self {
            Self::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) | Self::SourceNotBound { .. } => StatusCode::FORBIDDEN,
            Self::NotFound(_) | Self::MitigationNotFound(_) => StatusCode::NOT_FOUND,
            Self::ShuttingDown
            | Self::Standby
            | Self::CredentialStoreUnavailable
            | Self::WithdrawalIncomplete(_)
            | Self::UnbanStorageUnavailable
            | Self::BanAdmissionChanged
            | Self::AutomationChanged
            | Self::AutomationStateUnavailable(_)
            | Self::StorageUnavailable
            | Self::WithdrawalCommitUnknown(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::DuplicateEvent { .. }
            | Self::Conflict(_)
            | Self::RetiredAtAdmission(_)
            | Self::PendingWithdrawal { .. }
            | Self::AutomationPaused
            | Self::InjectionOwnerMismatch { .. } => StatusCode::CONFLICT,
            Self::GuardrailViolation(_) | Self::UnsupportedFlowSpecScope { .. } => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            Self::IpNotOwned(_) | Self::InvalidIpAddress(_) | Self::InvalidPrefix(_) => {
                StatusCode::BAD_REQUEST
            }
            Self::NoPlaybookFound(_) => StatusCode::UNPROCESSABLE_ENTITY,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PrefixdError;

    #[test]
    fn database_errors_share_a_public_message_and_keep_display_text_for_logs() {
        let seeded = "seeded-driver-detail";
        let driver = PrefixdError::Database(sqlx::Error::Protocol(seeded.into()));
        assert!(driver.to_string().contains(seeded));
        let public = driver.public_message();
        let unknown = PrefixdError::WithdrawalCommitUnknown(sqlx::Error::Protocol(seeded.into()));
        assert_eq!(unknown.public_message(), public);
        assert_eq!(
            unknown.status_code(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            public,
            PrefixdError::DatabaseBudgetExceeded.public_message()
        );
        assert!(
            public.contains("database could not complete the request"),
            "{public}"
        );
        assert!(
            public.contains("check the current state before retrying"),
            "{public}"
        );
        assert!(!public.contains(seeded));
        assert!(!public.contains("nothing was saved"));
        assert_eq!(
            PrefixdError::InvalidRequest("bad field".into()).public_message(),
            "invalid request: bad field"
        );
    }
}
