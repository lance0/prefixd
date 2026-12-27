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

/// Stable machine-readable API error codes. Every code has one HTTP status,
/// except the two fallback codes: `validation_failed` may carry any 4xx status
/// that has no specific code, and `internal_error` any 5xx status except 503.
/// A response keeps its status; it is never rewritten to fit the code.
///
/// The wire name is the snake_case variant name; adding a variant requires a
/// status in [`Self::status`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorCode {
    ValidationFailed,
    InvalidReason,
    MitigationNotActive,
    UntestedProviderConfirmationRequired,
    MalformedJson,
    InvalidBody,
    RequestBodyTimeout,
    PayloadTooLarge,
    UnsupportedMediaType,
    RateLimited,
    RouteNotFound,
    MethodNotAllowed,
    AuthenticationRequired,
    InvalidCredentials,
    InvalidToken,
    TokenRevoked,
    TokenExpired,
    AmbiguousAuthorization,
    WebhookSignatureInvalid,
    SessionEnded,
    Forbidden,
    SessionRequired,
    IngestTokenForbidden,
    TokenPopMismatch,
    SourceNotBound,
    LoginDisabled,
    LoginDisabledMtls,
    NotFound,
    SpeakerObservationUnsupported,
    SpeakerObservationFailed,
    /// Sent only by the dashboard proxy when the controller did not answer;
    /// the controller never emits it.
    UpstreamUnreachable,
    InternalError,
    MutationOutcomeUnknown,
    StorageUnavailable,
    Unavailable,
    LookupUnavailable,
    Standby,
    FenceLost,
    ShuttingDown,
    BanAdmissionChanged,
    AutomationChanged,
    AutomationStateUnavailable,
    WithdrawalIncomplete,
    WithdrawalUnknown,
    CreationUnknown,
    DuplicateEvent,
    Conflict,
    ConflictActiveMitigation,
    ConflictPendingWithdrawal,
    AutomationPaused,
    ConflictUntrackedRoute,
    RetiredAtAdmission,
    ConflictDryRunOwner,
    ConflictManualMarking,
    ConflictWrongPop,
    ConflictBanAdmissionUnknown,
    ConflictOwnershipChanged,
    ConflictSpeakerTarget,
    ConflictUnbanState,
    ConflictWithdrawalState,
    ConflictLifetimeState,
    ConflictSourceScope,
    ConflictPairOverlap,
    ConflictScrubberState,
    ConflictResourceExists,
    ConflictConfigRevision,
    ConflictAutomationRevision,
    TakeoverUnconfirmed,
    ProtectionLossUnconfirmed,
    ConflictLastAdmin,
    AcknowledgmentRejected,
    ConfigInvalid,
    InvalidAction,
    TtlRequired,
    TtlOutOfBounds,
    AttackAgeExceeded,
    LifetimeCapExceeded,
    PrefixLengthViolation,
    Safelisted,
    NotOwned,
    TooManyPorts,
    TooManySourcePorts,
    InvalidMatch,
    FragmentMatchNotAllowed,
    PacketLengthMatchNotAllowed,
    TcpFlagsMatchNotAllowed,
    IcmpTypeCodeMatchNotAllowed,
    QuotaExceeded,
    NewMitigationRateExceeded,
    SrcPrefixNotAllowed,
    DetectorPrefixNotAllowed,
    DetectorPrefixSourceNotAllowed,
    PrefixMatchRequiresPorts,
    PrefixBlackholeNotAllowed,
    NoAllowedPorts,
    DestinationPortsRequired,
    BlackholeDisabled,
    InvalidBlackhole,
    BlackholeSourceNotAllowed,
    UnsupportedFlowspecScope,
    NoPlaybookFound,
}

/// Whether a withdrawal request saved durable intent. Mitigation and
/// diversion withdrawals share this vocabulary. A mitigation error never
/// carries `pending`; its `202` answer does.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WithdrawalOutcome {
    /// Refused before any durable withdrawal write.
    NotSaved,
    /// The withdrawal write's outcome is unconfirmed.
    Unknown,
    /// Withdrawal intent is saved; completion is unconfirmed.
    Pending,
}

impl ApiErrorCode {
    /// Every code the API can emit, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::ValidationFailed,
        Self::InvalidReason,
        Self::MitigationNotActive,
        Self::UntestedProviderConfirmationRequired,
        Self::MalformedJson,
        Self::InvalidBody,
        Self::RequestBodyTimeout,
        Self::PayloadTooLarge,
        Self::UnsupportedMediaType,
        Self::RateLimited,
        Self::RouteNotFound,
        Self::MethodNotAllowed,
        Self::AuthenticationRequired,
        Self::InvalidCredentials,
        Self::InvalidToken,
        Self::TokenRevoked,
        Self::TokenExpired,
        Self::AmbiguousAuthorization,
        Self::WebhookSignatureInvalid,
        Self::SessionEnded,
        Self::Forbidden,
        Self::SessionRequired,
        Self::IngestTokenForbidden,
        Self::TokenPopMismatch,
        Self::SourceNotBound,
        Self::LoginDisabled,
        Self::LoginDisabledMtls,
        Self::NotFound,
        Self::SpeakerObservationUnsupported,
        Self::SpeakerObservationFailed,
        Self::UpstreamUnreachable,
        Self::InternalError,
        Self::MutationOutcomeUnknown,
        Self::StorageUnavailable,
        Self::Unavailable,
        Self::LookupUnavailable,
        Self::Standby,
        Self::FenceLost,
        Self::ShuttingDown,
        Self::BanAdmissionChanged,
        Self::AutomationChanged,
        Self::AutomationStateUnavailable,
        Self::WithdrawalIncomplete,
        Self::WithdrawalUnknown,
        Self::CreationUnknown,
        Self::DuplicateEvent,
        Self::Conflict,
        Self::ConflictActiveMitigation,
        Self::ConflictPendingWithdrawal,
        Self::AutomationPaused,
        Self::ConflictUntrackedRoute,
        Self::RetiredAtAdmission,
        Self::ConflictDryRunOwner,
        Self::ConflictManualMarking,
        Self::ConflictWrongPop,
        Self::ConflictBanAdmissionUnknown,
        Self::ConflictOwnershipChanged,
        Self::ConflictSpeakerTarget,
        Self::ConflictUnbanState,
        Self::ConflictWithdrawalState,
        Self::ConflictLifetimeState,
        Self::ConflictSourceScope,
        Self::ConflictPairOverlap,
        Self::ConflictScrubberState,
        Self::ConflictResourceExists,
        Self::ConflictConfigRevision,
        Self::ConflictAutomationRevision,
        Self::TakeoverUnconfirmed,
        Self::ProtectionLossUnconfirmed,
        Self::ConflictLastAdmin,
        Self::AcknowledgmentRejected,
        Self::ConfigInvalid,
        Self::InvalidAction,
        Self::TtlRequired,
        Self::TtlOutOfBounds,
        Self::AttackAgeExceeded,
        Self::LifetimeCapExceeded,
        Self::PrefixLengthViolation,
        Self::Safelisted,
        Self::NotOwned,
        Self::TooManyPorts,
        Self::TooManySourcePorts,
        Self::InvalidMatch,
        Self::FragmentMatchNotAllowed,
        Self::PacketLengthMatchNotAllowed,
        Self::TcpFlagsMatchNotAllowed,
        Self::IcmpTypeCodeMatchNotAllowed,
        Self::QuotaExceeded,
        Self::NewMitigationRateExceeded,
        Self::SrcPrefixNotAllowed,
        Self::DetectorPrefixNotAllowed,
        Self::DetectorPrefixSourceNotAllowed,
        Self::PrefixMatchRequiresPorts,
        Self::PrefixBlackholeNotAllowed,
        Self::NoAllowedPorts,
        Self::DestinationPortsRequired,
        Self::BlackholeDisabled,
        Self::InvalidBlackhole,
        Self::BlackholeSourceNotAllowed,
        Self::UnsupportedFlowspecScope,
        Self::NoPlaybookFound,
    ];

    /// The only codes an operator withdrawal sends with `withdrawal:
    /// "not_saved"`. Each comes from a check that runs before the withdrawal
    /// write, or from that write failing before its commit. The server labels
    /// any other code `unknown`, and clients read any other code as an
    /// unknown outcome. `frontend/lib/withdrawal-not-saved.json` mirrors this
    /// list for the dashboard.
    pub const WITHDRAWAL_NOT_SAVED: &'static [Self] = &[
        Self::ValidationFailed,
        Self::InvalidReason,
        Self::MitigationNotActive,
        Self::MalformedJson,
        Self::AuthenticationRequired,
        Self::InvalidCredentials,
        Self::InvalidToken,
        Self::TokenRevoked,
        Self::TokenExpired,
        Self::AmbiguousAuthorization,
        Self::WebhookSignatureInvalid,
        Self::SessionEnded,
        Self::Forbidden,
        Self::SessionRequired,
        Self::IngestTokenForbidden,
        Self::TokenPopMismatch,
        Self::SourceNotBound,
        Self::LoginDisabled,
        Self::LoginDisabledMtls,
        Self::NotFound,
        Self::RouteNotFound,
        Self::MethodNotAllowed,
        Self::RequestBodyTimeout,
        Self::Conflict,
        Self::ConflictActiveMitigation,
        Self::ConflictWrongPop,
        Self::ConflictSpeakerTarget,
        Self::ConflictWithdrawalState,
        Self::PayloadTooLarge,
        Self::UnsupportedMediaType,
        Self::InvalidBody,
        Self::RateLimited,
        Self::InternalError,
        Self::StorageUnavailable,
        Self::Unavailable,
        Self::LookupUnavailable,
        Self::Standby,
        Self::FenceLost,
        Self::ShuttingDown,
    ];

    /// Whether `withdrawal: "not_saved"` with this code and `status` is a
    /// confirmed refusal. `internal_error` counts only at `500`: the
    /// withdrawal boundary reports any other `5xx` as `unknown`.
    pub fn confirms_withdrawal_refusal(self, status: axum::http::StatusCode) -> bool {
        Self::WITHDRAWAL_NOT_SAVED.contains(&self)
            && self.allows_status(status)
            && (self != Self::InternalError
                || status == axum::http::StatusCode::INTERNAL_SERVER_ERROR)
    }

    /// Whether a diversion withdrawal may send `withdrawal: "not_saved"` with
    /// this code and `status`: the mitigation set, plus a scrubber-state
    /// conflict that refused the first save. The server sends any other code
    /// as `unknown`.
    pub fn confirms_diversion_withdrawal_refusal(self, status: axum::http::StatusCode) -> bool {
        self.confirms_withdrawal_refusal(status)
            || (self == Self::ConflictScrubberState && self.allows_status(status))
    }

    /// Whether a response with `status` may carry this code: only the code's
    /// own status, except for the two fallback codes, which cover a class.
    pub fn allows_status(self, status: axum::http::StatusCode) -> bool {
        match self {
            Self::ValidationFailed => status.is_client_error(),
            Self::InternalError => {
                status.is_server_error() && status != axum::http::StatusCode::SERVICE_UNAVAILABLE
            }
            _ => status == self.status(),
        }
    }

    /// The status of every code. For the two fallback codes this is their
    /// usual status; [`Self::allows_status`] lists the others they may carry.
    pub const fn status(self) -> axum::http::StatusCode {
        use axum::http::StatusCode;
        match self {
            Self::ValidationFailed
            | Self::InvalidReason
            | Self::MitigationNotActive
            | Self::UntestedProviderConfirmationRequired
            | Self::MalformedJson => StatusCode::BAD_REQUEST,
            Self::RequestBodyTimeout => StatusCode::REQUEST_TIMEOUT,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::InvalidBody
            | Self::InvalidAction
            | Self::TtlRequired
            | Self::TtlOutOfBounds
            | Self::AttackAgeExceeded
            | Self::LifetimeCapExceeded
            | Self::PrefixLengthViolation
            | Self::Safelisted
            | Self::NotOwned
            | Self::TooManyPorts
            | Self::TooManySourcePorts
            | Self::InvalidMatch
            | Self::FragmentMatchNotAllowed
            | Self::PacketLengthMatchNotAllowed
            | Self::TcpFlagsMatchNotAllowed
            | Self::IcmpTypeCodeMatchNotAllowed
            | Self::QuotaExceeded
            | Self::NewMitigationRateExceeded
            | Self::SrcPrefixNotAllowed
            | Self::DetectorPrefixNotAllowed
            | Self::DetectorPrefixSourceNotAllowed
            | Self::PrefixMatchRequiresPorts
            | Self::PrefixBlackholeNotAllowed
            | Self::NoAllowedPorts
            | Self::DestinationPortsRequired
            | Self::BlackholeDisabled
            | Self::InvalidBlackhole
            | Self::BlackholeSourceNotAllowed
            | Self::UnsupportedFlowspecScope
            | Self::NoPlaybookFound
            | Self::ConfigInvalid => StatusCode::UNPROCESSABLE_ENTITY,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::RouteNotFound | Self::NotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::AuthenticationRequired
            | Self::InvalidCredentials
            | Self::InvalidToken
            | Self::TokenRevoked
            | Self::TokenExpired
            | Self::AmbiguousAuthorization
            | Self::WebhookSignatureInvalid
            | Self::SessionEnded => StatusCode::UNAUTHORIZED,
            Self::Forbidden
            | Self::SessionRequired
            | Self::IngestTokenForbidden
            | Self::TokenPopMismatch
            | Self::SourceNotBound
            | Self::LoginDisabled
            | Self::LoginDisabledMtls => StatusCode::FORBIDDEN,
            Self::SpeakerObservationUnsupported => StatusCode::NOT_IMPLEMENTED,
            Self::SpeakerObservationFailed | Self::UpstreamUnreachable => StatusCode::BAD_GATEWAY,
            Self::InternalError | Self::MutationOutcomeUnknown => StatusCode::INTERNAL_SERVER_ERROR,
            Self::StorageUnavailable
            | Self::Unavailable
            | Self::LookupUnavailable
            | Self::Standby
            | Self::FenceLost
            | Self::ShuttingDown
            | Self::BanAdmissionChanged
            | Self::AutomationChanged
            | Self::AutomationStateUnavailable
            | Self::WithdrawalIncomplete
            | Self::WithdrawalUnknown
            | Self::CreationUnknown => StatusCode::SERVICE_UNAVAILABLE,
            Self::DuplicateEvent
            | Self::Conflict
            | Self::ConflictActiveMitigation
            | Self::ConflictPendingWithdrawal
            | Self::AutomationPaused
            | Self::ConflictUntrackedRoute
            | Self::RetiredAtAdmission
            | Self::ConflictDryRunOwner
            | Self::ConflictManualMarking
            | Self::ConflictWrongPop
            | Self::ConflictBanAdmissionUnknown
            | Self::ConflictOwnershipChanged
            | Self::ConflictSpeakerTarget
            | Self::ConflictUnbanState
            | Self::ConflictWithdrawalState
            | Self::ConflictLifetimeState
            | Self::ConflictSourceScope
            | Self::ConflictPairOverlap
            | Self::ConflictScrubberState
            | Self::ConflictResourceExists
            | Self::ConflictConfigRevision
            | Self::ConflictAutomationRevision
            | Self::TakeoverUnconfirmed
            | Self::ProtectionLossUnconfirmed
            | Self::ConflictLastAdmin
            | Self::AcknowledgmentRejected => StatusCode::CONFLICT,
        }
    }
}

/// Why a conflict occurred. The API code comes from this cause, never from the
/// human message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictCause {
    ActiveMitigation,
    PendingWithdrawal,
    UntrackedRoute,
    DryRunOwner,
    ManualMarking,
    WrongPop,
    BanAdmissionUnknown,
    OwnershipChanged,
    SpeakerTarget,
    UnbanState,
    WithdrawalState,
    LifetimeState,
    SourceScope,
    PairOverlap,
    ScrubberState,
    ResourceExists,
    AutomationRevision,
    LastAdmin,
    /// The operations incident episode a scheduler step expected is gone.
    OperationsIncident,
}

impl ConflictCause {
    pub const ALL: &'static [Self] = &[
        Self::ActiveMitigation,
        Self::PendingWithdrawal,
        Self::UntrackedRoute,
        Self::DryRunOwner,
        Self::ManualMarking,
        Self::WrongPop,
        Self::BanAdmissionUnknown,
        Self::OwnershipChanged,
        Self::SpeakerTarget,
        Self::UnbanState,
        Self::WithdrawalState,
        Self::LifetimeState,
        Self::SourceScope,
        Self::PairOverlap,
        Self::ScrubberState,
        Self::ResourceExists,
        Self::AutomationRevision,
        Self::LastAdmin,
        Self::OperationsIncident,
    ];

    pub const fn code(self) -> ApiErrorCode {
        match self {
            Self::ActiveMitigation => ApiErrorCode::ConflictActiveMitigation,
            Self::PendingWithdrawal => ApiErrorCode::ConflictPendingWithdrawal,
            Self::UntrackedRoute => ApiErrorCode::ConflictUntrackedRoute,
            Self::DryRunOwner => ApiErrorCode::ConflictDryRunOwner,
            Self::ManualMarking => ApiErrorCode::ConflictManualMarking,
            Self::WrongPop => ApiErrorCode::ConflictWrongPop,
            Self::BanAdmissionUnknown => ApiErrorCode::ConflictBanAdmissionUnknown,
            Self::OwnershipChanged => ApiErrorCode::ConflictOwnershipChanged,
            Self::SpeakerTarget => ApiErrorCode::ConflictSpeakerTarget,
            Self::UnbanState => ApiErrorCode::ConflictUnbanState,
            Self::WithdrawalState => ApiErrorCode::ConflictWithdrawalState,
            Self::LifetimeState => ApiErrorCode::ConflictLifetimeState,
            Self::SourceScope => ApiErrorCode::ConflictSourceScope,
            Self::PairOverlap => ApiErrorCode::ConflictPairOverlap,
            Self::ScrubberState => ApiErrorCode::ConflictScrubberState,
            Self::ResourceExists => ApiErrorCode::ConflictResourceExists,
            Self::AutomationRevision => ApiErrorCode::ConflictAutomationRevision,
            Self::LastAdmin => ApiErrorCode::ConflictLastAdmin,
            // Only the operations scheduler sees it; no route returns it.
            Self::OperationsIncident => ApiErrorCode::Conflict,
        }
    }
}

/// Why an authentication check failed. The API code comes from this cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnauthorizedCause {
    AuthenticationRequired,
    InvalidCredentials,
    InvalidToken,
    TokenRevoked,
    TokenExpired,
    AmbiguousAuthorization,
    WebhookSignatureInvalid,
    SessionEnded,
}

impl UnauthorizedCause {
    pub const ALL: &'static [Self] = &[
        Self::AuthenticationRequired,
        Self::InvalidCredentials,
        Self::InvalidToken,
        Self::TokenRevoked,
        Self::TokenExpired,
        Self::AmbiguousAuthorization,
        Self::WebhookSignatureInvalid,
        Self::SessionEnded,
    ];

    pub const fn code(self) -> ApiErrorCode {
        match self {
            Self::AuthenticationRequired => ApiErrorCode::AuthenticationRequired,
            Self::InvalidCredentials => ApiErrorCode::InvalidCredentials,
            Self::InvalidToken => ApiErrorCode::InvalidToken,
            Self::TokenRevoked => ApiErrorCode::TokenRevoked,
            Self::TokenExpired => ApiErrorCode::TokenExpired,
            Self::AmbiguousAuthorization => ApiErrorCode::AmbiguousAuthorization,
            Self::WebhookSignatureInvalid => ApiErrorCode::WebhookSignatureInvalid,
            Self::SessionEnded => ApiErrorCode::SessionEnded,
        }
    }
}

/// Why a forbidden check failed. The API code comes from this cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForbiddenCause {
    Forbidden,
    SessionRequired,
    IngestTokenForbidden,
    TokenPopMismatch,
    LoginDisabled,
    LoginDisabledMtls,
}

impl ForbiddenCause {
    pub const ALL: &'static [Self] = &[
        Self::Forbidden,
        Self::SessionRequired,
        Self::IngestTokenForbidden,
        Self::TokenPopMismatch,
        Self::LoginDisabled,
        Self::LoginDisabledMtls,
    ];

    pub const fn code(self) -> ApiErrorCode {
        match self {
            Self::Forbidden => ApiErrorCode::Forbidden,
            Self::SessionRequired => ApiErrorCode::SessionRequired,
            Self::IngestTokenForbidden => ApiErrorCode::IngestTokenForbidden,
            Self::TokenPopMismatch => ApiErrorCode::TokenPopMismatch,
            Self::LoginDisabled => ApiErrorCode::LoginDisabled,
            Self::LoginDisabledMtls => ApiErrorCode::LoginDisabledMtls,
        }
    }
}

#[derive(Error, Debug)]
pub enum PrefixdError {
    // API errors
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("invalid request: {0}")]
    InvalidReason(&'static str),

    #[error("conflict: {message}")]
    Conflict {
        cause: ConflictCause,
        message: String,
    },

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

    #[error("unauthorized: {message}")]
    Unauthorized {
        cause: UnauthorizedCause,
        message: String,
    },

    #[error("forbidden: {message}")]
    Forbidden {
        cause: ForbiddenCause,
        message: String,
    },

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

    /// The request began under a fence tenure that has ended, even if this
    /// controller has since taken the fence back.
    #[error("controller lost the fence for this request; retry against the active controller")]
    FenceLost,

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

    #[error("local blackhole inventory unavailable; nothing was added, retry the event")]
    BlackholeInventoryUnavailable,

    #[error("a stored safelist prefix is invalid; check the controller log for the affected row")]
    InvalidStoredSafelist,

    /// Only an initial withdrawal transaction can leave recording uncertain:
    /// a mitigation withdrawal or the first save of a diversion withdrawal.
    #[error("withdrawal commit outcome unknown")]
    WithdrawalCommitUnknown(#[source] sqlx::Error),

    /// The COMMIT reply of a manual creation was lost: the mitigation may exist.
    /// A detector's admission keeps the driver error, which its ban answers as
    /// retryable.
    #[error("creation commit outcome unknown")]
    CreationCommitUnknown(#[source] sqlx::Error),

    /// A manual blackhole selected providers without a test date for the
    /// victim's address family and did not confirm exactly these (ADR 029).
    #[error(
        "confirm_untested_providers must list exactly the selected providers without a recorded test for this address family: {0:?}"
    )]
    UntestedProviders(Vec<String>),

    /// The COMMIT reply of this mitigation's extension was lost, so its expiry may
    /// have moved.
    #[error("extension commit outcome unknown for mitigation {0}")]
    ExtensionCommitUnknown(Uuid),

    /// The COMMIT reply of a safelist add or delete was lost. The fence was
    /// checked before dispatch, so the entry may or may not be stored.
    #[error("safelist commit outcome unknown")]
    SafelistCommitUnknown(#[source] sqlx::Error),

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
        outcome: Box<crate::domain::EventOutcomeRecord>,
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

    /// A detector ban's refusal, unchanged, with the smaller rule that was
    /// renewed instead of lapsing. Built last, only for the answer.
    #[error("{refusal}")]
    RefusedAndRenewed {
        refusal: Box<PrefixdError>,
        renewed: serde_json::Value,
    },

    // Policy errors
    #[error("no playbook found for vector: {0}")]
    NoPlaybookFound(String),

    #[error("IP not owned by any customer: {0}")]
    IpNotOwned(String),

    // BGP errors
    #[error("injection lease observation is unsupported")]
    LeaseReadUnsupported,

    #[error("injection lease observation timed out")]
    LeaseReadTimeout,

    #[error("{backend} does not support FlowSpec family {family}")]
    UnsupportedFlowSpecScope { backend: &'static str, family: i32 },

    #[error("BGP announcement failed: {0}")]
    BgpAnnouncementFailed(String),

    #[error("{0} RPC deadline exceeded; announcement outcome unconfirmed")]
    BgpAddTimeout(&'static str),

    #[error("{0} RPC read deadline exceeded; no mutation was dispatched")]
    BgpReadTimeout(&'static str),

    #[error("BGP withdrawal failed: {0}")]
    BgpWithdrawalFailed(String),

    #[error("BGP session error: peer={peer}, error={error}")]
    BgpSessionError { peer: String, error: String },

    // Storage errors
    #[error("database work timed out before commit")]
    DatabaseBudgetExceeded,

    /// Not a `source`: an error chain, as `main` prints it, would show the
    /// driver text that [`database_error_text`] leaves out.
    #[error("database error: {}", database_error_text(.0))]
    Database(sqlx::Error),

    /// PostgreSQL canceled a read at the statement limit this client imposed.
    /// The driver text stays out of the message; it remains the error source.
    #[error("database read canceled at the client statement limit")]
    ReadStatementLimit(#[source] sqlx::Error),

    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// The database was migrated by a newer release. This binary would write
    /// against a schema it does not understand, so startup refuses instead.
    #[error(
        "database schema is newer than this binary: it records migration {found}, this binary knows up to {known}; start a release that includes that migration, or restore the pre-upgrade database backup"
    )]
    SchemaNewerThanBinary { found: i32, known: i32 },

    /// Checked before any migration, so the database stays as it was.
    #[error(
        "the database server runs PostgreSQL {found}, but prefixd needs PostgreSQL {minimum} or later; nothing was changed; see \"PostgreSQL 16 minimum\" in the upgrade guide, docs/how-to/upgrading.md"
    )]
    PostgresTooOld { found: i32, minimum: i32 },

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

    #[error(
        "the full {action} TTL would exceed the maximum attack age of {max_seconds}s from first receipt"
    )]
    AttackAgeExceeded {
        action: &'static str,
        max_seconds: u32,
    },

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

    #[error(
        "ICMP type and code matching not allowed (guardrails.allow_icmp_type_code_match=false)"
    )]
    IcmpTypeCodeMatchNotAllowed,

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
    pub fn conflict(cause: ConflictCause, message: impl Into<String>) -> Self {
        Self::Conflict {
            cause,
            message: message.into(),
        }
    }

    pub fn unauthorized(cause: UnauthorizedCause, message: impl Into<String>) -> Self {
        Self::Unauthorized {
            cause,
            message: message.into(),
        }
    }

    pub fn forbidden(cause: ForbiddenCause, message: impl Into<String>) -> Self {
        Self::Forbidden {
            cause,
            message: message.into(),
        }
    }

    /// The SQLSTATE of a database error, for structured log fields and tests.
    pub fn sqlstate(&self) -> Option<String> {
        match self {
            Self::Database(error)
            | Self::ReadStatementLimit(error)
            | Self::SafelistCommitUnknown(error)
            | Self::CreationCommitUnknown(error) => error
                .as_database_error()
                .and_then(|error| error.code())
                .map(Into::into),
            _ => None,
        }
    }

    /// Operator-facing text for API answers. Database failures share one
    /// message that does not claim that nothing was saved; safe detail stays
    /// in the log through the `Database` display text.
    pub fn public_message(&self) -> String {
        match self {
            Self::Database(_)
            | Self::ReadStatementLimit(_)
            | Self::WithdrawalCommitUnknown(_)
            | Self::ExtensionCommitUnknown(_)
            | Self::SafelistCommitUnknown(_)
            | Self::DatabaseBudgetExceeded
            | Self::StorageUnavailable => {
                "The database could not complete the request; check the current state before retrying."
                    .to_string()
            }
            Self::CreationCommitUnknown(_) => {
                "The database did not confirm the save, so the mitigation may exist and be active; look for it in the mitigations and the audit log before you retry."
                    .to_string()
            }
            _ => self.to_string(),
        }
    }

    /// Whether this refused only the rule the event selected, so a smaller rule
    /// that already works for the same attack may be renewed. Every guardrail
    /// chooses here: one that protects the destination or denies the source, the
    /// prefix or the ownership must answer `false`.
    pub(crate) fn spares_smaller_rule(&self) -> bool {
        use GuardrailError::*;
        match self {
            Self::GuardrailViolation(reason) => match reason {
                InvalidAction(_)
                | TtlRequired
                | TtlOutOfBounds { .. }
                | LifetimeCapExceeded { .. }
                | TooManyPorts { .. }
                | TooManySourcePorts { .. }
                | InvalidMatch { .. }
                | FragmentMatchNotAllowed
                | PacketLengthMatchNotAllowed
                | TcpFlagsMatchNotAllowed
                | IcmpTypeCodeMatchNotAllowed
                | QuotaExceeded { .. }
                | NewMitigationRateExceeded { .. }
                | NoAllowedPorts
                | DestinationPortsRequired
                | BlackholeDisabled
                | InvalidBlackhole { .. } => true,
                AttackAgeExceeded { .. }
                | PrefixLengthViolation { .. }
                | Safelisted { .. }
                | NotOwned { .. }
                | SrcPrefixNotAllowed
                | DetectorPrefixNotAllowed
                | DetectorPrefixSourceNotAllowed { .. }
                | PrefixMatchRequiresPorts
                | PrefixBlackholeNotAllowed
                | BlackholeSourceNotAllowed { .. } => false,
            },
            _ => false,
        }
    }

    /// The stable API code for this error. `status_code()` derives from the
    /// same table, so a code and its HTTP status cannot drift.
    pub fn code(&self) -> ApiErrorCode {
        match self {
            Self::InvalidReason(_) => ApiErrorCode::InvalidReason,
            Self::InvalidRequest(_)
            | Self::InvalidIpAddress(_)
            | Self::InvalidPrefix(_)
            | Self::IpNotOwned(_) => ApiErrorCode::ValidationFailed,
            Self::Conflict { cause, .. } => cause.code(),
            Self::RetiredAtAdmission(_) => ApiErrorCode::RetiredAtAdmission,
            Self::PendingWithdrawal { .. } => ApiErrorCode::ConflictPendingWithdrawal,
            Self::InjectionOwnerMismatch { .. } => ApiErrorCode::ConflictUntrackedRoute,
            Self::RateLimited { .. } => ApiErrorCode::RateLimited,
            Self::Unauthorized { cause, .. } => cause.code(),
            Self::Forbidden { cause, .. } => cause.code(),
            Self::SourceNotBound { .. } => ApiErrorCode::SourceNotBound,
            Self::NotFound(_) | Self::MitigationNotFound(_) => ApiErrorCode::NotFound,
            Self::ShuttingDown => ApiErrorCode::ShuttingDown,
            Self::Standby => ApiErrorCode::Standby,
            Self::FenceLost => ApiErrorCode::FenceLost,
            Self::WithdrawalIncomplete(_) => ApiErrorCode::WithdrawalIncomplete,
            Self::UnbanStorageUnavailable | Self::CredentialStoreUnavailable => {
                ApiErrorCode::LookupUnavailable
            }
            Self::BanAdmissionChanged => ApiErrorCode::BanAdmissionChanged,
            Self::StorageUnavailable
            | Self::BlackholeInventoryUnavailable
            | Self::InvalidStoredSafelist
            | Self::ExtensionCommitUnknown(_) => ApiErrorCode::StorageUnavailable,
            Self::WithdrawalCommitUnknown(_) => ApiErrorCode::WithdrawalUnknown,
            Self::CreationCommitUnknown(_) => ApiErrorCode::CreationUnknown,
            Self::UntestedProviders(_) => ApiErrorCode::UntestedProviderConfirmationRequired,
            Self::SafelistCommitUnknown(_) => ApiErrorCode::MutationOutcomeUnknown,
            Self::AutomationPaused => ApiErrorCode::AutomationPaused,
            Self::AutomationChanged => ApiErrorCode::AutomationChanged,
            Self::AutomationStateUnavailable(_) => ApiErrorCode::AutomationStateUnavailable,
            Self::DuplicateEvent { .. } => ApiErrorCode::DuplicateEvent,
            Self::GuardrailViolation(error) => guardrail_code(error),
            Self::RefusedAndRenewed { refusal, .. } => refusal.code(),
            Self::UnsupportedFlowSpecScope { .. } => ApiErrorCode::UnsupportedFlowspecScope,
            Self::NoPlaybookFound(_) => ApiErrorCode::NoPlaybookFound,
            Self::Internal(_)
            | Self::Database(_)
            | Self::ReadStatementLimit(_)
            | Self::DatabaseBudgetExceeded
            | Self::Json(_)
            | Self::Config(_) => ApiErrorCode::InternalError,
            Self::LeaseReadUnsupported
            | Self::LeaseReadTimeout
            | Self::BgpAnnouncementFailed(_)
            | Self::BgpAddTimeout(_)
            | Self::BgpReadTimeout(_)
            | Self::BgpWithdrawalFailed(_)
            | Self::BgpSessionError { .. }
            | Self::Migration(_)
            | Self::SchemaNewerThanBinary { .. }
            | Self::PostgresTooOld { .. }
            | Self::MigrationInProgress
            | Self::MigrationFailed { .. } => ApiErrorCode::InternalError,
        }
    }

    pub fn status_code(&self) -> axum::http::StatusCode {
        self.code().status()
    }
}

/// Text for a database failure in logs and answers. Value-bearing driver
/// messages (data exceptions, raised exceptions, constraint errors, unknown
/// classes and undecodable values) become SQLSTATE and the table, column and
/// constraint names where the driver has them. Ordinary errors keep driver
/// text; P0001 is kept because only prefixd's own migrations and triggers
/// raise it, with fixed guidance and counts.
pub fn database_error_text(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::ColumnDecode { index, .. } => {
            return format!("undecodable column {}", index.trim_matches('"'));
        }
        sqlx::Error::Decode(_) => return "undecodable database value".into(),
        _ => {}
    }
    let Some(driver) = error.as_database_error() else {
        return error.to_string();
    };
    let code = driver.code();
    // P0001 comes only from prefixd's migrations and triggers as fixed
    // guidance plus counts. Classes 28 and 3D name only the user or database.
    let keep = code.as_deref().is_some_and(|code| {
        code == "P0001"
            || matches!(
                code.get(..2),
                Some("08" | "25" | "28" | "3D" | "40" | "42" | "53" | "55" | "57" | "58")
            )
    });
    if keep {
        return error.to_string();
    }
    let mut text = match code.as_deref() {
        Some(code) => format!("SQLSTATE {code}"),
        None => "SQLSTATE unknown".to_string(),
    };
    let column = driver
        .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
        .and_then(|error| error.column());
    for (label, value) in [
        ("table", driver.table()),
        ("column", column),
        ("constraint", driver.constraint()),
    ] {
        if let Some(value) = value {
            text.push_str(&format!(", {label} {value}"));
        }
    }
    text
}

impl From<sqlx::Error> for PrefixdError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

fn guardrail_code(error: &GuardrailError) -> ApiErrorCode {
    match error {
        GuardrailError::InvalidAction(_) => ApiErrorCode::InvalidAction,
        GuardrailError::TtlRequired => ApiErrorCode::TtlRequired,
        GuardrailError::TtlOutOfBounds { .. } => ApiErrorCode::TtlOutOfBounds,
        GuardrailError::AttackAgeExceeded { .. } => ApiErrorCode::AttackAgeExceeded,
        GuardrailError::LifetimeCapExceeded { .. } => ApiErrorCode::LifetimeCapExceeded,
        GuardrailError::PrefixLengthViolation { .. } => ApiErrorCode::PrefixLengthViolation,
        GuardrailError::Safelisted { .. } => ApiErrorCode::Safelisted,
        GuardrailError::NotOwned { .. } => ApiErrorCode::NotOwned,
        GuardrailError::TooManyPorts { .. } => ApiErrorCode::TooManyPorts,
        GuardrailError::TooManySourcePorts { .. } => ApiErrorCode::TooManySourcePorts,
        GuardrailError::InvalidMatch { .. } => ApiErrorCode::InvalidMatch,
        GuardrailError::FragmentMatchNotAllowed => ApiErrorCode::FragmentMatchNotAllowed,
        GuardrailError::PacketLengthMatchNotAllowed => ApiErrorCode::PacketLengthMatchNotAllowed,
        GuardrailError::TcpFlagsMatchNotAllowed => ApiErrorCode::TcpFlagsMatchNotAllowed,
        GuardrailError::IcmpTypeCodeMatchNotAllowed => ApiErrorCode::IcmpTypeCodeMatchNotAllowed,
        GuardrailError::QuotaExceeded { .. } => ApiErrorCode::QuotaExceeded,
        GuardrailError::NewMitigationRateExceeded { .. } => ApiErrorCode::NewMitigationRateExceeded,
        GuardrailError::SrcPrefixNotAllowed => ApiErrorCode::SrcPrefixNotAllowed,
        GuardrailError::DetectorPrefixNotAllowed => ApiErrorCode::DetectorPrefixNotAllowed,
        GuardrailError::DetectorPrefixSourceNotAllowed { .. } => {
            ApiErrorCode::DetectorPrefixSourceNotAllowed
        }
        GuardrailError::PrefixMatchRequiresPorts => ApiErrorCode::PrefixMatchRequiresPorts,
        GuardrailError::PrefixBlackholeNotAllowed => ApiErrorCode::PrefixBlackholeNotAllowed,
        GuardrailError::NoAllowedPorts => ApiErrorCode::NoAllowedPorts,
        GuardrailError::DestinationPortsRequired => ApiErrorCode::DestinationPortsRequired,
        GuardrailError::BlackholeDisabled => ApiErrorCode::BlackholeDisabled,
        GuardrailError::InvalidBlackhole { .. } => ApiErrorCode::InvalidBlackhole,
        GuardrailError::BlackholeSourceNotAllowed { .. } => ApiErrorCode::BlackholeSourceNotAllowed,
    }
}

#[cfg(test)]
mod tests {
    use super::{ApiErrorCode, ConflictCause, ForbiddenCause, PrefixdError, UnauthorizedCause};
    use crate::domain::{FlowSpecActionError, FlowSpecMatchError};
    use axum::http::StatusCode;

    fn check_dashboard_registry(path: &str, codes: impl Iterator<Item = ApiErrorCode>) {
        let server: std::collections::BTreeMap<String, u16> = codes
            .map(|code| {
                let name = serde_json::to_value(code).unwrap();
                (name.as_str().unwrap().to_owned(), code.status().as_u16())
            })
            .collect();
        let dashboard: std::collections::BTreeMap<String, u16> =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default())
                .unwrap_or_default();
        assert!(
            dashboard == server,
            "regenerate {path}:\n{}",
            serde_json::to_string_pretty(&server).unwrap()
        );
    }

    #[test]
    fn dashboard_code_registry_matches_the_server() {
        check_dashboard_registry(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/frontend/lib/api-error-codes.json"
            ),
            ApiErrorCode::ALL.iter().copied(),
        );
    }

    #[test]
    fn dashboard_diversion_only_refusals_match_the_server() {
        check_dashboard_registry(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/frontend/lib/diversion-only-refusals.json"
            ),
            ApiErrorCode::ALL.iter().copied().filter(|code| {
                code.confirms_diversion_withdrawal_refusal(code.status())
                    && !code.confirms_withdrawal_refusal(code.status())
            }),
        );
    }

    /// One row per guardrail. A refusal that protects the destination or denies
    /// the source, the prefix or the ownership never keeps a smaller rule.
    #[test]
    fn each_refusal_reason_decides_whether_a_smaller_rule_is_renewed() {
        use super::GuardrailError::*;
        let source_name = String::from("a");
        let rows = [
            (InvalidAction(FlowSpecActionError::MissingPoliceRate), true),
            (TtlRequired, true),
            (
                TtlOutOfBounds {
                    ttl: 1,
                    min: 2,
                    max: 3,
                },
                true,
            ),
            (LifetimeCapExceeded { max_seconds: 1 }, true),
            (
                AttackAgeExceeded {
                    action: "police",
                    max_seconds: 3600,
                },
                false,
            ),
            (TooManyPorts { count: 2, max: 1 }, true),
            (TooManySourcePorts { count: 2, max: 1 }, true),
            (
                InvalidMatch {
                    reason: FlowSpecMatchError::RequiresUdp,
                },
                true,
            ),
            (FragmentMatchNotAllowed, true),
            (PacketLengthMatchNotAllowed, true),
            (TcpFlagsMatchNotAllowed, true),
            (IcmpTypeCodeMatchNotAllowed, true),
            (
                QuotaExceeded {
                    quota_type: "pop".into(),
                    current: 1,
                    max: 1,
                },
                true,
            ),
            (NewMitigationRateExceeded { current: 1, max: 1 }, true),
            (NoAllowedPorts, true),
            (DestinationPortsRequired, true),
            (BlackholeDisabled, true),
            (
                InvalidBlackhole {
                    reason: "no next hop".into(),
                },
                true,
            ),
            (
                PrefixLengthViolation {
                    len: 24,
                    min: 32,
                    max: 32,
                },
                false,
            ),
            (
                Safelisted {
                    ip: "203.0.113.10".into(),
                },
                false,
            ),
            (
                NotOwned {
                    ip: "203.0.113.10".into(),
                },
                false,
            ),
            (SrcPrefixNotAllowed, false),
            (DetectorPrefixNotAllowed, false),
            (
                DetectorPrefixSourceNotAllowed {
                    source_name: source_name.clone(),
                },
                false,
            ),
            (PrefixMatchRequiresPorts, false),
            (PrefixBlackholeNotAllowed, false),
            (BlackholeSourceNotAllowed { source_name }, false),
        ];
        let mut codes = std::collections::BTreeSet::new();
        for (reason, renews) in rows {
            let error = PrefixdError::GuardrailViolation(reason);
            codes.insert(error.code().status().as_u16());
            assert_eq!(error.spares_smaller_rule(), renews, "{error}");
        }
        assert_eq!(codes, [422].into());
        for error in [
            PrefixdError::ShuttingDown,
            PrefixdError::Standby,
            PrefixdError::FenceLost,
            PrefixdError::AutomationPaused,
            PrefixdError::AutomationChanged,
            PrefixdError::BanAdmissionChanged,
            PrefixdError::StorageUnavailable,
            PrefixdError::DatabaseBudgetExceeded,
            PrefixdError::InvalidRequest("bad".into()),
            PrefixdError::RetiredAtAdmission("another owner".into()),
            PrefixdError::PendingWithdrawal { route: "blackhole" },
            PrefixdError::conflict(ConflictCause::DryRunOwner, "simulation"),
            PrefixdError::Internal("bug".into()),
            PrefixdError::Config("the speaker cannot carry it".into()),
            PrefixdError::ExtensionCommitUnknown(uuid::Uuid::nil()),
            PrefixdError::SafelistCommitUnknown(sqlx::Error::Protocol("lost".into())),
        ] {
            assert!(!error.spares_smaller_rule(), "{error}");
        }
    }

    #[test]
    fn every_api_error_code_has_a_stable_name_and_status() {
        let mut names = std::collections::BTreeSet::new();
        for &code in ApiErrorCode::ALL {
            let name = serde_json::to_value(code)
                .expect("code serializes")
                .as_str()
                .expect("code serializes as a string")
                .to_owned();
            assert!(
                !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                    && !name.starts_with('_')
                    && !name.ends_with('_'),
                "{code:?} has an invalid wire name {name:?}"
            );
            assert!(names.insert(name.clone()), "duplicate code name {name:?}");
            assert!(
                code.status().is_client_error() || code.status().is_server_error(),
                "{code:?} has a non-error status"
            );
        }

        // Exhaustive match: adding an ApiErrorCode variant fails compilation
        // until it has both a stable name and a status in status().
        for &code in ApiErrorCode::ALL {
            let (name, status) = match code {
                ApiErrorCode::ValidationFailed => ("validation_failed", StatusCode::BAD_REQUEST),
                ApiErrorCode::InvalidReason => ("invalid_reason", StatusCode::BAD_REQUEST),
                ApiErrorCode::UntestedProviderConfirmationRequired => (
                    "untested_provider_confirmation_required",
                    StatusCode::BAD_REQUEST,
                ),
                ApiErrorCode::MitigationNotActive => {
                    ("mitigation_not_active", StatusCode::BAD_REQUEST)
                }
                ApiErrorCode::MalformedJson => ("malformed_json", StatusCode::BAD_REQUEST),
                ApiErrorCode::InvalidBody => ("invalid_body", StatusCode::UNPROCESSABLE_ENTITY),
                ApiErrorCode::RequestBodyTimeout => {
                    ("request_body_timeout", StatusCode::REQUEST_TIMEOUT)
                }
                ApiErrorCode::PayloadTooLarge => {
                    ("payload_too_large", StatusCode::PAYLOAD_TOO_LARGE)
                }
                ApiErrorCode::UnsupportedMediaType => {
                    ("unsupported_media_type", StatusCode::UNSUPPORTED_MEDIA_TYPE)
                }
                ApiErrorCode::RateLimited => ("rate_limited", StatusCode::TOO_MANY_REQUESTS),
                ApiErrorCode::RouteNotFound => ("route_not_found", StatusCode::NOT_FOUND),
                ApiErrorCode::MethodNotAllowed => {
                    ("method_not_allowed", StatusCode::METHOD_NOT_ALLOWED)
                }
                ApiErrorCode::AuthenticationRequired => {
                    ("authentication_required", StatusCode::UNAUTHORIZED)
                }
                ApiErrorCode::InvalidCredentials => {
                    ("invalid_credentials", StatusCode::UNAUTHORIZED)
                }
                ApiErrorCode::InvalidToken => ("invalid_token", StatusCode::UNAUTHORIZED),
                ApiErrorCode::TokenRevoked => ("token_revoked", StatusCode::UNAUTHORIZED),
                ApiErrorCode::TokenExpired => ("token_expired", StatusCode::UNAUTHORIZED),
                ApiErrorCode::AmbiguousAuthorization => {
                    ("ambiguous_authorization", StatusCode::UNAUTHORIZED)
                }
                ApiErrorCode::WebhookSignatureInvalid => {
                    ("webhook_signature_invalid", StatusCode::UNAUTHORIZED)
                }
                ApiErrorCode::SessionEnded => ("session_ended", StatusCode::UNAUTHORIZED),
                ApiErrorCode::Forbidden => ("forbidden", StatusCode::FORBIDDEN),
                ApiErrorCode::SessionRequired => ("session_required", StatusCode::FORBIDDEN),
                ApiErrorCode::IngestTokenForbidden => {
                    ("ingest_token_forbidden", StatusCode::FORBIDDEN)
                }
                ApiErrorCode::TokenPopMismatch => ("token_pop_mismatch", StatusCode::FORBIDDEN),
                ApiErrorCode::SourceNotBound => ("source_not_bound", StatusCode::FORBIDDEN),
                ApiErrorCode::LoginDisabled => ("login_disabled", StatusCode::FORBIDDEN),
                ApiErrorCode::LoginDisabledMtls => ("login_disabled_mtls", StatusCode::FORBIDDEN),
                ApiErrorCode::NotFound => ("not_found", StatusCode::NOT_FOUND),
                ApiErrorCode::SpeakerObservationUnsupported => (
                    "speaker_observation_unsupported",
                    StatusCode::NOT_IMPLEMENTED,
                ),
                ApiErrorCode::SpeakerObservationFailed => {
                    ("speaker_observation_failed", StatusCode::BAD_GATEWAY)
                }
                ApiErrorCode::UpstreamUnreachable => {
                    ("upstream_unreachable", StatusCode::BAD_GATEWAY)
                }
                ApiErrorCode::InternalError => {
                    ("internal_error", StatusCode::INTERNAL_SERVER_ERROR)
                }
                ApiErrorCode::MutationOutcomeUnknown => (
                    "mutation_outcome_unknown",
                    StatusCode::INTERNAL_SERVER_ERROR,
                ),
                ApiErrorCode::StorageUnavailable => {
                    ("storage_unavailable", StatusCode::SERVICE_UNAVAILABLE)
                }
                ApiErrorCode::Unavailable => ("unavailable", StatusCode::SERVICE_UNAVAILABLE),
                ApiErrorCode::LookupUnavailable => {
                    ("lookup_unavailable", StatusCode::SERVICE_UNAVAILABLE)
                }
                ApiErrorCode::Standby => ("standby", StatusCode::SERVICE_UNAVAILABLE),
                ApiErrorCode::FenceLost => ("fence_lost", StatusCode::SERVICE_UNAVAILABLE),
                ApiErrorCode::ShuttingDown => ("shutting_down", StatusCode::SERVICE_UNAVAILABLE),
                ApiErrorCode::BanAdmissionChanged => {
                    ("ban_admission_changed", StatusCode::SERVICE_UNAVAILABLE)
                }
                ApiErrorCode::AutomationChanged => {
                    ("automation_changed", StatusCode::SERVICE_UNAVAILABLE)
                }
                ApiErrorCode::AutomationStateUnavailable => (
                    "automation_state_unavailable",
                    StatusCode::SERVICE_UNAVAILABLE,
                ),
                ApiErrorCode::WithdrawalIncomplete => {
                    ("withdrawal_incomplete", StatusCode::SERVICE_UNAVAILABLE)
                }
                ApiErrorCode::WithdrawalUnknown => {
                    ("withdrawal_unknown", StatusCode::SERVICE_UNAVAILABLE)
                }
                ApiErrorCode::CreationUnknown => {
                    ("creation_unknown", StatusCode::SERVICE_UNAVAILABLE)
                }
                ApiErrorCode::DuplicateEvent => ("duplicate_event", StatusCode::CONFLICT),
                ApiErrorCode::Conflict => ("conflict", StatusCode::CONFLICT),
                ApiErrorCode::ConflictActiveMitigation => {
                    ("conflict_active_mitigation", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictPendingWithdrawal => {
                    ("conflict_pending_withdrawal", StatusCode::CONFLICT)
                }
                ApiErrorCode::AutomationPaused => ("automation_paused", StatusCode::CONFLICT),
                ApiErrorCode::ConflictUntrackedRoute => {
                    ("conflict_untracked_route", StatusCode::CONFLICT)
                }
                ApiErrorCode::RetiredAtAdmission => ("retired_at_admission", StatusCode::CONFLICT),
                ApiErrorCode::ConflictDryRunOwner => {
                    ("conflict_dry_run_owner", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictManualMarking => {
                    ("conflict_manual_marking", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictWrongPop => ("conflict_wrong_pop", StatusCode::CONFLICT),
                ApiErrorCode::ConflictBanAdmissionUnknown => {
                    ("conflict_ban_admission_unknown", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictOwnershipChanged => {
                    ("conflict_ownership_changed", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictSpeakerTarget => {
                    ("conflict_speaker_target", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictUnbanState => ("conflict_unban_state", StatusCode::CONFLICT),
                ApiErrorCode::ConflictWithdrawalState => {
                    ("conflict_withdrawal_state", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictLifetimeState => {
                    ("conflict_lifetime_state", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictSourceScope => {
                    ("conflict_source_scope", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictPairOverlap => {
                    ("conflict_pair_overlap", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictScrubberState => {
                    ("conflict_scrubber_state", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictResourceExists => {
                    ("conflict_resource_exists", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictConfigRevision => {
                    ("conflict_config_revision", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictAutomationRevision => {
                    ("conflict_automation_revision", StatusCode::CONFLICT)
                }
                ApiErrorCode::TakeoverUnconfirmed => ("takeover_unconfirmed", StatusCode::CONFLICT),
                ApiErrorCode::ProtectionLossUnconfirmed => {
                    ("protection_loss_unconfirmed", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConflictLastAdmin => ("conflict_last_admin", StatusCode::CONFLICT),
                ApiErrorCode::AcknowledgmentRejected => {
                    ("acknowledgment_rejected", StatusCode::CONFLICT)
                }
                ApiErrorCode::ConfigInvalid => ("config_invalid", StatusCode::UNPROCESSABLE_ENTITY),
                ApiErrorCode::InvalidAction => ("invalid_action", StatusCode::UNPROCESSABLE_ENTITY),
                ApiErrorCode::TtlRequired => ("ttl_required", StatusCode::UNPROCESSABLE_ENTITY),
                ApiErrorCode::TtlOutOfBounds => {
                    ("ttl_out_of_bounds", StatusCode::UNPROCESSABLE_ENTITY)
                }
                ApiErrorCode::AttackAgeExceeded => {
                    ("attack_age_exceeded", StatusCode::UNPROCESSABLE_ENTITY)
                }
                ApiErrorCode::LifetimeCapExceeded => {
                    ("lifetime_cap_exceeded", StatusCode::UNPROCESSABLE_ENTITY)
                }
                ApiErrorCode::PrefixLengthViolation => {
                    ("prefix_length_violation", StatusCode::UNPROCESSABLE_ENTITY)
                }
                ApiErrorCode::Safelisted => ("safelisted", StatusCode::UNPROCESSABLE_ENTITY),
                ApiErrorCode::NotOwned => ("not_owned", StatusCode::UNPROCESSABLE_ENTITY),
                ApiErrorCode::TooManyPorts => ("too_many_ports", StatusCode::UNPROCESSABLE_ENTITY),
                ApiErrorCode::TooManySourcePorts => {
                    ("too_many_source_ports", StatusCode::UNPROCESSABLE_ENTITY)
                }
                ApiErrorCode::InvalidMatch => ("invalid_match", StatusCode::UNPROCESSABLE_ENTITY),
                ApiErrorCode::FragmentMatchNotAllowed => (
                    "fragment_match_not_allowed",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::PacketLengthMatchNotAllowed => (
                    "packet_length_match_not_allowed",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::TcpFlagsMatchNotAllowed => (
                    "tcp_flags_match_not_allowed",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::IcmpTypeCodeMatchNotAllowed => (
                    "icmp_type_code_match_not_allowed",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::QuotaExceeded => ("quota_exceeded", StatusCode::UNPROCESSABLE_ENTITY),
                ApiErrorCode::NewMitigationRateExceeded => (
                    "new_mitigation_rate_exceeded",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::SrcPrefixNotAllowed => {
                    ("src_prefix_not_allowed", StatusCode::UNPROCESSABLE_ENTITY)
                }
                ApiErrorCode::DetectorPrefixNotAllowed => (
                    "detector_prefix_not_allowed",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::DetectorPrefixSourceNotAllowed => (
                    "detector_prefix_source_not_allowed",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::PrefixMatchRequiresPorts => (
                    "prefix_match_requires_ports",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::PrefixBlackholeNotAllowed => (
                    "prefix_blackhole_not_allowed",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::NoAllowedPorts => {
                    ("no_allowed_ports", StatusCode::UNPROCESSABLE_ENTITY)
                }
                ApiErrorCode::DestinationPortsRequired => (
                    "destination_ports_required",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::BlackholeDisabled => {
                    ("blackhole_disabled", StatusCode::UNPROCESSABLE_ENTITY)
                }
                ApiErrorCode::InvalidBlackhole => {
                    ("invalid_blackhole", StatusCode::UNPROCESSABLE_ENTITY)
                }
                ApiErrorCode::BlackholeSourceNotAllowed => (
                    "blackhole_source_not_allowed",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::UnsupportedFlowspecScope => (
                    "unsupported_flowspec_scope",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ApiErrorCode::NoPlaybookFound => {
                    ("no_playbook_found", StatusCode::UNPROCESSABLE_ENTITY)
                }
            };
            assert_eq!(serde_json::to_value(code).unwrap(), serde_json::json!(name));
            assert_eq!(code.status(), status, "{code:?}");
        }
        assert_eq!(names.len(), ApiErrorCode::ALL.len());
    }

    /// One status per code. The only exceptions are the two fallback codes,
    /// which cover a status class.
    #[test]
    fn only_the_two_fallback_codes_carry_more_than_one_status() {
        let statuses: Vec<StatusCode> = (400..=599)
            .filter_map(|code| StatusCode::from_u16(code).ok())
            .collect();
        for &code in ApiErrorCode::ALL {
            let allowed: Vec<StatusCode> = statuses
                .iter()
                .copied()
                .filter(|&status| code.allows_status(status))
                .collect();
            assert!(allowed.contains(&code.status()), "{code:?}");
            match code {
                ApiErrorCode::ValidationFailed => assert!(
                    allowed.iter().all(StatusCode::is_client_error)
                        && allowed.len() == statuses.iter().filter(|s| s.is_client_error()).count(),
                    "{allowed:?}"
                ),
                ApiErrorCode::InternalError => assert!(
                    allowed.iter().all(StatusCode::is_server_error)
                        && !allowed.contains(&StatusCode::SERVICE_UNAVAILABLE)
                        && allowed.len()
                            == statuses.iter().filter(|s| s.is_server_error()).count() - 1,
                    "{allowed:?}"
                ),
                _ => assert_eq!(allowed, vec![code.status()], "{code:?}"),
            }
        }
    }

    #[test]
    fn standby_and_fence_loss_have_distinct_codes_and_statuses() {
        assert_eq!(PrefixdError::Standby.code(), ApiErrorCode::Standby);
        assert_eq!(PrefixdError::FenceLost.code(), ApiErrorCode::FenceLost);
        assert_ne!(PrefixdError::Standby.code(), PrefixdError::FenceLost.code());
        assert_eq!(
            PrefixdError::Standby.status_code(),
            PrefixdError::FenceLost.status_code()
        );
        assert_eq!(
            PrefixdError::FenceLost.status_code(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            PrefixdError::conflict(ConflictCause::WrongPop, "another POP").code(),
            ApiErrorCode::ConflictWrongPop
        );
        assert_eq!(
            PrefixdError::Database(sqlx::Error::Protocol("x".into())).code(),
            ApiErrorCode::InternalError
        );
    }

    #[test]
    fn typed_conflict_causes_pin_every_api_code() {
        for &cause in ConflictCause::ALL {
            let error = PrefixdError::conflict(cause, "message text that may change");
            let expected = match cause {
                ConflictCause::ActiveMitigation => ApiErrorCode::ConflictActiveMitigation,
                ConflictCause::PendingWithdrawal => ApiErrorCode::ConflictPendingWithdrawal,
                ConflictCause::UntrackedRoute => ApiErrorCode::ConflictUntrackedRoute,
                ConflictCause::DryRunOwner => ApiErrorCode::ConflictDryRunOwner,
                ConflictCause::ManualMarking => ApiErrorCode::ConflictManualMarking,
                ConflictCause::WrongPop => ApiErrorCode::ConflictWrongPop,
                ConflictCause::BanAdmissionUnknown => ApiErrorCode::ConflictBanAdmissionUnknown,
                ConflictCause::OwnershipChanged => ApiErrorCode::ConflictOwnershipChanged,
                ConflictCause::SpeakerTarget => ApiErrorCode::ConflictSpeakerTarget,
                ConflictCause::UnbanState => ApiErrorCode::ConflictUnbanState,
                ConflictCause::WithdrawalState => ApiErrorCode::ConflictWithdrawalState,
                ConflictCause::LifetimeState => ApiErrorCode::ConflictLifetimeState,
                ConflictCause::SourceScope => ApiErrorCode::ConflictSourceScope,
                ConflictCause::PairOverlap => ApiErrorCode::ConflictPairOverlap,
                ConflictCause::ScrubberState => ApiErrorCode::ConflictScrubberState,
                ConflictCause::ResourceExists => ApiErrorCode::ConflictResourceExists,
                ConflictCause::AutomationRevision => ApiErrorCode::ConflictAutomationRevision,
                ConflictCause::LastAdmin => ApiErrorCode::ConflictLastAdmin,
                ConflictCause::OperationsIncident => ApiErrorCode::Conflict,
            };
            assert_eq!(cause.code(), expected, "{cause:?}");
            assert_eq!(error.code(), expected, "{cause:?}");
        }
    }

    #[test]
    fn typed_unauthorized_and_forbidden_causes_pin_every_api_code() {
        for &cause in UnauthorizedCause::ALL {
            let error = PrefixdError::unauthorized(cause, "message text that may change");
            let expected = match cause {
                UnauthorizedCause::AuthenticationRequired => ApiErrorCode::AuthenticationRequired,
                UnauthorizedCause::InvalidCredentials => ApiErrorCode::InvalidCredentials,
                UnauthorizedCause::InvalidToken => ApiErrorCode::InvalidToken,
                UnauthorizedCause::TokenRevoked => ApiErrorCode::TokenRevoked,
                UnauthorizedCause::TokenExpired => ApiErrorCode::TokenExpired,
                UnauthorizedCause::AmbiguousAuthorization => ApiErrorCode::AmbiguousAuthorization,
                UnauthorizedCause::WebhookSignatureInvalid => ApiErrorCode::WebhookSignatureInvalid,
                UnauthorizedCause::SessionEnded => ApiErrorCode::SessionEnded,
            };
            assert_eq!(cause.code(), expected, "{cause:?}");
            assert_eq!(error.code(), expected, "{cause:?}");
        }
        for &cause in ForbiddenCause::ALL {
            let error = PrefixdError::forbidden(cause, "message text that may change");
            let expected = match cause {
                ForbiddenCause::Forbidden => ApiErrorCode::Forbidden,
                ForbiddenCause::SessionRequired => ApiErrorCode::SessionRequired,
                ForbiddenCause::IngestTokenForbidden => ApiErrorCode::IngestTokenForbidden,
                ForbiddenCause::TokenPopMismatch => ApiErrorCode::TokenPopMismatch,
                ForbiddenCause::LoginDisabled => ApiErrorCode::LoginDisabled,
                ForbiddenCause::LoginDisabledMtls => ApiErrorCode::LoginDisabledMtls,
            };
            assert_eq!(cause.code(), expected, "{cause:?}");
            assert_eq!(error.code(), expected, "{cause:?}");
        }
    }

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

    #[test]
    fn database_error_text_hides_values_and_keeps_ordinary_driver_text() {
        use sqlx::error::{DatabaseError, ErrorKind};
        use std::borrow::Cow;

        #[derive(Debug)]
        struct Driver {
            message: &'static str,
            code: Option<&'static str>,
            table: Option<&'static str>,
            constraint: Option<&'static str>,
        }
        impl std::fmt::Display for Driver {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.message)
            }
        }
        impl std::error::Error for Driver {}
        impl DatabaseError for Driver {
            fn message(&self) -> &str {
                self.message
            }
            fn code(&self) -> Option<Cow<'_, str>> {
                self.code.map(Cow::Borrowed)
            }
            fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
                self
            }
            fn constraint(&self) -> Option<&str> {
                self.constraint
            }
            fn table(&self) -> Option<&str> {
                self.table
            }
            fn kind(&self) -> ErrorKind {
                ErrorKind::Other
            }
        }

        const VALUE: &str = "seeded-row-value";
        for (code, keep) in [
            (Some("22P02"), false),
            (Some("P0002"), false),
            (Some("23514"), false),
            (Some("ZZ001"), false),
            (None, false),
            (Some("P0001"), true),
            (Some("08006"), true),
            (Some("28P01"), true),
            (Some("3D000"), true),
            (Some("42P01"), true),
            (Some("42601"), true),
            (Some("57014"), true),
            (Some("42501"), true),
            (Some("55P03"), true),
        ] {
            let error = PrefixdError::Database(sqlx::Error::Database(Box::new(Driver {
                message: VALUE,
                code,
                table: Some("operators"),
                constraint: Some("operators_role_known"),
            })));
            let text = error.to_string();
            if keep {
                assert!(text.contains(VALUE), "{code:?}: {text}");
            } else {
                assert!(!text.contains(VALUE), "{code:?}: {text}");
                // `main` prints the whole chain of a startup error.
                let chain = format!("{:?}", anyhow::Error::from(error));
                assert!(!chain.contains(VALUE), "{code:?}: {chain}");
                assert!(text.contains("SQLSTATE"), "{code:?}: {text}");
                if let Some(code) = code {
                    assert!(text.contains(code), "{code:?}: {text}");
                }
                assert!(text.contains("table operators"), "{code:?}: {text}");
                assert!(
                    text.contains("constraint operators_role_known"),
                    "{code:?}: {text}"
                );
            }
        }

        let decode = PrefixdError::Database(sqlx::Error::ColumnDecode {
            index: "role".into(),
            source: Box::new(std::io::Error::other("seeded-role-value")),
        });
        assert_eq!(
            decode.to_string(),
            "database error: undecodable column role"
        );
        let decode = PrefixdError::Database(sqlx::Error::Decode(Box::new(std::io::Error::other(
            "seeded-value",
        ))));
        assert_eq!(
            decode.to_string(),
            "database error: undecodable database value"
        );
        let protocol = PrefixdError::Database(sqlx::Error::Protocol("seeded-driver-detail".into()));
        assert!(protocol.to_string().contains("seeded-driver-detail"));
    }
}
