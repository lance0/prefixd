use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use uuid::Uuid;

use super::{AttackVector, PolicyDecisionRecord, StoredPolicyDecision};
use crate::config::OperationMode;
use crate::error::{PrefixdError, Result};

/// A detector unban recorded while the ban's hold was still open (ADR 036).
///
/// It is a decision, not withdrawal intent: nothing has been sent to the
/// speaker, so a later ban or operator extension may clear it. When the TTL
/// expiry path ends the row, it builds the immutable withdrawal request from
/// this identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredUnban {
    pub operation_id: Uuid,
    pub event_id: Uuid,
    pub source: String,
    pub actor_type: String,
    pub actor: String,
    pub reason: String,
    pub deferred_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MitigationStatus {
    /// Pre-admission state inside the controller: `Mitigation::from_intent`
    /// starts here and `activate()` runs before `admit_mitigation` stores the
    /// row, and no release has persisted it. A stored row with this status is
    /// not live intent: it parses for responses and exact filters, but quotas,
    /// conflicts, ownership, expiry, reconciliation and withdrawal ignore it.
    Pending,
    Active,
    // Legacy state: no code path produces it. Kept so stored rows and old
    // API filters still parse, and live-state queries still cover old rows.
    Escalated,
    Expired,
    Withdrawn,
    /// Legacy terminal state: no longer produced since 0.20.0, which stopped
    /// storing a row when the initial announcement failed. Rows stored by 0.19
    /// and earlier remain, so it still parses for responses and old filters.
    Rejected,
}

impl MitigationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Escalated => "escalated",
            Self::Expired => "expired",
            Self::Withdrawn => "withdrawn",
            Self::Rejected => "rejected",
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active | Self::Escalated)
    }
}

impl std::fmt::Display for MitigationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for MitigationStatus {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "active" => Ok(Self::Active),
            "escalated" => Ok(Self::Escalated),
            "expired" => Ok(Self::Expired),
            "withdrawn" => Ok(Self::Withdrawn),
            "rejected" => Ok(Self::Rejected),
            _ => Err(format!("unknown status: {}", s)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionType {
    Police,
    Discard,
    /// Manual VPN destination rule, marking packets with an exact DSCP value.
    Mark,
    /// Unicast host route, not a FlowSpec action (ADR 027).
    Blackhole,
}

impl ActionType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Police => "police",
            Self::Discard => "discard",
            Self::Mark => "mark",
            Self::Blackhole => "blackhole",
        }
    }
}

impl std::fmt::Display for ActionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for ActionType {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "police" => Ok(Self::Police),
            "discard" => Ok(Self::Discard),
            "mark" => Ok(Self::Mark),
            "blackhole" => Ok(Self::Blackhole),
            _ => Err(format!("unknown action: {}", s)),
        }
    }
}

/// Unknown keys fail closed: ignoring a match key would widen the rule (ADR 028).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MatchCriteria {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<super::VpnScopeSnapshot>,
    pub dst_prefix: String,
    /// Optional conventional source CIDR. Absent keeps legacy rule identities.
    #[serde(
        default,
        with = "canonical_source_prefix",
        skip_serializing_if = "Option::is_none"
    )]
    pub src_prefix: Option<String>,
    pub protocol: Option<u8>,
    pub dst_ports: Vec<u16>,
    /// UDP source ports (RFC 8955 type 6), an equality set stored sorted and
    /// deduplicated. Empty means absent.
    #[serde(
        default,
        with = "canonical_src_ports",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub src_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment: Option<FragmentMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_length: Option<PacketLengthRange>,
    /// TCP flags (RFC 8955 type 9); requires protocol 6. Absent when not matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<TcpFlagsMatch>,
    /// ICMP type (RFC 8955 type 7), an exact value 0..=255. Needs protocol 1 on
    /// IPv4 or 58 on IPv6. Absent when not matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<u8>,
    /// ICMP code (RFC 8955 type 8), an exact value 0..=255. Requires `icmp_type`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_code: Option<u8>,
}

/// Sorted, deduplicated ports: the one form source ports are stored, compared and hashed in.
pub fn canonical_ports(ports: &[u16]) -> Vec<u16> {
    canonicalize_ports(ports.to_vec())
}

/// Apply to new destination matches only. Stored terms identify the original wire rule.
pub(crate) fn canonicalize_ports(mut ports: Vec<u16>) -> Vec<u16> {
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Serde adapter: source ports are canonical whenever they are read or written.
pub(super) mod canonical_src_ports {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(ports: &[u16], serializer: S) -> Result<S::Ok, S::Error> {
        super::canonical_ports(ports).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u16>, D::Error> {
        Ok(super::canonical_ports(&Vec::deserialize(deserializer)?))
    }
}

/// Source CIDRs are canonical when persisted or restored; invalid input fails closed.
pub(crate) mod canonical_source_prefix {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        prefix: &Option<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        prefix
            .as_deref()
            .map(super::super::canonical_source_prefix)
            .transpose()
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<String>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .as_deref()
            .map(super::super::canonical_source_prefix)
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

/// Fragment match (RFC 8955 type 12). Only non-first fragments (IsF) are matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FragmentMatch {
    NonFirst,
}

impl FragmentMatch {
    /// The RFC 8955 bitmask, encoded with the match bit set. Never the IPv6-reserved 0x01.
    pub fn bitmask(self) -> u8 {
        match self {
            Self::NonFirst => 0x02,
        }
    }
}

/// One TCP flag of the RFC 8955 type 9 bitmask, declared in bit order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TcpFlag {
    Fin,
    Syn,
    Rst,
    Psh,
    Ack,
    Urg,
    Ece,
    Cwr,
}

impl TcpFlag {
    const ALL: [Self; 8] = [
        Self::Fin,
        Self::Syn,
        Self::Rst,
        Self::Psh,
        Self::Ack,
        Self::Urg,
        Self::Ece,
        Self::Cwr,
    ];

    pub fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// A set of TCP flags held as its bitmask, so it has one canonical form. JSON is
/// the list of flag names in bit order; duplicates collapse.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpFlags(u8);

impl TcpFlags {
    pub fn bits(self) -> u8 {
        self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    fn iter(self) -> impl Iterator<Item = TcpFlag> {
        TcpFlag::ALL
            .into_iter()
            .filter(move |flag| self.0 & flag.bit() != 0)
    }
}

impl FromIterator<TcpFlag> for TcpFlags {
    fn from_iter<I: IntoIterator<Item = TcpFlag>>(flags: I) -> Self {
        Self(flags.into_iter().fold(0, |mask, flag| mask | flag.bit()))
    }
}

impl<const N: usize> From<[TcpFlag; N]> for TcpFlags {
    fn from(flags: [TcpFlag; N]) -> Self {
        flags.into_iter().collect()
    }
}

impl Serialize for TcpFlags {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for TcpFlags {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Ok(Vec::<TcpFlag>::deserialize(deserializer)?
            .into_iter()
            .collect())
    }
}

/// TCP flags (RFC 8955 type 9) as one conjunction: every `set` flag is set and
/// every `not_set` flag is clear; other flags are unconstrained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TcpFlagsMatch {
    #[serde(default, skip_serializing_if = "TcpFlags::is_empty")]
    #[schema(value_type = Vec<TcpFlag>)]
    pub set: TcpFlags,
    #[serde(default, skip_serializing_if = "TcpFlags::is_empty")]
    #[schema(value_type = Vec<TcpFlag>)]
    pub not_set: TcpFlags,
}

impl TcpFlagsMatch {
    /// `(set, not_set)` bitmasks, the identity of the match.
    pub fn masks(&self) -> (u8, u8) {
        (self.set.bits(), self.not_set.bits())
    }

    /// The bitmask terms `(not, value)`, ANDed, each with the match bit. The set
    /// flags form one term; each clear flag needs its own NOT term, because a
    /// multi-bit NOT term means "not all of these are set".
    pub fn terms(&self) -> Vec<(bool, u8)> {
        (!self.set.is_empty())
            .then_some((false, self.set.bits()))
            .into_iter()
            .chain(self.not_set.iter().map(|flag| (true, flag.bit())))
            .collect()
    }

    /// Inverse of [`Self::terms`]; any other term list is not prefixd's form.
    pub fn from_terms(terms: &[(bool, u16)]) -> Option<Self> {
        let (mut set, mut not_set) = (0, 0);
        for &(not, value) in terms {
            *(if not { &mut not_set } else { &mut set }) |= u8::try_from(value).ok()?;
        }
        let decoded = Self {
            set: TcpFlags(set),
            not_set: TcpFlags(not_set),
        };
        let canonical = decoded.terms();
        (canonical.len() == terms.len()
            && canonical
                .iter()
                .zip(terms)
                .all(|(&(not, value), &observed)| (not, u16::from(value)) == observed))
        .then_some(decoded)
    }
}

/// `SYN+ACK`, `SYN !ACK` or `!FIN !RST`: set flags joined by `+`, then each clear flag.
impl std::fmt::Display for TcpFlagsMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = |flag: TcpFlag| format!("{flag:?}").to_uppercase();
        let set = self.set.iter().map(name).collect::<Vec<_>>().join("+");
        let parts = (!set.is_empty())
            .then_some(set)
            .into_iter()
            .chain(self.not_set.iter().map(|flag| format!("!{}", name(flag))));
        write!(f, "{}", parts.collect::<Vec<_>>().join(" "))
    }
}

/// One inclusive total-IP-length range (RFC 8955 type 10); both bounds are required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PacketLengthRange {
    pub min: u16,
    pub max: u16,
}

impl MatchCriteria {
    pub fn compute_scope_hash(&self) -> String {
        if let Some(hash) = super::FlowSpecNlri::from(self).extended_identity() {
            return hash;
        }
        let mut hasher = Sha256::new();
        hasher.update(self.dst_prefix.as_bytes());
        if let Some(proto) = self.protocol {
            hasher.update([proto]);
        }
        let mut sorted_ports = self.dst_ports.clone();
        sorted_ports.sort();
        sorted_ports.dedup(); // Remove duplicates for consistent hashing
        for port in &sorted_ports {
            hasher.update(port.to_be_bytes());
        }
        hex::encode(&hasher.finalize()[..16])
    }

    /// Scope hash for `action_type`. FlowSpec keeps `compute_scope_hash` byte for byte;
    /// a blackhole is domain-separated so it never shares a FlowSpec scope.
    pub fn scope_hash_for(&self, action_type: ActionType) -> String {
        match action_type {
            ActionType::Police | ActionType::Discard | ActionType::Mark => {
                self.compute_scope_hash()
            }
            ActionType::Blackhole => blackhole_identity(&self.dst_prefix),
        }
    }
}

/// Identity of a blackhole host route: a kind tag plus the canonical prefix. Valid
/// prefixes never contain the tag, so no FlowSpec scope or NLRI hash input matches it.
pub(crate) fn blackhole_identity(prefix: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"prefixd:blackhole\0");
    match prefix.parse::<ipnet::IpNet>() {
        Ok(prefix) => hasher.update(prefix.to_string().as_bytes()),
        Err(_) => hasher.update(prefix.as_bytes()),
    }
    hex::encode(&hasher.finalize()[..16])
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u64>,
    /// A blackhole's route, frozen at admission (ADR 027). Absent for FlowSpec,
    /// so FlowSpec rows serialize byte for byte as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blackhole: Option<super::BlackholeRule>,
    /// Injection owner a leased FlowSpec rule was added under (ADR 027),
    /// snapshotted at admission; absent for an unleased rule, so existing rows
    /// serialize byte for byte as before.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub injection_owner: String,
}

/// Intent produced by policy engine, before guardrails
#[derive(Debug, Clone)]
pub struct MitigationIntent {
    pub event_id: Uuid,
    pub customer_id: Option<String>,
    pub service_id: Option<String>,
    pub pop: String,
    pub match_criteria: MatchCriteria,
    pub action_type: ActionType,
    pub action_params: ActionParams,
    pub ttl_seconds: u32,
    /// Effective detector-unban hold for this ban (ADR 036). Zero turns it off.
    pub unban_hold_seconds: u32,
    pub reason: String,
}

/// Database row representation
#[derive(Debug, Clone, FromRow)]
pub struct MitigationRow {
    pub mitigation_id: Uuid,
    pub scope_hash: String,
    pub pop: String,
    pub customer_id: Option<String>,
    pub service_id: Option<String>,
    pub victim_ip: String,
    pub vector: String,
    pub match_json: String,
    pub action_type: String,
    pub action_params_json: Option<String>,
    pub status: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub updated_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub expires_at: Timestamp,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub withdrawn_at: Option<Timestamp>,
    pub triggering_event_id: Uuid,
    pub last_event_id: Uuid,
    pub escalated_from_id: Option<Uuid>,
    pub reason: Option<String>,
    pub rejection_reason: Option<String>,
    #[sqlx(json(nullable))]
    pub policy_decision: Option<StoredPolicyDecision>,
    /// Parsed in [`Mitigation::from_row`], so an error names the row. A query
    /// that omits the column fails; it never reads as a local blackhole.
    pub upstreams: Option<serde_json::Value>,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub acknowledged_at: Option<Timestamp>,
    pub acknowledged_by: Option<String>,
    pub signal_group_id: Option<Uuid>,
    pub origin_mode: Option<String>,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub unban_hold_requested_until: Option<Timestamp>,
    pub deferred_unban_operation_id: Option<Uuid>,
    pub deferred_unban_event_id: Option<Uuid>,
    pub deferred_unban_source: Option<String>,
    pub deferred_unban_actor_type: Option<String>,
    pub deferred_unban_actor: Option<String>,
    pub deferred_unban_reason: Option<String>,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub deferred_unban_at: Option<Timestamp>,
}

/// Domain model for mitigation
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mitigation {
    pub mitigation_id: Uuid,
    pub scope_hash: String,
    pub pop: String,
    pub customer_id: Option<String>,
    pub service_id: Option<String>,
    pub victim_ip: String,
    pub vector: AttackVector,
    pub match_criteria: MatchCriteria,
    pub action_type: ActionType,
    pub action_params: ActionParams,
    pub status: MitigationStatus,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
    pub withdrawn_at: Option<Timestamp>,
    pub triggering_event_id: Uuid,
    pub last_event_id: Uuid,
    pub escalated_from_id: Option<Uuid>,
    pub reason: String,
    /// Immutable detector admission evidence. Manual and pre-032 rows have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_decision: Option<StoredPolicyDecision>,
    /// Selected transit providers of a blackhole (ADR 029); `None` is local.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstreams: Option<super::UpstreamIntent>,
    /// Legacy column and response field: set only on `rejected` rows stored by
    /// 0.19 and earlier; current rows leave it null.
    pub rejection_reason: Option<String>,
    pub acknowledged_at: Option<Timestamp>,
    pub acknowledged_by: Option<String>,
    /// FK to signal_groups table — set when this mitigation was created via
    /// the correlation engine's corroboration logic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal_group_id: Option<Uuid>,
    /// The latest ban plus its hold (ADR 036); `None` when the hold is off.
    /// Not capped by `expires_at`: decide and report with
    /// [`Mitigation::effective_unban_hold_until`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unban_hold_requested_until: Option<Timestamp>,
    /// The deferred unban, while one is set. It is cleared by a re-ban or an
    /// operator extension, and kept on terminal rows as retention history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_by: Option<DeferredUnban>,
    /// Operation mode that admitted this row; immutable after creation.
    /// None only for rows that predate the column and are not yet tagged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_mode: Option<OperationMode>,
}

impl Mitigation {
    pub fn from_intent(intent: MitigationIntent, victim_ip: String, vector: AttackVector) -> Self {
        Self::from_intent_at(intent, victim_ip, vector, Timestamp::now())
    }

    /// [`Mitigation::from_intent`] against the injected lifecycle clock.
    pub fn from_intent_at(
        intent: MitigationIntent,
        victim_ip: String,
        vector: AttackVector,
        now: Timestamp,
    ) -> Self {
        let scope_hash = intent.match_criteria.scope_hash_for(intent.action_type);
        let expires_at = now + SignedDuration::from_secs(intent.ttl_seconds as i64);
        let unban_hold_requested_until = hold_deadline(now, intent.unban_hold_seconds);

        Self {
            mitigation_id: Uuid::new_v4(),
            scope_hash,
            pop: intent.pop,
            customer_id: intent.customer_id,
            service_id: intent.service_id,
            victim_ip,
            vector,
            match_criteria: intent.match_criteria,
            action_type: intent.action_type,
            action_params: intent.action_params,
            status: MitigationStatus::Pending,
            created_at: now,
            updated_at: now,
            expires_at,
            withdrawn_at: None,
            triggering_event_id: intent.event_id,
            last_event_id: intent.event_id,
            escalated_from_id: None,
            reason: intent.reason,
            policy_decision: None,
            upstreams: None,
            rejection_reason: None,
            acknowledged_at: None,
            acknowledged_by: None,
            signal_group_id: None,
            unban_hold_requested_until,
            deferred_by: None,
            origin_mode: None,
        }
    }

    /// Whether this rule already covers a detector's new ban, which then changes
    /// nothing about it: an Admin set the end of a blackhole with providers (ADR
    /// 029). Past that end it covers nothing. The ban is refused as retryable, and
    /// its resend finds the rule expired.
    pub(crate) fn covers_ban(&self, now: Timestamp) -> Result<bool> {
        if self.upstreams.is_some() && self.expires_at <= now {
            return Err(PrefixdError::BanAdmissionChanged);
        }
        Ok(self.upstreams.is_some())
    }

    pub fn from_row(row: MitigationRow) -> Result<Self> {
        let match_criteria: MatchCriteria = serde_json::from_str(&row.match_json).map_err(|e| {
            tracing::error!(
                mitigation_id = %row.mitigation_id,
                error = %e,
                "failed to parse match_json - possible data corruption"
            );
            PrefixdError::Internal(format!(
                "invalid match_json for mitigation {}: {}",
                row.mitigation_id, e
            ))
        })?;

        let action_params: ActionParams = match &row.action_params_json {
            Some(json) => serde_json::from_str(json).map_err(|e| {
                let is_blackhole = row.action_type == ActionType::Blackhole.as_str();
                let e = if is_blackhole || row.upstreams.is_some() {
                    super::blackhole::stored_route_error(&e)
                } else {
                    e.to_string()
                };
                tracing::error!(
                    mitigation_id = %row.mitigation_id,
                    error = %e,
                    "failed to parse action_params_json - possible data corruption"
                );
                PrefixdError::Internal(format!(
                    "invalid action_params_json for mitigation {}: {}",
                    row.mitigation_id, e
                ))
            })?,
            None => ActionParams::default(),
        };

        let vector = row.vector.parse().map_err(|_| {
            tracing::error!(
                mitigation_id = %row.mitigation_id,
                vector = %row.vector,
                "failed to parse vector - possible data corruption"
            );
            PrefixdError::Internal(format!(
                "invalid vector '{}' for mitigation {}",
                row.vector, row.mitigation_id
            ))
        })?;

        let action_type = row.action_type.parse().map_err(|_| {
            tracing::error!(
                mitigation_id = %row.mitigation_id,
                action_type = %row.action_type,
                "failed to parse action_type - possible data corruption"
            );
            PrefixdError::Internal(format!(
                "invalid action_type '{}' for mitigation {}",
                row.action_type, row.mitigation_id
            ))
        })?;

        let status = row.status.parse().map_err(|_| {
            tracing::error!(
                mitigation_id = %row.mitigation_id,
                status = %row.status,
                "failed to parse status - possible data corruption"
            );
            PrefixdError::Internal(format!(
                "invalid status '{}' for mitigation {}",
                row.status, row.mitigation_id
            ))
        })?;

        let origin_mode = match &row.origin_mode {
            Some(value) => Some(OperationMode::parse(value).ok_or_else(|| {
                PrefixdError::Internal(format!(
                    "invalid origin_mode '{}' for mitigation {}",
                    value, row.mitigation_id
                ))
            })?),
            None => None,
        };

        let deferred_by = deferred_unban_from_row(&row)?;
        let upstreams = row
            .upstreams
            .map(super::UpstreamIntent::from_stored)
            .transpose()
            .map_err(|error| {
                PrefixdError::Internal(format!(
                    "invalid upstreams for mitigation {}: {error}",
                    row.mitigation_id
                ))
            })?;
        Ok(Self {
            mitigation_id: row.mitigation_id,
            scope_hash: row.scope_hash,
            pop: row.pop,
            customer_id: row.customer_id,
            service_id: row.service_id,
            victim_ip: row.victim_ip,
            vector,
            match_criteria,
            action_type,
            action_params,
            status,
            created_at: row.created_at,
            updated_at: row.updated_at,
            expires_at: row.expires_at,
            withdrawn_at: row.withdrawn_at,
            triggering_event_id: row.triggering_event_id,
            last_event_id: row.last_event_id,
            escalated_from_id: row.escalated_from_id,
            reason: row.reason.unwrap_or_default(),
            policy_decision: row.policy_decision,
            upstreams,
            rejection_reason: row.rejection_reason,
            acknowledged_at: row.acknowledged_at,
            acknowledged_by: row.acknowledged_by,
            signal_group_id: row.signal_group_id,
            unban_hold_requested_until: row.unban_hold_requested_until,
            deferred_by,
            origin_mode,
        })
    }

    pub(crate) fn record_policy(&mut self, decision: Box<PolicyDecisionRecord>) {
        self.signal_group_id = decision.correlation.signal_group_id();
        self.policy_decision = Some(StoredPolicyDecision::Recorded(decision));
    }

    /// The readable admission record; `None` for manual, legacy and unreadable rows.
    pub fn policy_record(&self) -> Option<&PolicyDecisionRecord> {
        self.policy_decision.as_ref()?.record()
    }

    pub fn is_active(&self) -> bool {
        self.status.is_active()
    }

    /// A dry-run simulation is never desired speaker state, whatever the current mode.
    pub fn is_dry_run_origin(&self) -> bool {
        self.origin_mode == Some(OperationMode::DryRun)
    }

    /// Deadline before which a detector unban is deferred: a hold never keeps
    /// a rule past its current expiry.
    pub fn effective_unban_hold_until(&self) -> Option<Timestamp> {
        self.unban_hold_requested_until
            .map(|hold| hold.min(self.expires_at))
    }

    /// A detector ban extends the lifetime and refreshes the hold from this
    /// ban (ADR 036). The hold never raises expiry.
    pub fn extend_ttl(
        &mut self,
        ttl_seconds: u32,
        event_id: Uuid,
        now: Timestamp,
        unban_hold_seconds: u32,
    ) {
        let new_expires = now + SignedDuration::from_secs(ttl_seconds as i64);
        if new_expires > self.expires_at {
            self.expires_at = new_expires;
        }
        self.unban_hold_requested_until = hold_deadline(now, unban_hold_seconds);
        self.updated_at = now;
        self.last_event_id = event_id;
    }

    pub fn withdraw(&mut self, reason: Option<String>) {
        self.status = MitigationStatus::Withdrawn;
        self.withdrawn_at = Some(Timestamp::now());
        self.updated_at = Timestamp::now();
        if let Some(r) = reason {
            self.reason = r;
        }
    }

    pub fn expire(&mut self) {
        self.status = MitigationStatus::Expired;
        self.withdrawn_at = Some(Timestamp::now());
        self.updated_at = Timestamp::now();
    }

    pub fn activate(&mut self) {
        self.activate_at(Timestamp::now());
    }

    /// Activate at the lifecycle clock's instant so `created_at`, `updated_at`
    /// and expiry share one clock reading.
    pub fn activate_at(&mut self, now: Timestamp) {
        self.status = MitigationStatus::Active;
        self.updated_at = now;
    }
}

/// Ban time + hold; `None` when the hold is off.
fn hold_deadline(now: Timestamp, unban_hold_seconds: u32) -> Option<Timestamp> {
    (unban_hold_seconds > 0).then(|| now + SignedDuration::from_secs(unban_hold_seconds as i64))
}

fn deferred_unban_from_row(row: &MitigationRow) -> Result<Option<DeferredUnban>> {
    let Some(operation_id) = row.deferred_unban_operation_id else {
        return Ok(None);
    };
    fn required<T>(value: Option<T>, id: Uuid, column: &str) -> Result<T> {
        value.ok_or_else(|| {
            PrefixdError::Internal(format!("mitigation {id} has a partial {column}"))
        })
    }
    Ok(Some(DeferredUnban {
        operation_id,
        event_id: required(
            row.deferred_unban_event_id,
            row.mitigation_id,
            "deferred_unban_event_id",
        )?,
        source: required(
            row.deferred_unban_source.clone(),
            row.mitigation_id,
            "deferred_unban_source",
        )?,
        actor_type: required(
            row.deferred_unban_actor_type.clone(),
            row.mitigation_id,
            "deferred_unban_actor_type",
        )?,
        actor: required(
            row.deferred_unban_actor.clone(),
            row.mitigation_id,
            "deferred_unban_actor",
        )?,
        reason: required(
            row.deferred_unban_reason.clone(),
            row.mitigation_id,
            "deferred_unban_reason",
        )?,
        deferred_at: required(
            row.deferred_unban_at,
            row.mitigation_id,
            "deferred_unban_at",
        )?,
    }))
}
