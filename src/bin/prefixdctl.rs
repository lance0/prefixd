#![forbid(unsafe_code)]
#![deny(clippy::allow_attributes_without_reason)]

use argon2::{Argon2, PasswordHasher};
use clap::{Parser, Subcommand};
use prefixd::error::{ApiErrorCode, database_error_text};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[path = "prefixdctl/automation.rs"]
mod automation;
#[path = "prefixdctl/doctor.rs"]
mod doctor;
#[path = "prefixdctl/event_preview.rs"]
mod event_preview;
#[path = "prefixdctl/history.rs"]
mod history;
#[path = "prefixdctl/inventory.rs"]
mod inventory;
#[path = "prefixdctl/rollback.rs"]
mod rollback;
#[path = "shared/router_rules.rs"]
mod router_rules;
#[path = "prefixdctl/update.rs"]
mod update;
#[path = "prefixdctl/withdraw.rs"]
mod withdraw;

#[derive(Subcommand)]
enum RollbackCommand {
    /// Check database convergence after a confirmed commit and old-controller startup.
    Verify,
}

const DEFAULT_API: &str = "http://127.0.0.1";

#[derive(Parser)]
#[command(name = "prefixdctl", about = "Control CLI for prefixd", version)]
struct Cli {
    /// prefixd API endpoint
    #[arg(
        short,
        long,
        default_value = DEFAULT_API,
        env = "PREFIXD_API",
        hide_env_values = true
    )]
    api: String,

    /// API token (prefixd_...); prefer PREFIXD_TOKEN, since a flag lands in
    /// shell history and process listings
    #[arg(short, long, env = "PREFIXD_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// File holding the API token on one line, such as /dev/stdin; keeps the
    /// token out of the environment, shell history and process listings
    #[arg(long, env = "PREFIXD_TOKEN_FILE", hide_env_values = true)]
    token_file: Option<std::path::PathBuf>,

    /// Cookie header from an authenticated administrator session
    #[arg(long, env = "PREFIXD_SESSION_COOKIE", hide_env_values = true)]
    session_cookie: Option<String>,

    /// Output format (default: table)
    #[arg(short, long, global = true)]
    format: Option<OutputFormat>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Default, clap::ValueEnum)]
enum OutputFormat {
    #[default]
    Table,
    Json,
}

#[derive(Subcommand)]
enum Commands {
    #[command(subcommand, hide = true)]
    UpgradeHelper(update::verify::helper::Command),
    /// Inspect, pause or resume automatic mitigations at this POP
    #[command(subcommand)]
    Automation(automation::AutomationCommands),
    /// Inspect or explicitly re-arm configured scrubber profiles
    #[command(subcommand)]
    Scrubbers(ScrubberCommands),
    /// Preview, create or withdraw a manual guarded diversion
    #[command(subcommand)]
    Diversions(DiversionCommands),
    /// Show daemon status and health
    Status,

    /// Show this prefixdctl binary's version and build identity (local; no API call)
    Version,

    /// Check the selected controller against the latest published release
    #[command(subcommand)]
    Update(UpdateCommands),

    /// Manage mitigations
    #[command(subcommand)]
    Mitigations(MitigationCommands),

    /// List detector events, or test a sample against playbooks
    #[command(subcommand)]
    Events(history::EventCommands),

    /// List the audit log
    #[command(subcommand)]
    Audit(history::AuditCommands),

    /// Inspect correlated signal groups
    #[command(subcommand)]
    SignalGroups(history::SignalGroupCommands),

    /// Manage safelist
    #[command(subcommand)]
    Safelist(SafelistCommands),

    /// Manage operators (direct DB access, for initial setup)
    #[command(subcommand)]
    Operators(OperatorCommands),

    /// Manage API tokens (direct DB access; requires DATABASE_URL)
    #[command(subcommand)]
    Tokens(TokenCommands),

    /// Check prefix coverage or import customer inventory
    #[command(subcommand)]
    Inventory(inventory::Command),

    /// Show BGP peer status
    Peers,

    /// Check controller and speaker evidence, not router enforcement (read-only; exits 10 on fail, 11 if unobserved)
    Doctor {
        /// Expect an intended FlowSpec peer for a family; repeatable
        #[arg(
            long = "expect-peer",
            value_name = "ADDR=FAMILY",
            value_parser = doctor::parse_expect_peer
        )]
        expect_peer: Vec<doctor::ExpectedPeer>,
    },

    /// Observe the configured BGP speaker
    #[command(subcommand)]
    Speaker(SpeakerCommands),

    /// Reload configuration (inventory, playbooks)
    Reload {
        /// Confirm a protection-loss refusal with the digest it printed
        #[arg(long, value_name = "DIGEST")]
        confirm_protection_loss: Option<String>,
    },

    /// Show applied database migrations (requires DATABASE_URL)
    Migrations,

    /// Compare a stopped 028 source with a restored 027 database. Preview only by default.
    /// Reads PREFIXD_ROLLBACK_SOURCE_URL and DATABASE_URL.
    #[command(args_conflicts_with_subcommands = true)]
    Rollback {
        /// Apply the complete comparison atomically to the isolated target.
        #[arg(long)]
        commit: bool,
        #[command(subcommand)]
        command: Option<RollbackCommand>,
    },

    /// Send a corroborating signal (ADR 021). Source must be configured
    /// with mode=corroborating in correlation.yaml.
    SendCorroborator {
        /// Signal source name (must match correlation.yaml entry)
        #[arg(short, long)]
        source: String,

        /// Optional vector narrower (udp_flood, syn_flood, ...)
        #[arg(short, long)]
        vector: Option<String>,

        /// Customer ID to match on
        #[arg(long)]
        customer_id: Option<String>,

        /// POP to match on
        #[arg(long)]
        pop: Option<String>,

        /// Service ID to match on
        #[arg(long)]
        service_id: Option<String>,

        /// Interface to match on
        #[arg(long)]
        interface: Option<String>,

        /// Confidence (0.0–1.0)
        #[arg(long)]
        confidence: Option<f32>,
    },
}

#[derive(Subcommand)]
enum UpdateCommands {
    /// Check GitHub for a stable release; print notes and upgrade steps without installing
    Check,
    /// Verify a signed release and its direct upgrade path without installing
    Verify(update::verify::Args),
    /// Resume recovery of an interrupted Compose upgrade
    Back,
    /// Upgrade the bundled Compose deployment or resume an interrupted upgrade
    Apply {
        /// Stable release version, without a leading v
        target: String,
        /// Check the deployment without applying the upgrade
        #[arg(long)]
        plan: bool,
        /// Supply the target version instead of typing it (no active rules or manual steps)
        #[arg(long, conflicts_with = "plan")]
        confirm: Option<String>,
        /// Include storage and lease measurements
        #[arg(short, long)]
        verbose: bool,
    },
}

#[derive(Subcommand)]
enum ScrubberCommands {
    List,
    Arm {
        profile: String,
        #[arg(long)]
        revision: String,
    },
}
#[derive(Subcommand)]
enum DiversionCommands {
    List,
    Get {
        id: uuid::Uuid,
    },
    Preview {
        #[arg(long)]
        file: std::path::PathBuf,
    },
    Create {
        #[arg(long)]
        file: std::path::PathBuf,
        #[arg(long)]
        confirmation: String,
    },
    Withdraw {
        id: uuid::Uuid,
        /// Nonblank, at most 1,024 UTF-8 bytes; recorded with the first
        /// withdrawal request in the audit log
        #[arg(long, value_parser = parse_reason)]
        reason: String,
    },
}

#[derive(Subcommand)]
enum SpeakerCommands {
    /// List local FlowSpec rules only, not blackholes or router enforcement
    ListRoutes,
}

#[derive(Subcommand)]
enum OperatorCommands {
    /// Create a new operator (requires DATABASE_URL env var)
    Create {
        /// Username
        #[arg(short, long)]
        username: String,

        /// Password (omitting this option prompts without echo on a terminal)
        #[arg(short, long)]
        password: Option<String>,

        /// Role (admin, operator, or viewer)
        #[arg(short, long, default_value = "admin")]
        role: String,
    },

    /// List operators (requires DATABASE_URL env var)
    List,
}

#[derive(Subcommand)]
enum TokenCommands {
    /// Create a token and print its secret once
    Create {
        /// Up to 58 lowercase letters, digits and hyphens, not starting with a hyphen; never reused
        #[arg(long)]
        name: String,

        /// ingest, operator or admin
        #[arg(long)]
        scope: prefixd::domain::TokenScope,

        /// Detector source an ingest token is bound to (required for ingest)
        #[arg(long)]
        source: Option<String>,

        /// Accept the token only on controllers with this POP
        #[arg(long)]
        pop: Option<String>,

        /// Expire after this long, such as 90d, 12h, 30m or 45s (default: never)
        #[arg(long, value_parser = parse_expires_in)]
        expires_in: Option<jiff::SignedDuration>,
    },

    /// List tokens, revoked ones included, without secrets
    List {
        /// Only tokens this username (or prefixdctl) created
        #[arg(long)]
        created_by: Option<String>,
    },

    /// Revoke a token; revoking a revoked token changes nothing
    Revoke {
        /// Token name
        name: String,
    },

    /// Look up a token secret in this database and print its record, never
    /// the secret; exits 1 unless the token is active
    Verify {
        /// File holding the secret on one line; stdin when omitted. The
        /// secret is never taken from the command line.
        #[arg(long)]
        token_file: Option<std::path::PathBuf>,
    },
}

/// `<number><unit>`, unit one of s, m, h or d.
fn parse_expires_in(value: &str) -> Result<jiff::SignedDuration, String> {
    let invalid =
        || format!("invalid duration {value:?}: use a number and s, m, h or d, such as 90d");
    // The unit is the last character, which may be multibyte in a typo.
    let split = value
        .char_indices()
        .last()
        .map(|(index, _)| index)
        .ok_or_else(invalid)?;
    let (amount, unit) = value.split_at(split);
    let amount: i64 = amount.parse().map_err(|_| invalid())?;
    let seconds = match unit {
        "s" => Some(amount),
        "m" => amount.checked_mul(60),
        "h" => amount.checked_mul(3_600),
        "d" => amount.checked_mul(86_400),
        _ => None,
    }
    .filter(|seconds| *seconds > 0)
    .ok_or_else(invalid)?;
    Some(jiff::SignedDuration::from_secs(seconds))
        .filter(|lifetime| *lifetime <= prefixd::auth::token::max_lifetime())
        .ok_or_else(|| format!("invalid duration {value:?}: at most 36525d (about 100 years)"))
}

#[derive(Subcommand)]
enum MitigationCommands {
    /// Preview a manual FlowSpec mitigation without changing routing state
    Preview {
        #[command(flatten)]
        rule: ManualMitigationArgs,
    },

    /// Create a manual FlowSpec mitigation after an admission preview
    Create {
        #[command(flatten)]
        rule: ManualMitigationArgs,
        /// Accept that a source-only rule affects every destination in the VRF
        #[arg(long, requires = "source_only")]
        confirm_destination_any: bool,
    },

    /// List mitigations, newest first, in every status unless --status is given
    List {
        /// Pipe this controller's live rules to prefixd-router-check --rules -
        #[arg(long, conflicts_with_all = ["status", "customer", "limit", "cursor", "all"])]
        router_check: bool,

        /// Filter by status (comma-separated; withdrawing selects pending withdrawals as a union)
        #[arg(short, long)]
        status: Option<String>,

        /// Filter by customer ID
        #[arg(short, long)]
        customer: Option<String>,

        #[command(flatten)]
        page: history::PageArgs,
    },

    /// Get mitigation details
    Get {
        /// Mitigation ID
        id: String,
    },

    /// Extend the remaining lifetime of an active enforced FlowSpec mitigation
    Extend {
        /// Mitigation ID
        id: uuid::Uuid,

        /// Requested remaining lifetime in seconds, subject to current policy
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        ttl_seconds: u32,

        /// Nonblank explanation, at most 1,024 UTF-8 bytes
        #[arg(short, long, value_parser = parse_reason)]
        reason: String,
    },

    /// Add transit providers or set a later end on a live leased blackhole
    Upstreams {
        /// Mitigation ID
        id: uuid::Uuid,
        #[command(flatten)]
        change: UpstreamChangeArgs,
    },

    /// Withdraw one or more mitigations
    Withdraw {
        /// Mitigation IDs (one uses the single route; two or more use the bulk route)
        #[arg(
            value_name = "ID",
            required_unless_present = "all_active",
            conflicts_with = "all_active"
        )]
        ids: Vec<String>,

        /// Withdraw every active mitigation (lists targets and asks for confirmation)
        #[arg(long)]
        all_active: bool,

        /// Confirm --all-active without a terminal prompt
        #[arg(long, requires = "all_active")]
        yes: bool,

        /// Nonblank reason for withdrawal, at most 1,024 UTF-8 bytes
        #[arg(short, long, value_parser = parse_reason)]
        reason: String,

        /// Ignored and accepted for compatibility; the authenticated API identity is the actor
        #[arg(short, long)]
        operator: Option<String>,
    },
}

#[derive(clap::Args)]
#[command(group = clap::ArgGroup::new("change").required(true).multiple(true))]
struct UpstreamChangeArgs {
    /// Add a configured transit provider; repeat to add more than one
    #[arg(long = "upstream", value_name = "NAME", group = "change")]
    upstreams: Vec<String>,

    /// Requested remaining lifetime in seconds, subject to current policy
    #[arg(long, group = "change", value_parser = clap::value_parser!(u32).range(1..))]
    ttl_seconds: Option<u32>,

    /// Detail updated_at last read with mitigations get
    #[arg(long, value_name = "TIME")]
    expected_updated_at: String,

    /// Nonblank explanation, at most 1,024 UTF-8 bytes
    #[arg(short, long, value_parser = parse_reason)]
    reason: String,

    /// Confirm an untested provider for the victim's address family; repeat as needed
    #[arg(long = "confirm-untested-provider", value_name = "NAME")]
    confirm_untested_providers: Vec<String>,
}

#[derive(clap::Args)]
struct ManualMitigationArgs {
    /// Destination address or exact CIDR; omitted only with --source-only
    #[arg(required_unless_present = "source_only")]
    victim_ip: Option<String>,
    /// Configured routing scope; omitted or global uses global FlowSpec
    #[arg(long)]
    scope: Option<String>,
    /// Match a source CIDR and every destination in the selected VPN
    #[arg(long, requires_all = ["scope", "src_prefix"], conflicts_with_all = ["victim_ip", "dst_ports"])]
    source_only: bool,
    #[arg(long)]
    src_prefix: Option<String>,
    #[arg(long, default_value = "any", value_parser = ["any", "udp", "tcp", "icmp", "icmpv6"])]
    protocol: String,
    #[arg(long, value_delimiter = ',')]
    dst_ports: Vec<u16>,
    /// TCP flags that must be set, for example syn,ack; needs --protocol tcp
    #[arg(long, value_delimiter = ',', value_parser = parse_tcp_flag, conflicts_with = "source_only")]
    tcp_flags_set: Vec<prefixd::domain::TcpFlag>,
    /// TCP flags that must be clear, for example ack; needs --protocol tcp
    #[arg(long, value_delimiter = ',', value_parser = parse_tcp_flag, conflicts_with = "source_only")]
    tcp_flags_not_set: Vec<prefixd::domain::TcpFlag>,
    #[arg(long, default_value = "discard", value_parser = ["discard", "police", "mark"])]
    action: String,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    rate_bps: Option<u64>,
    /// Exact DSCP for mark; only a VPN destination rule accepts marking
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=63))]
    dscp: Option<u8>,
    /// Explicit requested lifetime, subject to current controller policy
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    ttl_seconds: u32,
    #[arg(short, long, value_parser = parse_reason)]
    reason: String,
}

impl ManualMitigationArgs {
    fn vpn_scope(&self) -> Option<&str> {
        self.scope.as_deref().filter(|name| *name != "global")
    }

    fn tcp_flags(&self) -> Option<prefixd::domain::TcpFlagsMatch> {
        (!self.tcp_flags_set.is_empty() || !self.tcp_flags_not_set.is_empty()).then(|| {
            prefixd::domain::TcpFlagsMatch {
                set: self.tcp_flags_set.iter().copied().collect(),
                not_set: self.tcp_flags_not_set.iter().copied().collect(),
            }
        })
    }

    fn request(&self, confirmed: bool) -> Result<(&'static str, serde_json::Value), String> {
        if (self.action == "police") != self.rate_bps.is_some() {
            return Err("--rate-bps is required for police and must be omitted for discard".into());
        }
        if (self.action == "mark") != self.dscp.is_some() {
            return Err("--dscp is required for mark and refused for other actions".into());
        }
        if self.action == "mark" && (self.vpn_scope().is_none() || self.source_only) {
            return Err("mark requires a VPN destination rule".into());
        }
        if self.source_only {
            let scope = self
                .vpn_scope()
                .ok_or("source-only rules require a VPN scope")?;
            let source = self
                .src_prefix
                .as_deref()
                .ok_or("--src-prefix is required")?;
            return Ok((
                "/v1/vpn/source-rules",
                serde_json::json!({
                    "scope": scope, "src_prefix": source, "protocol": self.protocol,
                    "action": self.action, "rate_bps": self.rate_bps,
                    "ttl_seconds": self.ttl_seconds, "reason": self.reason,
                    "confirm_destination_any": confirmed,
                }),
            ));
        }
        let victim = self.victim_ip.as_deref().ok_or("destination is required")?;
        let mut rule = serde_json::json!({
            "victim_ip": victim, "protocol": self.protocol, "src_prefix": self.src_prefix,
            "dst_ports": self.dst_ports, "action": self.action, "rate_bps": self.rate_bps,
            "ttl_seconds": self.ttl_seconds, "reason": self.reason,
        });
        if let Some(dscp) = self.dscp {
            rule["dscp"] = serde_json::json!(dscp);
        }
        if let Some(flags) = self.tcp_flags() {
            rule["tcp_flags"] = serde_json::json!(flags);
        }
        Ok(match self.vpn_scope() {
            Some(scope) => (
                "/v1/vpn/mitigations",
                serde_json::json!({"scope": scope, "rule": rule}),
            ),
            None => ("/v1/mitigations", rule),
        })
    }
}

#[derive(Subcommand)]
enum SafelistCommands {
    /// List safelist entries
    List,

    /// Add prefix to safelist
    Add {
        /// Prefix (e.g., 10.0.0.0/8)
        prefix: String,

        /// Reason for safelisting
        #[arg(short, long)]
        reason: Option<String>,

        /// Ignored and accepted for compatibility; the authenticated API identity is the actor
        #[arg(short, long)]
        operator: Option<String>,

        /// Confirm a protection-loss refusal with the digest it printed
        #[arg(long, value_name = "DIGEST")]
        confirm_protection_loss: Option<String>,
    },

    /// Remove prefix from safelist
    Remove {
        /// Prefix to remove
        prefix: String,
    },
}

fn parse_tcp_flag(value: &str) -> Result<prefixd::domain::TcpFlag, String> {
    serde_json::from_value(serde_json::json!(value))
        .map_err(|_| "expected fin, syn, rst, psh, ack, urg, ece or cwr".into())
}

fn parse_reason(value: &str) -> Result<String, String> {
    if value.trim().is_empty() || value.len() > 1024 {
        return Err("reason must contain text and be at most 1024 UTF-8 bytes".into());
    }
    Ok(value.to_owned())
}

const INTENT_NOTE: &str = "active intent; not confirmed by the router";
const DRY_RUN_NOTE: &str = "dry run; nothing sent";

/// Human note for a live row: stored intent, never delivery. The row is
/// stored before the announcement and stays active when it fails.
fn live_intent_note(status: &str, origin_mode: Option<&str>) -> Option<&'static str> {
    if !matches!(status, "active" | "escalated") {
        return None;
    }
    match origin_mode {
        Some("enforced") => Some(INTENT_NOTE),
        Some("dry-run") => Some(DRY_RUN_NOTE),
        _ => None,
    }
}

/// List marker that points a live row at its footer note.
fn live_intent_marker(note: Option<&str>) -> &'static str {
    match note {
        Some(INTENT_NOTE) => "*",
        Some(DRY_RUN_NOTE) => "+",
        _ => "",
    }
}

/// Escape control, separator and invisible format characters for terminal
/// output while keeping normal Unicode.
fn human_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if prefixd::observability::is_unsafe_display_char(ch) {
            escaped.extend(ch.escape_default());
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

// API Response types
#[derive(Debug, Deserialize, Serialize)]
struct HealthResponse {
    status: String,
    bgp_sessions: std::collections::HashMap<String, String>,
    active_mitigations: Option<u32>,
    database: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    schema: Option<SchemaHealth>,
    gobgp: ComponentHealth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    speaker: Option<SpeakerHealth>,
    /// Operation mode, from `/v1/config/settings`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    /// Absent from controllers that predate the backlog read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    withdrawal_backlog: Option<WithdrawalBacklogHealth>,
    /// Stable degraded reasons; empty unless `status` is degraded.
    #[serde(default)]
    reasons: Vec<HealthReason>,
    /// Router session summary; absent from older controllers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    router_sessions: Option<RouterSessionsHealth>,
    /// Absent from controllers that predate the pause (ADR 039).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    automation: Option<AutomationHealth>,
    /// Playbooks that only observe; empty from controllers without observe mode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    observing_playbooks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    playbook_ttl_warnings: Vec<String>,
    /// Inventory and safelist warnings; null when coverage could not be read.
    #[serde(default)]
    protection_warnings: Option<Vec<String>>,
    /// Controller (prefixd) version, shown as sent; an unreadable one reads as absent.
    #[serde(
        default,
        deserialize_with = "lenient",
        skip_serializing_if = "Option::is_none"
    )]
    version: Option<String>,
    /// Self-reported controller build identity; missing or unreadable parts read as unknown.
    #[serde(default)]
    build: prefixd::BuildIdentity,
    /// Seconds since the controller (prefixd) started; null from an older controller.
    #[serde(default, deserialize_with = "lenient")]
    uptime_seconds: Option<u64>,
    /// Configured detector watches; null from an older controller, [] when off.
    #[serde(default, deserialize_with = "lenient")]
    detector_watches: Option<Vec<prefixd::domain::WatchDetail>>,
}

/// An unreadable additive field reads as absent instead of hiding the health that loaded.
fn lenient<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned + Default,
{
    Ok(serde_json::from_value(serde_json::Value::deserialize(d)?).unwrap_or_default())
}

#[derive(Debug, Deserialize, Serialize)]
struct SchemaHealth {
    applied: Option<i32>,
    expected: i32,
}

#[derive(Debug, Deserialize, Serialize)]
struct HealthReason {
    code: String,
    message: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct RouterSessionsHealth {
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    configured: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    disabled: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    established: Option<usize>,
    /// Administrative or latch state by peer name; absent when unsupported,
    /// failed or from an older controller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admin_state: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    down: Vec<RouterDownPeer>,
}

#[derive(Debug, Deserialize, Serialize)]
struct RouterDownPeer {
    peer: String,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct AutomationHealth {
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    paused_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    paused_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// The reason is operator text, so control characters are escaped.
fn automation_summary(automation: &AutomationHealth) -> String {
    let mut summary = automation.state.clone();
    for (label, value) in [
        (" since ", &automation.paused_at),
        (" by ", &automation.paused_by),
        (": ", &automation.reason),
    ] {
        if let Some(value) = value {
            summary.push_str(label);
            summary.push_str(value);
        }
    }
    human_text(&summary)
}

#[derive(Debug, Deserialize, Serialize)]
struct WithdrawalBacklogHealth {
    status: String,
    #[serde(default)]
    pending: Option<u64>,
    #[serde(default)]
    oldest_age_seconds: Option<f64>,
}

fn withdrawal_backlog_summary(backlog: &WithdrawalBacklogHealth) -> String {
    if backlog.status != "observed" {
        return "unknown".into();
    }
    let Some(pending) = backlog.pending else {
        return "unknown".into();
    };
    if pending == 0 {
        return "0 (oldest: none)".into();
    }
    let oldest = backlog.oldest_age_seconds.map_or_else(
        || "unknown".to_string(),
        |age| {
            format!(
                "{} ago",
                prefixd::observability::format_duration(age.floor() as i64)
            )
        },
    );
    format!("{pending} (oldest: {oldest})")
}

#[derive(Debug, Deserialize, Serialize)]
struct SpeakerHealth {
    backend: String,
    capabilities: prefixd::bgp::SpeakerCapabilities,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    scrubbers_unavailable: bool,
    #[serde(default)]
    daemon: Option<DaemonHealthObservation>,
    /// Existing health-detail exports, read for human reason detail only;
    /// status JSON keeps its established shape. An unreadable summary reads as
    /// absent, so status still shows the health that loaded.
    #[serde(default, deserialize_with = "lenient", skip_serializing)]
    blackhole_exports: Option<ExportSummary>,
    #[serde(default, deserialize_with = "lenient", skip_serializing)]
    flowspec_exports: Option<ExportSummary>,
}

#[derive(Debug, Deserialize)]
struct ExportSummary {
    #[serde(default)]
    unexported: Vec<UnexportedRule>,
}

#[derive(Debug, Deserialize)]
struct UnexportedRule {
    retained: bool,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct DaemonHealthObservation {
    status: String,
    version: Option<String>,
    uptime_seconds: Option<u64>,
    ready: Option<bool>,
    observed_at: Option<String>,
}

impl HealthResponse {
    fn peer_admin_state(&self, peer: &str) -> Option<&str> {
        let states = self.router_sessions.as_ref()?.admin_state.as_ref()?;
        Some(states.get(peer).map_or("unknown", String::as_str))
    }

    fn require_peer_observation(&self) -> Result<(), String> {
        match self.gobgp.status.as_str() {
            "connected" => Ok(()),
            "unsupported" => Err("BGP peer observation is unsupported by this speaker".into()),
            _ => Err(format!(
                "BGP peer observation failed: {}",
                self.gobgp.error.as_deref().unwrap_or(&self.gobgp.status)
            )),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct ComponentHealth {
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct MitigationResponse {
    mitigation_id: String,
    status: String,
    customer_id: Option<String>,
    /// Read for `--all-active`; left out of the JSON output, as before.
    #[serde(default, skip_serializing)]
    pop: Option<String>,
    victim_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dst_prefix: Option<String>,
    vector: String,
    action_type: String,
    /// Stored reason; omitted from JSON to preserve the existing subset.
    #[serde(default, skip_serializing)]
    reason: String,
    /// Admission mode; read for human wording, omitted from JSON to keep the subset.
    #[serde(default, skip_serializing)]
    origin_mode: Option<String>,
    rate_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dscp: Option<u8>,
    #[serde(default)]
    protocol: Option<u8>,
    #[serde(default)]
    dst_ports: Vec<u16>,
    #[serde(default)]
    src_prefix: Option<String>,
    /// ADR 028 match fields; absent from controllers that predate them.
    #[serde(default)]
    src_ports: Vec<u16>,
    #[serde(default)]
    fragment: Option<String>,
    #[serde(default)]
    packet_length: Option<PacketLength>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tcp_flags: Option<prefixd::domain::TcpFlagsMatch>,
    created_at: String,
    /// When the row last changed; absent from older controllers.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    updated_at: String,
    expires_at: String,
    scope_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vpn_scope: Option<prefixd::domain::VpnScopeSnapshot>,
    /// Present only for a blackhole, which drops all traffic to the victim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blackhole: Option<BlackholeRoute>,
    /// Transit providers of a blackhole, kept as sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upstreams: Vec<serde_json::Value>,
    /// Absent when the controller did not read the withdrawal ledger,
    /// `null` when the ledger was read and nothing is pending, or the durable
    /// withdrawal that is still pending completion.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    withdrawal_pending: Option<Option<WithdrawalPending>>,
    /// Recorded policy selection and admission correlation. Absent for manual,
    /// legacy and older-controller rows. Kept as sent and parsed per part, so
    /// a newer controller's variant never fails a list or get.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_decision: Option<serde_json::Value>,
    /// Detail-only per-peer export evidence, kept verbatim for JSON output so
    /// values and fields from a newer controller survive. Absent from older
    /// controllers, list responses, dry-run rows and terminal rows; null is
    /// kept distinct from absent.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    export_evidence: Option<Option<serde_json::Value>>,
}

/// Keep a present JSON `null` distinct from an absent field.
fn deserialize_present_option<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, Serialize)]
struct WithdrawalPending {
    requested_at: String,
    operation_id: String,
    /// Present only for the operator role and above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    actor: Option<String>,
    /// Present only for the operator role and above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl WithdrawalPending {
    fn line(&self) -> String {
        let detail = match (&self.actor, &self.reason) {
            (Some(actor), Some(reason)) if reason.starts_with(&format!("{actor}: ")) => {
                format!(": {reason}")
            }
            (Some(actor), Some(reason)) => format!(" ({actor}): {reason}"),
            _ => String::new(),
        };
        human_text(&format!(
            "withdrawal pending since {}{detail}",
            self.requested_at
        ))
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct PacketLength {
    min: u16,
    max: u16,
}

impl MitigationResponse {
    /// One line describing the durable withdrawal state. Absent means the
    /// controller did not report it, which is unknown rather than none.
    fn pending_withdrawal_line(&self) -> Option<String> {
        match &self.withdrawal_pending {
            None => Some("withdrawal state unknown".into()),
            Some(None) => None,
            Some(Some(pending)) => Some(pending.line()),
        }
    }

    fn destination_label(&self) -> &str {
        if self.vpn_scope.is_some() && self.dst_prefix.as_deref() == Some("") {
            "any"
        } else {
            &self.victim_ip
        }
    }

    /// Human detail lines for the recorded policy decision: selection
    /// identity, why it was chosen, any vector fallback and the admission
    /// correlation, or unavailable for manual, legacy and older rows. Every
    /// line is escaped for terminal output.
    fn policy_decision_lines(&self) -> Vec<String> {
        use prefixd::domain::{AdmissionCorrelation, PolicySelection};
        let decision = match &self.policy_decision {
            None | Some(serde_json::Value::Null) => {
                return vec![
                    human_text("Policy:         unavailable"),
                    human_text("Correlation:    unavailable"),
                ];
            }
            Some(decision) if decision["status"] == "unreadable" => {
                return vec!["Policy:         unreadable (newer controller or damaged)".into()];
            }
            Some(decision) => decision,
        };
        let mut lines = Vec::new();
        match PolicySelection::deserialize(&decision["selection"]) {
            Err(_) => lines.push("Policy:         unrecognized".into()),
            Ok(selection) => {
                let rule = selection
                    .rule_index
                    .map_or_else(|| "none".to_string(), |index| index.to_string());
                let vectors = if selection.original_vector == selection.effective_vector {
                    selection.effective_vector.to_string()
                } else {
                    format!(
                        "{} -> {}",
                        selection.original_vector, selection.effective_vector
                    )
                };
                lines.push(format!(
                    "Policy:         playbook {}, step {}, rule {}, chunk {}",
                    selection.playbook, selection.step_index, rule, selection.chunk_index
                ));
                lines.push(format!("Policy vector:  {vectors}"));
                if let Some(reason) = decision["reason"].as_str() {
                    lines.push(format!("Policy reason:  {reason}"));
                }
                if let Some(matched) = &selection.matched {
                    lines.push(format!("Policy match:   {matched}"));
                }
                if let Some(fallback) = &selection.fallback_reason {
                    lines.push(format!("Fallback:       {fallback}"));
                }
            }
        }
        match decision.get("correlation") {
            None | Some(serde_json::Value::Null) => {
                lines.push("Correlation:    unavailable".into())
            }
            Some(correlation) => match AdmissionCorrelation::deserialize(correlation) {
                Err(_) => lines.push("Correlation:    unrecognized".into()),
                Ok(AdmissionCorrelation::Disabled) => lines.push("Correlation:    disabled".into()),
                Ok(AdmissionCorrelation::Recorded {
                    signal_group_id,
                    min_sources,
                    confidence_threshold,
                    derived_confidence,
                    source_count,
                    contributing_sources,
                    explanation,
                    gate_playbook,
                }) => {
                    lines.push(format!("Correlation:    group {signal_group_id}"));
                    let mut sources = if contributing_sources.is_empty() {
                        "none".to_string()
                    } else {
                        contributing_sources.join(", ")
                    };
                    let unnamed = usize::try_from(source_count)
                        .unwrap_or(0)
                        .saturating_sub(contributing_sources.len());
                    if unnamed > 0 {
                        sources.push_str(&format!(", +{unnamed} more"));
                    }
                    lines.push(format!(
                        "Sources:        {source_count} (minimum {min_sources}): {sources}"
                    ));
                    let gate = gate_playbook.map_or_else(
                        || "global thresholds".to_string(),
                        |playbook| format!("playbook {playbook}"),
                    );
                    lines.push(format!(
                        "Confidence:     {derived_confidence} derived (threshold {confidence_threshold}, {gate})"
                    ));
                    lines.push(format!("Explanation:    {explanation}"));
                }
            },
        }
        lines.into_iter().map(|line| human_text(&line)).collect()
    }

    /// Human detail lines for the API's export evidence. A failed or
    /// unreadable snapshot never fails the command; the JSON output keeps it
    /// verbatim. Every line is escaped for terminal output.
    fn export_evidence_lines(&self) -> Vec<String> {
        let Some(evidence) = &self.export_evidence else {
            if matches!(self.status.as_str(), "active" | "escalated")
                && self.origin_mode.as_deref() != Some("dry-run")
            {
                return vec![human_text(
                    "Export:         unavailable (this controller did not report export evidence)",
                )];
            }
            return Vec::new();
        };
        let Some(value) = evidence else {
            return vec![human_text(
                "Export:         unavailable (the controller sent no export evidence)",
            )];
        };
        let Ok(parsed) = serde_json::from_value::<ExportEvidenceView>(value.clone()) else {
            return vec![human_text(
                "Export:         unrecognized export evidence (this CLI cannot read the controller's shape; JSON output keeps it as sent)",
            )];
        };
        export_evidence_text(parsed)
            .into_iter()
            .map(|line| human_text(&line))
            .collect()
    }

    /// One-line match, for example `udp src 123,389` or `udp non-first fragments`.
    fn match_summary(&self) -> String {
        if self.blackhole.is_some() || self.action_type == "blackhole" {
            return "all traffic".into();
        }
        let summary = match_summary(
            self.protocol,
            self.src_prefix.as_deref(),
            &self.dst_ports,
            &self.src_ports,
            self.fragment.as_deref(),
            self.packet_length
                .as_ref()
                .map(|length| (length.min, length.max)),
            self.tcp_flags.as_ref(),
        );
        match &self.vpn_scope {
            Some(scope) => format!(
                "{summary}; {}",
                vpn_scope_summary(Some(&scope.identity), &scope.route_targets)
            ),
            None => summary,
        }
    }
}

#[derive(Debug, Deserialize)]
struct ExportEvidenceView {
    #[serde(default)]
    status: String,
    #[serde(default)]
    historical: bool,
    #[serde(default)]
    observed_at: Option<String>,
    #[serde(default)]
    peers: Vec<PeerExportView>,
    #[serde(default)]
    not_established_peers: Option<Vec<NotEstablishedPeerView>>,
    #[serde(default)]
    warning: Option<ExportWarningView>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PeerExportView {
    #[serde(default)]
    peer_address: String,
    #[serde(default)]
    disposition: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    explain_code: String,
    #[serde(default)]
    detail: String,
}

#[derive(Debug, Deserialize)]
struct NotEstablishedPeerView {
    #[serde(default)]
    peer_address: String,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExportWarningView {
    #[serde(default)]
    reason: String,
    #[serde(default)]
    message: String,
}

fn export_evidence_text(evidence: ExportEvidenceView) -> Vec<String> {
    let status = evidence.status.as_str();
    let known_status = matches!(
        status,
        "observed" | "no_local_route" | "error" | "unsupported" | "not_observed"
    );
    let read_at = evidence.observed_at.as_deref().map_or_else(
        || "read time not reported".to_string(),
        |time| format!("read at {time}"),
    );
    let established = evidence.peers.len();
    let committed = evidence
        .peers
        .iter()
        .filter(|peer| peer.disposition == "committed")
        .count();
    let mut lines = Vec::new();

    if evidence.historical {
        lines.push(format!(
            "Export:         historical export evidence {read_at}; current export is unknown until a fresh complete read"
        ));
        if status == "error" {
            lines.push(format!(
                "  The last export read failed{}; export is unknown, not empty",
                export_error_suffix(evidence.error.as_deref())
            ));
            if !evidence.peers.is_empty() {
                lines.push(last_complete_read_line(&evidence));
            }
        } else if status == "observed" {
            lines.push(format!(
                "  At that read, the rule was in the outgoing table (Adj-RIB-Out) of {committed} of {established} Established peers"
            ));
        } else if status == "no_local_route" {
            lines.push("  At that read, the speaker held no local route for this rule".into());
        } else if !known_status {
            lines.push(format!(
                "  Unrecognized export evidence status \"{status}\""
            ));
        }
        append_export_warning(&mut lines, &evidence, status);
        append_export_peers(&mut lines, &evidence, "At that read, peer");
        append_not_established(&mut lines, &evidence);
        return lines;
    }

    match status {
        "observed" => {
            lines.push(format!(
                "Export:         the rule is in the outgoing table (Adj-RIB-Out) of {committed} of {established} Established peers, {read_at}"
            ));
            append_export_warning(&mut lines, &evidence, status);
            append_export_peers(&mut lines, &evidence, "Peer");
            append_not_established(&mut lines, &evidence);
        }
        "no_local_route" => {
            lines.push(format!(
                "Export:         the speaker holds no local route for this rule, {read_at}; reconciliation re-adds it"
            ));
            append_export_warning(&mut lines, &evidence, status);
            append_export_peers(&mut lines, &evidence, "Peer");
            append_not_established(&mut lines, &evidence);
        }
        "error" => {
            let last_read = if evidence.peers.is_empty() {
                evidence.observed_at.as_deref().map_or_else(
                    || "; no successful read yet".into(),
                    |time| format!("; last complete read at {time}"),
                )
            } else {
                String::new()
            };
            lines.push(format!(
                "Export:         export is unknown; the last export read failed{}; this is not an empty peer list{last_read}",
                export_error_suffix(evidence.error.as_deref())
            ));
            if !evidence.peers.is_empty() {
                lines.push(last_complete_read_line(&evidence));
            }
            append_export_warning(&mut lines, &evidence, status);
            append_export_peers(&mut lines, &evidence, "At the last complete read, peer");
            append_not_established(&mut lines, &evidence);
        }
        "unsupported" => lines.push(
            "Export:         this speaker does not report per-peer export (rustbgpd does; GoBGP does not)"
                .into(),
        ),
        "not_observed" => lines.push(
            "Export:         no reconciliation pass has read export evidence yet; the next pass reads per-peer export"
                .into(),
        ),
        "" => lines.push(
            "Export:         unrecognized export evidence (no status from the controller)".into(),
        ),
        other => lines.push(format!(
            "Export:         unrecognized export evidence status \"{other}\""
        )),
    }
    lines
}

fn export_error_suffix(error: Option<&str>) -> String {
    error
        .filter(|text| !text.is_empty())
        .map_or_else(String::new, |text| format!(": {text}"))
}

fn last_complete_read_line(evidence: &ExportEvidenceView) -> String {
    let time = evidence
        .observed_at
        .as_deref()
        .unwrap_or("time not reported");
    let established = evidence.peers.len();
    let committed = evidence
        .peers
        .iter()
        .filter(|peer| peer.disposition == "committed")
        .count();
    format!(
        "  At the last complete read, {time}, the rule was in the outgoing table (Adj-RIB-Out) of {committed} of {established} Established peers"
    )
}

fn append_export_warning(lines: &mut Vec<String>, evidence: &ExportEvidenceView, status: &str) {
    let Some(warning) = &evidence.warning else {
        return;
    };
    let prefix = if evidence.historical {
        "  At the retained observation, no Established peer had the rule in its outgoing table (Adj-RIB-Out)"
    } else if status == "error" {
        "  At the last complete read, no Established peer had the rule in its outgoing table (Adj-RIB-Out)"
    } else {
        "  No Established peer has the rule in its outgoing table (Adj-RIB-Out)"
    };
    let suffix = match (warning.message.is_empty(), warning.reason.is_empty()) {
        (false, false) => format!("{} ({})", warning.message, warning.reason),
        (false, true) => warning.message.clone(),
        (true, false) => format!("({})", warning.reason),
        (true, true) => String::new(),
    };
    if suffix.is_empty() {
        lines.push(prefix.into());
    } else {
        lines.push(format!("{prefix}: {suffix}"));
    }
}

fn append_export_peers(lines: &mut Vec<String>, evidence: &ExportEvidenceView, label: &str) {
    for peer in &evidence.peers {
        if peer.disposition == "committed" {
            continue;
        }
        let address = if peer.peer_address.is_empty() {
            "(address not reported)"
        } else {
            peer.peer_address.as_str()
        };
        let disposition = if peer.disposition.is_empty() {
            "unrecognized disposition"
        } else {
            peer.disposition.as_str()
        };
        let mut line = format!("  {label} {address}: {disposition}");
        if !peer.reason.is_empty() {
            line.push_str(&format!(", reason {}", peer.reason));
        }
        if !peer.explain_code.is_empty() {
            line.push_str(&format!(", explain code {}", peer.explain_code));
        }
        if !peer.detail.is_empty() {
            line.push_str(&format!(": {}", peer.detail));
        }
        lines.push(line);
    }
}

fn append_not_established(lines: &mut Vec<String>, evidence: &ExportEvidenceView) {
    let membership_observed =
        evidence.historical || matches!(evidence.status.as_str(), "observed" | "no_local_route");
    match &evidence.not_established_peers {
        None => {
            if membership_observed {
                lines.push(
                    "  Configured peers without an Established session were not observed".into(),
                );
            }
        }
        Some(peers) => {
            if !membership_observed {
                return;
            }
            for peer in peers {
                let address = if peer.peer_address.is_empty() {
                    "(address not reported)"
                } else {
                    peer.peer_address.as_str()
                };
                let state = peer
                    .state
                    .as_deref()
                    .unwrap_or("session state not observed");
                let lead = if evidence.historical {
                    "  At that read, peer"
                } else {
                    "  Peer"
                };
                lines.push(format!(
                    "{lead} {address}: not Established ({state}); sent nothing"
                ));
            }
        }
    }
}

fn vpn_scope_summary(
    identity: Option<&prefixd::domain::VpnFlowSpecIdentity>,
    route_targets: &[String],
) -> String {
    match identity {
        None => "global".into(),
        Some(identity) => format!(
            "VPN {} RD {} RT {}",
            match identity.family {
                prefixd::domain::VpnFlowSpecFamily::Ipv4 => "IPv4",
                prefixd::domain::VpnFlowSpecFamily::Ipv6 => "IPv6",
            },
            identity.rd(),
            route_targets.join(","),
        ),
    }
}

fn match_summary(
    protocol: Option<u8>,
    src_prefix: Option<&str>,
    dst_ports: &[u16],
    src_ports: &[u16],
    fragment: Option<&str>,
    packet_length: Option<(u16, u16)>,
    tcp_flags: Option<&prefixd::domain::TcpFlagsMatch>,
) -> String {
    let join = |ports: &[u16]| {
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut parts = vec![match protocol {
        None => "any".to_string(),
        Some(1) => "icmp".into(),
        Some(6) => "tcp".into(),
        Some(17) => "udp".into(),
        Some(58) => "icmpv6".into(),
        Some(other) => other.to_string(),
    }];
    if let Some(prefix) = src_prefix {
        parts.push(format!("from {prefix}"));
    }
    if !src_ports.is_empty() {
        parts.push(format!("src {}", join(src_ports)));
    }
    if !dst_ports.is_empty() {
        parts.push(format!("dst {}", join(dst_ports)));
    }
    if let Some(fragment) = fragment {
        parts.push(match fragment {
            "non_first" => "non-first fragments".into(),
            other => format!("fragment {other}"),
        });
    }
    if let Some((min, max)) = packet_length {
        parts.push(format!("len {min}-{max}"));
    }
    if let Some(flags) = tcp_flags {
        parts.push(format!("flags {flags}"));
    }
    parts.join(" ")
}

#[derive(Debug, Deserialize, Serialize)]
struct BlackholeRoute {
    next_hop: String,
    communities: Vec<String>,
    #[serde(default)]
    large_communities: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ExtendMitigationResponse {
    extended: bool,
    previous_expires_at: String,
    mitigation: MitigationResponse,
}

#[derive(Debug, Deserialize, Serialize)]
struct SafelistEntry {
    prefix: String,
    added_at: String,
    added_by: String,
    reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AddSafelistResponse {
    #[serde(default)]
    withdrawn_mitigation_ids: Vec<uuid::Uuid>,
    #[serde(default)]
    withdrawal_error: Option<String>,
}

use prefixd::config::protection::{Delta as ProtectionDelta, Impact as ProtectionImpact};

#[derive(Debug, Deserialize)]
struct ProtectionLossDetails {
    digest: String,
    reason: String,
    #[serde(default)]
    stale: bool,
    impact: ProtectionImpact,
}

/// Status controls the process exit. Only a matching API code establishes
/// the cause. A bare HTTP response has no controller envelope to interpret.
struct HttpFailure {
    status: StatusCode,
    code: Option<ApiErrorCode>,
    bare: bool,
}

impl HttpFailure {
    fn new(status: StatusCode, body: &serde_json::Value) -> Self {
        Self {
            status,
            code: body
                .get("code")
                .filter(|value| value.is_string())
                .and_then(|value| ApiErrorCode::deserialize(value).ok())
                .filter(|code| code.allows_status(status)),
            bare: body.is_null(),
        }
    }

    fn auth_refusal(&self) -> bool {
        let cause = self
            .code
            .map(ApiErrorCode::status)
            .or_else(|| self.bare.then_some(self.status));
        matches!(
            cause,
            Some(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
        )
    }

    /// The server's own list decides; an unknown or mismatched code is an
    /// unknown outcome.
    fn confirms_refusal(&self) -> bool {
        self.code
            .is_some_and(|code| code.confirms_withdrawal_refusal(self.status))
    }

    fn confirms_diversion_refusal(&self) -> bool {
        self.code
            .is_some_and(|code| code.confirms_diversion_withdrawal_refusal(self.status))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitCategory {
    Failure,
    Usage,
    Connection,
    Auth,
    NotFound,
    BadRequest,
    PartialSuccess,
    DoctorFail,
    DoctorUnobserved,
    ProtectionLossUnconfirmed,
    InventoryHeld,
}

impl ExitCategory {
    fn code(self) -> u8 {
        match self {
            Self::Failure => 1,
            Self::Usage => 2,
            Self::Connection => 3,
            Self::Auth => 4,
            Self::NotFound => 5,
            Self::BadRequest => 6,
            Self::PartialSuccess => 9,
            Self::DoctorFail => 10,
            Self::DoctorUnobserved => 11,
            Self::ProtectionLossUnconfirmed => 12,
            Self::InventoryHeld => 13,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct CliError {
    category: ExitCategory,
    message: String,
    /// True only when the request failed before any request bytes were sent.
    not_sent: bool,
}

impl CliError {
    fn new(category: ExitCategory, message: impl Into<String>) -> Self {
        Self {
            category,
            message: message.into(),
            not_sent: false,
        }
    }

    fn failure(message: impl Into<String>) -> Self {
        Self::new(ExitCategory::Failure, message)
    }

    fn code(&self) -> u8 {
        self.category.code()
    }

    fn exit_code(&self) -> ExitCode {
        ExitCode::from(self.code())
    }
}

/// Local failures with no HTTP response or transport error. Response handlers
/// map the status or error directly instead of going through this conversion.
impl From<String> for CliError {
    fn from(message: String) -> Self {
        Self::failure(message)
    }
}

impl From<&str> for CliError {
    fn from(message: &str) -> Self {
        Self::failure(message)
    }
}

fn http_error_category(status: reqwest::StatusCode) -> ExitCategory {
    match status {
        reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN => ExitCategory::Auth,
        reqwest::StatusCode::NOT_FOUND => ExitCategory::NotFound,
        reqwest::StatusCode::BAD_REQUEST | reqwest::StatusCode::UNPROCESSABLE_ENTITY => {
            ExitCategory::BadRequest
        }
        _ => ExitCategory::Failure,
    }
}

/// Formats a failed response, naming authentication and permission failures
/// whose body carries no `{"error": ...}` message. `credential` names what the
/// request sent, if anything.
async fn response_error(resp: reqwest::Response, credential: Option<&str>) -> CliError {
    let status = resp.status();
    let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
    let message = body["error"].as_str().map(human_text);
    format_http_error(HttpFailure::new(status, &body), message, credential)
}

/// Don't advise replacing credentials for an unrelated refusal.
fn format_http_error(
    failure: HttpFailure,
    message: Option<String>,
    credential: Option<&str>,
) -> CliError {
    let status = failure.status;
    let auth = failure.auth_refusal();
    let message = message.unwrap_or_else(|| {
        match status {
            StatusCode::UNAUTHORIZED if auth => "authentication failed",
            StatusCode::FORBIDDEN if auth => {
                "permission denied: the authenticated identity's role does not allow this request"
            }
            _ => "unknown error",
        }
        .to_string()
    });
    let message = if !auth || status != StatusCode::UNAUTHORIZED {
        format!("{status}: {message}")
    } else {
        match credential {
            None => format!(
                "{status}: {message} (no API token or session cookie was sent; set PREFIXD_TOKEN \
                 or PREFIXD_TOKEN_FILE to an API token, or --session-cookie)"
            ),
            Some(credential) => format!(
                "{status}: {message} (the {credential} was rejected: it may be invalid, revoked \
                 or expired)"
            ),
        }
    };
    CliError::new(http_error_category(status), message)
}

/// Read the body before parsing: a timeout, dropped connection or decode
/// failure while reading is a transport failure (exit 3); invalid JSON from a
/// body that arrived is a parse error (exit 1).
async fn response_json<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
) -> Result<T, CliError> {
    let body = response_body(resp).await?;
    serde_json::from_slice(&body)
        .map_err(|error| CliError::failure(format!("parse error: {error}")))
}

async fn response_body(resp: reqwest::Response) -> Result<Vec<u8>, CliError> {
    let body = resp.bytes().await.map_err(|error| {
        CliError::new(ExitCategory::Connection, format!("request failed: {error}"))
    })?;
    Ok(body.into())
}

fn preview_refusal(preview: &serde_json::Value) -> String {
    let outcome = if preview["outcome"] == "unavailable" {
        "unavailable"
    } else {
        "refused"
    };
    let check = preview["failed_check"].as_str().unwrap_or("unknown");
    let reason = preview["reason"].as_str().unwrap_or("no reason supplied");
    human_text(&format!(
        "admission preview {outcome} at check {check}: {reason}"
    ))
}

/// The most specific cause. reqwest's own message leaves it out.
fn cause(error: &dyn std::error::Error) -> String {
    std::iter::successors(Some(error), |error| error.source())
        .last()
        .unwrap_or(error)
        .to_string()
}

/// Default deadline for requests that only read, covering connect, headers and
/// body. The controller's bounded reads allow at most 5 s (health detail,
/// doctor, event and manual previews, audit list, automation review/read,
/// observations, and the 3 s credential lookup); 15 s leaves margin. Paged
/// listings keep their own 120 s per-page deadline (`PAGE_TIMEOUT`).
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Deadline for requests that change state, applied once in
/// [`Client::change_request`]. The longest bounded server change is a 20-ID
/// bulk withdrawal: each ID has a 5 s database budget (`db::budget::TOTAL`) and
/// one 3 s guarded speaker call (`bgp::GUARDED_RPC_DEADLINE`), 20 * 8 s = 160 s.
/// An automation pause spends 5 s on its database change, waits up to 10 s for
/// the lifecycle mutex (`LOCAL_DRAIN_TIMEOUT`) and 5 s on its read. A detector
/// unban is bounded by 13 s (`UNBAN_REQUEST_TIMEOUT`) plus 0.9 s end grace.
/// 180 s covers them.
const CHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

struct Client {
    base_url: String,
    token: Option<String>,
    http: reqwest::Client,
    /// Why the normal client could not be built. `http` then trusts no CA, so
    /// only plain HTTP works.
    no_https: Option<String>,
    session_cookie: Option<String>,
    /// Set by the first redirect. A connect error is then no proof that nothing
    /// was sent: a request reached a server before.
    redirected: Arc<AtomicBool>,
}

impl Client {
    /// Building the normal client fails when no CA certificate loads. Plain HTTP
    /// does not need one, so fall back to a client that trusts none. It still
    /// checks certificates, so every HTTPS request fails.
    fn new(base_url: String, token: Option<String>) -> Result<Self, String> {
        let redirected = Arc::new(AtomicBool::new(false));
        let mut client = Self::with_builder(base_url, token, READ_TIMEOUT, || {
            let redirected = Arc::clone(&redirected);
            reqwest::Client::builder().redirect(reqwest::redirect::Policy::custom(move |attempt| {
                redirected.store(true, Ordering::Relaxed);
                reqwest::redirect::Policy::default().redirect(attempt)
            }))
        })?;
        client.redirected = redirected;
        Ok(client)
    }

    fn with_builder(
        base_url: String,
        token: Option<String>,
        timeout: std::time::Duration,
        builder: impl Fn() -> reqwest::ClientBuilder,
    ) -> Result<Self, String> {
        let build = || builder().timeout(timeout);
        let (http, no_https) = match build().build() {
            Ok(http) => (http, None),
            Err(error) => {
                let http = build()
                    .tls_certs_only([])
                    .build()
                    .map_err(|e| format!("cannot build the HTTP client: {}", cause(&e)))?;
                (http, Some(cause(&error)))
            }
        };
        Ok(Self {
            base_url,
            token,
            http,
            no_https,
            session_cookie: None,
            redirected: Arc::default(),
        })
    }

    /// Not based on the URL: after a redirect, the error keeps the first one.
    fn request_failed(&self, error: reqwest::Error) -> CliError {
        let tls_error = prefixd::auth::oidc::tls_error(&error).is_some();
        let message = match &self.no_https {
            Some(cause) if tls_error => format!(
                "request failed: {error}: HTTPS is not available ({cause}); check the CA certificates"
            ),
            _ => format!("request failed: {error}"),
        };
        // Every non-builder error happens after the request was built: while
        // sending it, waiting for the response, following a redirect, or
        // reading the body. Redirect errors mean a server answered with a
        // redirect and the client refused or looped it, so they are transport
        // failures too. Only a builder error, such as an invalid URL or locally
        // invalid request, is an exit-1 failure before anything was sent.
        let category = if error.is_builder() {
            ExitCategory::Failure
        } else {
            ExitCategory::Connection
        };
        // A connect error means that no request bytes were written, unless an
        // earlier request of a redirect was.
        let not_sent = error.is_connect() && !self.redirected.load(Ordering::Relaxed);
        CliError {
            category,
            message,
            not_sent,
        }
    }

    /// The credential each request sends, named for error messages.
    fn credential(&self) -> Option<&'static str> {
        if self.token.is_some() {
            Some("API token")
        } else if self.session_cookie.is_some() {
            Some("session cookie")
        } else {
            None
        }
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(method, &url);
        if let Some(ref token) = self.token {
            req = req.header("Authorization", format!("Bearer {}", token));
        }
        if let Some(cookie) = &self.session_cookie {
            req = req.header(reqwest::header::COOKIE, cookie);
        }
        req
    }

    async fn get<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T, CliError> {
        let resp = self
            .request(reqwest::Method::GET, path)
            .send()
            .await
            .map_err(|e| self.request_failed(e))?;

        if !resp.status().is_success() {
            return Err(response_error(resp, self.credential()).await);
        }

        response_json(resp).await
    }

    async fn post_response(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<reqwest::Response, CliError> {
        self.request(reqwest::Method::POST, path)
            .json(body)
            .send()
            .await
            .map_err(|e| self.request_failed(e))
    }

    async fn post<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, CliError> {
        let resp = self.post_response(path, body).await?;
        if !resp.status().is_success() {
            return Err(response_error(resp, self.credential()).await);
        }
        response_json(resp).await
    }

    /// Every state-changing request gets the longer deadline here.
    fn change_request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.request(method, path).timeout(CHANGE_TIMEOUT)
    }

    async fn post_change_response(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<reqwest::Response, CliError> {
        self.change_request(reqwest::Method::POST, path)
            .json(body)
            .send()
            .await
            .map_err(|e| self.request_failed(e))
    }

    async fn post_change<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, CliError> {
        let resp = self.post_change_response(path, body).await?;
        if !resp.status().is_success() {
            return Err(response_error(resp, self.credential()).await);
        }
        response_json(resp).await
    }

    async fn delete_change_response(&self, path: &str) -> Result<reqwest::Response, CliError> {
        self.change_request(reqwest::Method::DELETE, path)
            .send()
            .await
            .map_err(|e| self.request_failed(e))
    }
}

/// A token is 51 bytes; anything past this is not a token file.
const MAX_TOKEN_FILE_BYTES: u64 = 1024;

/// Reads a token file: one line, a trailing newline allowed, at most
/// [`MAX_TOKEN_FILE_BYTES`]. Errors name the file, never its contents.
fn read_token_file(path: &std::path::Path) -> Result<String, String> {
    let file = std::fs::File::open(path)
        .map_err(|e| format!("cannot read the token file {}: {e}", path.display()))?;
    read_token(file, &path.display().to_string())
}

/// Reads one token line from `reader`, named `label` in errors.
fn read_token(reader: impl std::io::Read, label: &str) -> Result<String, String> {
    use std::io::Read as _;
    let mut raw = String::new();
    reader
        .take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("cannot read the token file {label}: {e}"))?;
    if raw.len() as u64 > MAX_TOKEN_FILE_BYTES {
        return Err(format!(
            "the token file {label} is larger than {MAX_TOKEN_FILE_BYTES} bytes"
        ));
    }
    let token = raw.strip_suffix('\n').unwrap_or(&raw);
    let token = token.strip_suffix('\r').unwrap_or(token);
    if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "the token file {label} must hold one token on one line"
        ));
    }
    Ok(token.to_owned())
}

/// The client variable the controller's shared token used to live in.
const REMOVED_TOKEN_ENV: &str = "PREFIXD_API_TOKEN";

/// The configured credentials, set once before any request.
static SECRETS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// What a server could echo: the token, the cookie header, and each cookie
/// value long enough to be a credential. Longest first, so a value inside
/// another does not leave part of it behind.
fn secrets(token: Option<&str>, cookie: Option<&str>) -> Vec<String> {
    let values = cookie
        .into_iter()
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.split_once('='))
        // Without its quotes: JSON output escapes them.
        .map(|(_, value)| value.trim().trim_matches('"'))
        .filter(|value| value.len() >= 8);
    let mut secrets: Vec<String> = token
        .into_iter()
        .chain(cookie)
        .map(str::trim)
        .chain(values)
        .map(str::to_owned)
        .collect();
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets
}

fn redact(text: &str, secrets: &[String]) -> String {
    secrets.iter().fold(text.to_owned(), |text, secret| {
        text.replace(secret, "[redacted]")
    })
}

/// Print a line that may carry server text to stderr, without the configured
/// credentials. Returns the write error, where `eprintln!` would panic.
fn diagnostic(text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let text = redact(text, SECRETS.get().map_or(&[], Vec::as_slice));
    let mut stderr = std::io::stderr().lock();
    writeln!(stderr, "{text}")?;
    stderr.flush()
}

/// Return text with configured credentials redacted.
fn redact_secrets(text: &str) -> String {
    redact(text, SECRETS.get().map_or(&[], Vec::as_slice))
}

/// Print a line to stdout with configured credentials redacted.
fn println_redacted(text: &str) {
    println!("{}", redact_secrets(text));
}

/// A request that never connected sent nothing, so its outcome is known.
fn cannot_reach_controller(error: CliError) -> CliError {
    CliError {
        category: ExitCategory::Connection,
        message: format!("cannot reach the controller, nothing was sent: {error}"),
        not_sent: true,
    }
}

/// A state-changing request whose transport failed may have reached the
/// controller. Name the command that shows the current state.
fn change_outcome_unknown(error: CliError, action: &str, check: &str) -> CliError {
    if error.category != ExitCategory::Connection {
        return error;
    }
    if error.not_sent {
        return cannot_reach_controller(error);
    }
    CliError::new(
        error.category,
        format!("{action} outcome unknown: {error}. {check}"),
    )
}

/// Ask a yes/no confirmation on stderr and read one line from `reader`.
fn confirm_prompt_from(
    prompt: &str,
    mut reader: impl std::io::BufRead,
    mut writer: impl std::io::Write,
) -> Result<bool, CliError> {
    write!(writer, "{prompt}").map_err(|e| CliError::failure(format!("prompt failed: {e}")))?;
    writer
        .flush()
        .map_err(|e| CliError::failure(format!("prompt failed: {e}")))?;
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| CliError::failure(format!("could not read confirmation: {e}")))?;
    let answer = line.trim().to_ascii_lowercase();
    Ok(matches!(answer.as_str(), "y" | "yes"))
}

fn confirm_prompt(prompt: &str) -> Result<bool, CliError> {
    let stdin = std::io::stdin();
    let stderr = std::io::stderr();
    confirm_prompt_from(prompt, stdin.lock(), stderr.lock())
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut cli = Cli::try_parse().unwrap_or_else(|error| {
        // Clap normally echoes unexpected arguments. Never echo a misplaced
        // database URL, including when the caller used an unsupported flag.
        if error.use_stderr() && std::env::args_os().skip(1).any(|a| a == "upgrade-helper") {
            clap::Error::raw(clap::error::ErrorKind::InvalidValue, "invalid upgrade helper arguments\n").exit();
        }
        if error.use_stderr() && std::env::args_os().skip(1).any(|a| a == "rollback") {
            clap::Error::raw(
                clap::error::ErrorKind::InvalidValue,
                "invalid rollback arguments\n\nUsage: prefixdctl [OPTIONS] rollback [--commit | verify]\n",
            )
            .exit();
        }
        if error.use_stderr() && std::env::args_os().skip(1).any(|a| a == "apply") {
            clap::Error::raw(clap::error::ErrorKind::InvalidValue,
                "Usage: prefixdctl [OPTIONS] update apply X.Y.Z [--plan [-v] | --confirm X.Y.Z]\n").exit();
        }
        error.exit()
    });
    // A blank or whitespace-only token or cookie, such as `PREFIXD_TOKEN=`, is
    // unset: it is no credential to send and conflicts with no other source.
    cli.token = cli.token.filter(|token| !token.trim().is_empty());
    cli.session_cookie = cli
        .session_cookie
        .filter(|cookie| !cookie.trim().is_empty());
    // One token source: neither silently wins over the other.
    if cli.token.is_some() && cli.token_file.is_some() {
        eprintln!(
            "error: pass an API token (--token or PREFIXD_TOKEN) or a token file \
             (--token-file or PREFIXD_TOKEN_FILE), not both"
        );
        return ExitCode::from(2);
    }
    let has_token = cli.token.is_some() || cli.token_file.is_some();
    // Never send both credentials: the controller would use only the token.
    if has_token && cli.session_cookie.is_some() {
        eprintln!(
            "error: pass an API token (--token, PREFIXD_TOKEN, --token-file or \
             PREFIXD_TOKEN_FILE) or --session-cookie (PREFIXD_SESSION_COOKIE), not both"
        );
        return ExitCode::from(2);
    }
    // reqwest sends URL userinfo as `Authorization: Basic`, and the controller
    // refuses a request with two Authorization headers.
    if has_token
        && reqwest::Url::parse(&cli.api)
            .is_ok_and(|url| !url.username().is_empty() || url.password().is_some())
    {
        eprintln!(
            "error: an API token cannot be combined with user:password in --api (PREFIXD_API); \
             the userinfo becomes a second Authorization header, which the controller refuses"
        );
        return ExitCode::from(2);
    }
    if std::env::var_os(REMOVED_TOKEN_ENV).is_some() && !has_token {
        eprintln!(
            "warning: {REMOVED_TOKEN_ENV} is set but no longer read; set PREFIXD_TOKEN to an API token"
        );
    }
    // Local commands and the public version check need no API credential.
    // Don't consume a `tokens verify` secret on stdin or require a token file.
    let no_token = matches!(
        cli.command,
        Commands::Operators(_)
            | Commands::Tokens(_)
            | Commands::Migrations
            | Commands::Version
            | Commands::Rollback { .. }
            | Commands::Update(UpdateCommands::Check)
            | Commands::Update(UpdateCommands::Back)
            | Commands::UpgradeHelper(_)
    );
    let no_token = no_token
        || matches!(
            &cli.command,
            Commands::Inventory(inventory::Command::Import(inventory::Import::Netbox(args))) if !args.reload
        );
    let token = match &cli.token_file {
        Some(_) if no_token => None,
        Some(path) => match read_token_file(path) {
            Ok(token) => Some(token),
            Err(_) if matches!(cli.command, Commands::Update(UpdateCommands::Apply { .. })) => {
                return update::verify::plan::credential_error(cli.format.unwrap_or_default());
            }
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::from(2);
            }
        },
        None => cli.token,
    };
    let _ = SECRETS.set(secrets(token.as_deref(), cli.session_cookie.as_deref()));
    if cli.format.is_some()
        && matches!(
            &cli.command,
            Commands::Mitigations(MitigationCommands::List {
                router_check: true,
                ..
            })
        )
    {
        eprintln!("error: --router-check cannot be combined with --format");
        return ExitCode::from(2);
    }
    let (command, format) = (cli.command, cli.format.unwrap_or_default());
    // Only commands that call the API build the client.
    let verifying = matches!(
        command,
        Commands::Update(UpdateCommands::Verify(_))
            | Commands::Update(UpdateCommands::Apply { .. } | UpdateCommands::Back)
            | Commands::Inventory(inventory::Command::Import(_))
    );
    let client = |api| {
        let mut client = if verifying {
            Client::with_builder(api, token, READ_TIMEOUT, || {
                reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
            })
            .map_err(|_| "cannot initialize controller client".to_string())?
        } else {
            Client::new(api, token)?
        };
        client.session_cookie = cli.session_cookie;
        Ok::<_, String>(client)
    };

    let result = async {
        match command {
            Commands::UpgradeHelper(command) => return Ok(command.run().await),
            Commands::Update(UpdateCommands::Back) => {
                return Ok(update::verify::apply::run(
                    None,
                    None,
                    update::verify::apply::retry_prefix(&cli.api, cli.token_file.as_deref()),
                    client(cli.api).ok(),
                    format,
                )
                .await);
            }
            Commands::Update(UpdateCommands::Apply {
                target,
                confirm,
                plan: false,
                ..
            }) => {
                return Ok(update::verify::apply::run(
                    Some(target),
                    confirm,
                    update::verify::apply::retry_prefix(&cli.api, cli.token_file.as_deref()),
                    client(cli.api).ok(),
                    format,
                )
                .await);
            }
            Commands::Update(UpdateCommands::Apply {
                target,
                verbose,
                plan: true,
                ..
            }) => {
                return Ok(update::verify::plan::run(
                    target,
                    verbose,
                    format,
                    client(cli.api).ok(),
                )
                .await);
            }
            Commands::Update(UpdateCommands::Verify(args)) => {
                return Ok(update::verify::run(args, format, &client(cli.api)?).await);
            }
            Commands::Automation(command) => {
                automation::run(&client(cli.api)?, command, format).await
            }
            Commands::Scrubbers(command) => cmd_scrubbers(&client(cli.api)?, command).await,
            Commands::Diversions(command) => cmd_diversions(&client(cli.api)?, command).await,
            Commands::Status => cmd_status(&client(cli.api)?, format).await,
            Commands::Version => cmd_version(format),
            Commands::Update(UpdateCommands::Check) => update::check(&cli.api, format).await,
            Commands::Mitigations(cmd) => cmd_mitigations(&client(cli.api)?, cmd, format).await,
            Commands::Events(cmd) => history::cmd_events(&client(cli.api)?, cmd, format).await,
            Commands::Audit(cmd) => history::cmd_audit(&client(cli.api)?, cmd, format).await,
            Commands::SignalGroups(cmd) => {
                history::cmd_signal_groups(&client(cli.api)?, cmd, format).await
            }
            Commands::Safelist(cmd) => cmd_safelist(&client(cli.api)?, cmd, format).await,
            Commands::Operators(cmd) => cmd_operators(cmd, format).await,
            Commands::Tokens(cmd) => cmd_tokens(cmd, format).await,
            Commands::Inventory(cmd) => inventory::run(&client(cli.api)?, cmd, format).await,
            Commands::Peers => cmd_peers(&client(cli.api)?, format).await,
            Commands::Doctor { expect_peer } => {
                doctor::cmd_doctor(&client(cli.api)?, expect_peer, format).await
            }
            Commands::Speaker(SpeakerCommands::ListRoutes) => {
                cmd_speaker_routes(&client(cli.api)?, format).await
            }
            Commands::Reload {
                confirm_protection_loss,
            } => {
                cmd_reload(
                    &client(cli.api)?,
                    format,
                    confirm_protection_loss.as_deref(),
                )
                .await
            }
            Commands::Migrations => cmd_migrations(format).await,
            Commands::Rollback { commit, command } => {
                let mode = if command.is_some() {
                    rollback::Mode::Verify
                } else if commit {
                    rollback::Mode::Commit
                } else {
                    rollback::Mode::Preview
                };
                rollback::run(mode, format).await
            }
            Commands::SendCorroborator {
                source,
                vector,
                customer_id,
                pop,
                service_id,
                interface,
                confidence,
            } => {
                cmd_send_corroborator(
                    &client(cli.api)?,
                    source,
                    vector,
                    customer_id,
                    pop,
                    service_id,
                    interface,
                    confidence,
                    format,
                )
                .await
            }
        }?;
        Ok::<_, CliError>(ExitCode::SUCCESS)
    }
    .await;

    // The exit code reports the failure even when stderr cannot.
    match result {
        Ok(code) => code,
        Err(e) if e.category == ExitCategory::PartialSuccess => {
            let _ = diagnostic(&format!("warning: {e}"));
            e.exit_code()
        }
        Err(e)
            if matches!(
                e.category,
                ExitCategory::DoctorFail | ExitCategory::DoctorUnobserved
            ) =>
        {
            let _ = diagnostic(&e.to_string());
            e.exit_code()
        }
        Err(e) => {
            let _ = diagnostic(&format!("error: {e}"));
            e.exit_code()
        }
    }
}

async fn cmd_scrubbers(client: &Client, command: ScrubberCommands) -> Result<(), CliError> {
    let value: serde_json::Value = match command {
        ScrubberCommands::List => client.get("/v1/scrubbers").await?,
        ScrubberCommands::Arm { profile, revision } => {
            if !profile
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            {
                return Err("invalid profile identifier".into());
            }
            client
                .post_change(
                    &format!("/v1/scrubbers/{profile}/arm"),
                    &serde_json::json!({"revision":revision}),
                )
                .await
                .map_err(|error| {
                    change_outcome_unknown(
                        error,
                        "scrubber arm",
                        "Check `prefixdctl scrubbers list` and audit before retrying.",
                    )
                })?
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn read_diversion_request(path: &std::path::Path) -> Result<serde_json::Value, String> {
    let bytes = std::fs::read(path).map_err(|_| "cannot read diversion request file")?;
    if bytes.len() > 16_384 {
        return Err("diversion request file is too large".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid diversion request JSON".into())
}

fn vpn_diversion_request(
    body: &serde_json::Value,
) -> Result<Option<prefixd::scrubber::api::VpnDiversionRequest>, String> {
    if body.get("diversion").is_some() || body["scope"].is_string() {
        let request: prefixd::scrubber::api::VpnDiversionRequest =
            serde_json::from_value(body.clone()).map_err(|_| "invalid VPN diversion envelope")?;
        if request.scope == "global"
            || request.scope.is_empty()
            || request.scope.len() > 64
            || !request
                .scope
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err("VPN diversion requires a configured VPN scope name".into());
        }
        return Ok(Some(request));
    }
    let request: prefixd::scrubber::api::CreateDiversion =
        serde_json::from_value(body.clone()).map_err(|_| "invalid diversion request")?;
    if request.scope.scope.is_some() {
        return Err("VPN diversion requires a named scope envelope".into());
    }
    Ok(None)
}

fn require_vpn_diversion_preview<'a>(
    request: &prefixd::scrubber::api::VpnDiversionRequest,
    preview: &'a serde_json::Value,
) -> Result<&'a str, String> {
    let candidate: prefixd::scrubber::Diversion =
        serde_json::from_value(preview["candidate"].clone())
            .map_err(|_| "controller did not acknowledge the VPN diversion; no rule was created")?;
    candidate
        .rule
        .validate()
        .map_err(|error| error.to_string())?;
    let identity = candidate
        .rule
        .nlri
        .scope
        .as_ref()
        .ok_or("controller did not acknowledge the VPN identity; no rule was created")?;
    prefixd::domain::VpnScopeSnapshot::new(
        &request.scope,
        identity.clone(),
        &candidate.rule.route_targets,
    )
    .map_err(|_| "controller did not acknowledge valid VPN route targets; no rule was created")?;
    if candidate.profile.scope != request.scope
        || candidate.profile.id != request.diversion.profile
        || request
            .diversion
            .scope
            .scope
            .as_ref()
            .is_some_and(|requested| requested != identity)
    {
        return Err(
            "controller acknowledged a different VPN profile or scope; no rule was created".into(),
        );
    }
    let mut expected = request.diversion.scope.clone();
    expected.scope = Some(identity.clone());
    if expected.compute_hash() != candidate.rule.nlri.compute_hash() {
        return Err("controller acknowledged a different VPN match; no rule was created".into());
    }
    let confirmation = preview["confirmation"]
        .as_str()
        .ok_or("controller did not provide a full diversion confirmation")?;
    let expected = prefixd::scrubber::ScrubberController::confirmation(&candidate)
        .map_err(|error| error.to_string())?;
    if confirmation != expected {
        return Err("controller confirmation does not match its VPN diversion".into());
    }
    Ok(confirmation)
}

const DIVERSION_CREATE_CHECK: &str =
    "Check `prefixdctl diversions list` and audit before retrying.";

async fn submit_diversion(
    client: &Client,
    mut body: serde_json::Value,
    confirmation: Option<&str>,
) -> Result<serde_json::Value, CliError> {
    if let Some(request) = vpn_diversion_request(&body)? {
        let preview: serde_json::Value = client.post("/v1/vpn/diversions/preview", &body).await?;
        let acknowledged = require_vpn_diversion_preview(&request, &preview)?;
        return match confirmation {
            None => Ok(preview),
            Some(confirmation) => {
                if confirmation != acknowledged {
                    return Err("diversion confirmation changed; preview and confirm the complete VPN rule again".into());
                }
                body["diversion"]["confirmation"] = confirmation.into();
                client
                    .post_change("/v1/vpn/diversions", &body)
                    .await
                    .map_err(|error| {
                        change_outcome_unknown(error, "diversion create", DIVERSION_CREATE_CHECK)
                    })
            }
        };
    }
    match confirmation {
        None => client.post("/v1/diversions/preview", &body).await,
        Some(confirmation) => {
            body["confirmation"] = confirmation.into();
            client
                .post_change("/v1/diversions", &body)
                .await
                .map_err(|error| {
                    change_outcome_unknown(error, "diversion create", DIVERSION_CREATE_CHECK)
                })
        }
    }
}

async fn cmd_diversions(client: &Client, command: DiversionCommands) -> Result<(), CliError> {
    let value: serde_json::Value = match command {
        DiversionCommands::List => client.get("/v1/diversions").await?,
        DiversionCommands::Get { id } => client.get(&format!("/v1/diversions/{id}")).await?,
        DiversionCommands::Withdraw { id, reason } => {
            let id = id.to_string();
            cmd_withdraw_diversion(client, &id, reason).await?
        }
        DiversionCommands::Preview { file } => {
            submit_diversion(client, read_diversion_request(&file)?, None).await?
        }
        DiversionCommands::Create { file, confirmation } => {
            submit_diversion(client, read_diversion_request(&file)?, Some(&confirmation)).await?
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn cmd_withdraw_diversion(
    client: &Client,
    id: &str,
    reason: String,
) -> Result<serde_json::Value, CliError> {
    let path = format!("/v1/diversions/{id}/withdraw");
    let resp = client
        .post_change_response(&path, &serde_json::json!({ "reason": reason }))
        .await
        .map_err(|error| unreadable_withdrawal_answer(DIVERSION_WITHDRAWAL, None, error))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
        let failure = HttpFailure::new(status, &body);
        let detail = body["error"].as_str().map(human_text);
        let lead = detail
            .as_deref()
            .map(|detail| format!(" {detail}"))
            .unwrap_or_default();
        let message = match body["withdrawal"].as_str() {
            Some("not_saved") if failure.confirms_diversion_refusal() => Some(format!(
                "diversion withdrawal not saved:{lead} This attempt saved nothing and sent no delete."
            )),
            Some("pending") => Some(format!(
                "diversion withdrawal pending:{lead} Saved; completion is unconfirmed. Check the diversions and audit before retrying; do not recreate the rule."
            )),
            None if failure.auth_refusal() => detail,
            Some(_) => Some(format!(
                "diversion withdrawal outcome unknown:{lead} Check the diversions and audit before retrying; do not recreate the rule."
            )),
            None => Some(format!(
                "diversion withdrawal outcome unknown:{lead} The controller did not say whether the withdrawal was saved. Check the diversions and audit before retrying; do not recreate the rule."
            )),
        };
        return Err(format_http_error(failure, message, client.credential()));
    }
    response_json::<serde_json::Value>(resp)
        .await
        .map_err(|error| unreadable_withdrawal_answer(DIVERSION_WITHDRAWAL, Some(status), error))
}

/// How long `status` waits for the operation mode, response body included.
const SETTINGS_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Most per-item detail lines `status` prints under one heading.
const STATUS_DETAIL_LINES: usize = 32;
const ROUTER_GUIDE: &str =
    "https://github.com/lance0/prefixd/blob/main/docs/tutorials/quickstart.md#peer-with-a-router";

/// Human lines for degraded health reasons, including the bounded export reason
/// from the existing speaker summary when an unexported condition is reported.
fn status_reason_lines(health: &HealthResponse) -> Vec<String> {
    let mut lines = Vec::new();
    for reason in &health.reasons {
        lines.push(format!(
            "Reason: {}: {}",
            human_text(&reason.code),
            human_text(&reason.message)
        ));
        let (kind, exports) = match reason.code.as_str() {
            "flowspec_export_unexported" => (
                "FlowSpec",
                health
                    .speaker
                    .as_ref()
                    .and_then(|speaker| speaker.flowspec_exports.as_ref()),
            ),
            "blackhole_export_unexported" => (
                "Blackhole",
                health
                    .speaker
                    .as_ref()
                    .and_then(|speaker| speaker.blackhole_exports.as_ref()),
            ),
            _ => continue,
        };
        let Some(exports) = exports else {
            continue;
        };
        // The health list is unbounded; cap it like the down-router lines.
        let mut current = exports.unexported.iter().filter(|rule| !rule.retained);
        for rule in current.by_ref().take(STATUS_DETAIL_LINES) {
            lines.push(format!(
                "  {kind} unexported {}: {} - {}",
                human_text(&rule.prefix),
                human_text(&rule.reason),
                human_text(&rule.message),
            ));
        }
        let more = current.count();
        if more > 0 {
            lines.push(format!("  and {more} more"));
        }
    }
    lines
}

fn router_session_lines(sessions: &RouterSessionsHealth) -> Vec<String> {
    match sessions.status.as_str() {
        "observed" => {
            let configured = sessions.configured.unwrap_or(0);
            let disabled = sessions.disabled.unwrap_or(0);
            let established = sessions.established.unwrap_or(0);
            let enabled = configured.saturating_sub(disabled);
            let mut lines = vec![format!(
                "  Router sessions: {established}/{enabled} established ({disabled} disabled)"
            )];
            if enabled > 0 && established == 0 {
                lines.push("  No router session established".into());
            }
            for down in &sessions.down {
                let name = down
                    .description
                    .as_deref()
                    .filter(|description| !description.is_empty())
                    .unwrap_or(&down.peer);
                lines.push(format!(
                    "  ○ Router {} is not connected ({})",
                    human_text(name),
                    human_text(&down.state)
                ));
            }
            let more = enabled
                .saturating_sub(established)
                .saturating_sub(STATUS_DETAIL_LINES);
            if more > 0 {
                lines.push(format!("  and {more} more"));
            }
            lines
        }
        "no_peers" => vec![format!(
            "  No BGP peers configured. To connect a router, see {ROUTER_GUIDE}"
        )],
        "unknown" => vec!["  Router session state unknown".into()],
        "error" => vec!["  Router session state unavailable".into()],
        _ => vec!["  Router session state unknown".into()],
    }
}

#[derive(Debug, Serialize)]
struct LocalVersion {
    local: bool,
    binary: &'static str,
    version: &'static str,
    build: prefixd::BuildIdentity,
}

impl LocalVersion {
    fn current() -> Self {
        Self {
            local: true,
            binary: "prefixdctl",
            version: env!("CARGO_PKG_VERSION"),
            build: prefixd::BuildIdentity::current(),
        }
    }
}

fn local_version_table(version: &LocalVersion) -> String {
    format!(
        "{} {} (local binary)\nLocal build: {}\n",
        version.binary, version.version, version.build
    )
}

fn cmd_version(format: OutputFormat) -> Result<(), CliError> {
    let version = LocalVersion::current();
    match format {
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&version)
                .map_err(|_| CliError::failure("cannot serialize local version"))?
        ),
        OutputFormat::Table => print!("{}", local_version_table(&version)),
    }
    Ok(())
}

async fn cmd_status(client: &Client, format: OutputFormat) -> Result<(), CliError> {
    let mut health: HealthResponse = client.get("/v1/health/detail").await?;
    // The mode is extra context: an unreadable one never hides the health
    // that did load, nor changes the exit code.
    // Bounded, body included, so a stalled settings route cannot hold back
    // the health that already loaded.
    let settings = tokio::time::timeout(
        SETTINGS_READ_TIMEOUT,
        client.get::<serde_json::Value>("/v1/config/settings"),
    )
    .await
    .unwrap_or_else(|_| {
        Err(CliError::failure(format!(
            "no answer within {} s",
            SETTINGS_READ_TIMEOUT.as_secs()
        )))
    });
    health.mode = match settings {
        Ok(settings) => settings["settings"]["mode"].as_str().map(str::to_owned),
        Err(error) => {
            let _ = diagnostic(&format!("warning: cannot read the operation mode: {error}"));
            None
        }
    };

    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&health).unwrap());
        }
        OutputFormat::Table => {
            println!("Status: {}", human_text(&health.status));
            for line in status_reason_lines(&health) {
                println!("{line}");
            }
            println!(
                "Mode: {}",
                human_text(health.mode.as_deref().unwrap_or("unavailable"))
            );
            println!(
                "Controller uptime: {}",
                health
                    .uptime_seconds
                    .map(|seconds| format!("{seconds}s"))
                    .unwrap_or_else(|| "unavailable".into())
            );
            for warning in &health.playbook_ttl_warnings {
                println!("Playbook TTL warning: {}", human_text(warning));
            }
            match &health.protection_warnings {
                Some(warnings) => {
                    for warning in warnings {
                        println!("Protection warning: {}", human_text(warning));
                    }
                }
                None => println!("Protection warning: unknown"),
            }
            if !health.observing_playbooks.is_empty() {
                let names: Vec<_> = health
                    .observing_playbooks
                    .iter()
                    .map(|name| human_text(name))
                    .collect();
                println!("Observing, installs no new rules: {}", names.join(", "));
            }
            println!(
                "Controller version: {}",
                health
                    .version
                    .as_deref()
                    .map_or("unavailable".into(), human_text)
            );
            println!(
                "Controller build: {}",
                human_text(&health.build.to_string())
            );
            match health.active_mitigations {
                // The count can include simulations, so it claims intent only.
                Some(count) if health.mode.as_deref() != Some("dry-run") => {
                    println!("Active Mitigations: {count} ({INTENT_NOTE})")
                }
                Some(count) => println!("Active Mitigations: {count}"),
                None => println!("Active Mitigations: unavailable"),
            }
            if let Some(speaker) = &health.speaker {
                println!("Speaker: {}", human_text(&speaker.backend));
                if speaker.scrubbers_unavailable {
                    println!("  Scrubber readiness: unavailable");
                }
                match &speaker.daemon {
                    Some(daemon) if daemon.status == "observed" => {
                        println!(
                            "  Daemon version: {}",
                            human_text(daemon.version.as_deref().unwrap_or("unavailable"))
                        );
                        println!(
                            "  Daemon uptime: {}",
                            daemon
                                .uptime_seconds
                                .map(|seconds| format!("{seconds}s"))
                                .unwrap_or_else(|| "unavailable".into())
                        );
                        println!(
                            "  Daemon ready: {}",
                            daemon
                                .ready
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| "unavailable".into())
                        );
                        println!(
                            "  Observed at: {}",
                            human_text(daemon.observed_at.as_deref().unwrap_or("unavailable"))
                        );
                    }
                    Some(daemon) => {
                        println!("  Daemon metadata: {}", human_text(&daemon.status))
                    }
                    None => println!("  Daemon metadata: unavailable"),
                }
                if !speaker.capabilities.rule_reader {
                    println!("Rule observation: unsupported by this speaker");
                }
            }
            println!();
            println!("Components:");
            let db_indicator = if health.database == "connected" {
                "●"
            } else {
                "○"
            };
            println!(
                "  {} Database: {}",
                db_indicator,
                human_text(&health.database)
            );
            if let Some(schema) = &health.schema {
                let applied = schema
                    .applied
                    .map_or_else(|| "unknown".into(), |v| v.to_string());
                println!("  Schema: applied {applied}, expected {}", schema.expected);
            }
            let peer_indicator = if health.gobgp.status == "connected" {
                "●"
            } else {
                "○"
            };
            if let Some(ref err) = health.gobgp.error {
                println!(
                    "  {} Peer observation: {} ({})",
                    peer_indicator,
                    human_text(&health.gobgp.status),
                    human_text(err)
                );
            } else {
                println!(
                    "  {} Peer observation: {}",
                    peer_indicator,
                    human_text(&health.gobgp.status)
                );
            }
            if let Some(backlog) = &health.withdrawal_backlog {
                println!(
                    "  Pending withdrawals: {}",
                    withdrawal_backlog_summary(backlog)
                );
            }
            if let Some(automation) = &health.automation {
                println!(
                    "  Automatic mitigations: {}",
                    automation_summary(automation)
                );
            }
            println!();
            println!("BGP Sessions:");
            if let Some(sessions) = &health.router_sessions {
                for line in router_session_lines(sessions) {
                    println!("{line}");
                }
            }
            if let Err(error) = health.require_peer_observation() {
                println!("  {}", human_text(&error));
            } else if health.bgp_sessions.is_empty() {
                println!("  (none configured)");
            } else {
                for (peer, state) in &health.bgp_sessions {
                    let admin = health.peer_admin_state(peer);
                    let up = state == "established"
                        && matches!(admin, None | Some("enabled" | "unspecified"));
                    let indicator = if up { "●" } else { "○" };
                    print!("  {indicator} {} - {}", human_text(peer), human_text(state));
                    if let Some(value) = admin {
                        print!(" (admin_state: {})", human_text(value));
                    }
                    println!();
                }
            }
            println!();
            for line in detector_watch_lines(&health) {
                println!("{line}");
            }
        }
    }

    Ok(())
}

fn reset_reason_text(reason: &prefixd::domain::WatchReset) -> &'static str {
    use prefixd::domain::WatchReset;
    match reason {
        WatchReset::Standby => "standby",
        WatchReset::CredentialStoreUnavailable => "credential store unavailable",
        WatchReset::FenceLost => "fence lost",
    }
}

fn detector_watch_line(watch: &prefixd::domain::WatchDetail) -> String {
    use prefixd::domain::{WatchLiveness, WatchTraffic};
    let reset = watch.reset_reason.as_ref();
    let liveness = match reset {
        Some(reason) => format!("unknown ({})", reset_reason_text(reason)),
        None => watch.liveness.as_str().into(),
    };
    let mut parts = vec![liveness];
    if reset.is_some() {
        parts.push("no heartbeat since reset".into());
    } else {
        match watch.last_heartbeat_age_seconds {
            Some(age) => parts.push(format!("last heartbeat {age}s ago")),
            None => parts.push("no heartbeat yet".into()),
        }
        if let Some(elapsed) = watch.watch_elapsed_seconds {
            parts.push(format!("watched {elapsed}s"));
        }
    }
    let blind = reset.is_some()
        || matches!(
            &watch.liveness,
            WatchLiveness::Silent | WatchLiveness::Unknown
        );
    let traffic = match &watch.traffic {
        WatchTraffic::NotMonitored => "not monitored".into(),
        _ if blind => "unobserved".into(),
        WatchTraffic::Waiting => "waiting (no progress yet)".into(),
        WatchTraffic::Current => match watch.traffic_age_seconds {
            Some(age) => format!("current (age {age}s)"),
            None => "current".into(),
        },
        WatchTraffic::Stale => match watch.traffic_age_seconds {
            Some(age) => format!("stale (age {age}s)"),
            None => "stale (no progress reported)".into(),
        },
        WatchTraffic::Unobserved => "unobserved".into(),
    };
    parts.push(format!("traffic {traffic}"));
    parts.push(format!("interval {}s", watch.interval_seconds));
    format!("  {}: {}", human_text(&watch.source), parts.join(", "))
}

fn detector_watch_lines(health: &HealthResponse) -> Vec<String> {
    match &health.detector_watches {
        None => vec!["Detector watches: not available".into()],
        Some(watches) if watches.is_empty() => vec!["Detector watches: off".into()],
        Some(watches) => {
            let mut lines = vec!["Detector watches:".to_string()];
            lines.extend(watches.iter().map(detector_watch_line));
            lines
        }
    }
}

fn manual_preview_warning(preview: &serde_json::Value) -> Option<&str> {
    preview.get("warning").and_then(serde_json::Value::as_str)
}

fn require_manual_preview(
    rule: &ManualMitigationArgs,
    preview: &serde_json::Value,
) -> Result<(), String> {
    if preview["outcome"] != "admissible" {
        return Err(preview_refusal(preview));
    }
    if rule.action == "mark"
        && (preview["candidate"]["action"]["action_type"] != "mark"
            || preview["candidate"]["action"]["dscp"] != serde_json::json!(rule.dscp))
    {
        return Err("controller did not acknowledge the requested DSCP marking action".into());
    }
    if let Some(name) = rule.vpn_scope() {
        let scope: prefixd::domain::VpnScopeSnapshot =
            serde_json::from_value(preview["candidate"]["vpn_scope"].clone())
                .map_err(|_| "controller did not acknowledge the VPN scope; no rule was created")?;
        if scope.name != name {
            return Err(
                "controller acknowledged a different VPN scope; no rule was created".into(),
            );
        }
        let address = if rule.source_only {
            rule.src_prefix.as_deref()
        } else {
            rule.victim_ip.as_deref()
        }
        .and_then(|prefix| prefix.split('/').next())
        .ok_or("request has no address family")?
        .parse::<std::net::IpAddr>()
        .map_err(|_| "request address is invalid")?;
        if address.is_ipv4() != (scope.identity.family == prefixd::domain::VpnFlowSpecFamily::Ipv4)
        {
            return Err(
                "controller acknowledged a different VPN family; no rule was created".into(),
            );
        }
        if rule.source_only && preview["candidate"]["destination"] != "any" {
            return Err(
                "controller did not acknowledge destination:any; no rule was created".into(),
            );
        }
    }
    if let Some(source) = &rule.src_prefix {
        let requested =
            prefixd::domain::canonical_source_prefix(source).map_err(|e| e.to_string())?;
        if preview["candidate"]["scope"]["src_prefix"] != requested {
            return Err(
                "controller did not acknowledge the source prefix; no rule was created".into(),
            );
        }
    }
    // A controller that ignored the field would admit a wider rule.
    if let Some(flags) = rule.tcp_flags()
        && preview["candidate"]["scope"]["tcp_flags"] != serde_json::json!(flags)
    {
        return Err(
            "controller did not acknowledge the TCP flags match; no rule was created".into(),
        );
    }
    Ok(())
}

async fn cmd_manual_mitigation(
    client: &Client,
    rule: ManualMitigationArgs,
    create: bool,
    confirmed: bool,
) -> Result<(), CliError> {
    if create && rule.source_only && !confirmed {
        return Err("source-only creation requires --confirm-destination-any".into());
    }
    let (path, body) = rule.request(confirmed)?;
    let preview_resp = client
        .post_response(&format!("{path}/preview"), &body)
        .await?;
    let preview_status = preview_resp.status();
    if !preview_status.is_success() {
        let body = preview_resp
            .json::<serde_json::Value>()
            .await
            .unwrap_or_default();
        let failure = HttpFailure::new(preview_status, &body);
        let message = match (failure.code, body["outcome"].as_str()) {
            (Some(ApiErrorCode::LookupUnavailable), Some("unavailable")) => {
                Some(preview_refusal(&body))
            }
            // A coded client refusal carries the preview's check and reason.
            // A malformed request or broken config has no preview to show.
            (Some(code), Some("refused"))
                if code.status().is_client_error()
                    && !matches!(
                        code,
                        ApiErrorCode::InvalidBody
                            | ApiErrorCode::MalformedJson
                            | ApiErrorCode::ConfigInvalid
                    ) =>
            {
                Some(preview_refusal(&body))
            }
            _ => body["error"].as_str().map(human_text),
        };
        return Err(format_http_error(failure, message, client.credential()));
    }
    let preview: serde_json::Value = response_json(preview_resp).await?;
    if preview["outcome"] == "admissible" && !preview["code"].is_null() {
        return Err("admission preview returned a contradictory error code".into());
    }
    let value = if create {
        require_manual_preview(&rule, &preview)?;
        if let Some(warning) = manual_preview_warning(&preview) {
            let _ = diagnostic(&format!("warning: {warning}"));
        }
        client.post_change(path, &body).await.map_err(|error| {
            change_outcome_unknown(
                error,
                "mitigation create",
                "Check `prefixdctl mitigations list --status active` and audit before retrying.",
            )
        })?
    } else if preview["outcome"] == "admissible" {
        preview
    } else {
        return Err(preview_refusal(&preview).into());
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Human detail for one mitigation, shared by `get` and the live change answer.
fn print_mitigation_detail(m: &MitigationResponse, detail: bool) {
    println!("Mitigation ID:  {}", m.mitigation_id);
    match live_intent_note(&m.status, m.origin_mode.as_deref()) {
        Some(note) => println!("Status:         {} ({note})", m.status),
        None => println!("Status:         {}", m.status),
    }
    if detail || m.export_evidence.is_some() {
        for line in m.export_evidence_lines() {
            println!("{line}");
        }
    }
    println!("Victim IP:      {}", m.destination_label());
    println!("Vector:         {}", m.vector);
    println!("Action:         {}", m.action_type);
    println!("Match:          {}", m.match_summary());
    println!(
        "Scope:          {}",
        vpn_scope_summary(
            m.vpn_scope.as_ref().map(|scope| &scope.identity),
            m.vpn_scope
                .as_ref()
                .map_or(&[], |scope| scope.route_targets.as_slice())
        )
    );
    if let Some(dscp) = m.dscp {
        println!("DSCP:           {dscp}");
    }
    if let Some(rate) = m.rate_bps {
        println!("Rate (bps):     {}", rate);
    }
    if let Some(route) = &m.blackhole {
        println!("Blackhole:      drops all traffic to the victim");
        println!("Next hop:       {}", route.next_hop);
        println!("Communities:    {}", route.communities.join(" "));
        if !route.large_communities.is_empty() {
            println!("Large comms:    {}", route.large_communities.join(" "));
        }
    }
    for line in upstream_lines(&m.upstreams) {
        println!("{line}");
    }
    println!(
        "Customer:       {}",
        human_text(m.customer_id.as_deref().unwrap_or("N/A"))
    );
    println!("Reason:         {}", human_text(&m.reason));
    for line in m.policy_decision_lines() {
        println!("{line}");
    }
    println!("Created:        {}", m.created_at);
    if !m.updated_at.is_empty() {
        println!("Updated:        {}", m.updated_at);
    }
    println!("Expires:        {}", m.expires_at);
    match &m.withdrawal_pending {
        None if detail => println!("Withdrawal:     state unknown"),
        None | Some(None) => {}
        Some(Some(pending)) => {
            println!("Withdrawal:     pending since {}", pending.requested_at);
            match (&pending.actor, &pending.reason) {
                (Some(actor), Some(reason)) => {
                    println!("Requested by:   {}", human_text(actor));
                    println!("Reason:         {}", human_text(reason));
                }
                _ => println!("Requested by:   requires operator role"),
            }
            println!("Operation:      {}", pending.operation_id);
        }
    }
    println!("Scope Hash:     {}", m.scope_hash);
}

/// Add providers or set a later end on a live leased blackhole. The saved
/// body is the response; a 202 warns that the local add is not confirmed.
async fn cmd_change_upstreams(
    client: &Client,
    id: uuid::Uuid,
    change: UpstreamChangeArgs,
    format: OutputFormat,
) -> Result<(), CliError> {
    let UpstreamChangeArgs {
        upstreams,
        ttl_seconds,
        expected_updated_at,
        reason,
        confirm_untested_providers,
    } = change;
    let mut body = serde_json::json!({
        "upstreams": upstreams,
        "expected_updated_at": expected_updated_at,
        "reason": reason,
        "confirm_untested_providers": confirm_untested_providers,
    });
    if let Some(ttl_seconds) = ttl_seconds {
        body["ttl_seconds"] = serde_json::json!(ttl_seconds);
    }
    let path = format!("/v1/mitigations/{id}/upstreams");
    let check = format!("Check `prefixdctl mitigations get {id}` and audit before retrying.");
    let resp = client
        .post_change_response(&path, &body)
        .await
        .map_err(|error| change_outcome_unknown(error, "upstream change", &check))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(response_error(resp, client.credential()).await);
    }
    let value: serde_json::Value = response_json(resp)
        .await
        .map_err(|error| change_outcome_unknown(error, "upstream change", &check))?;
    if status == StatusCode::ACCEPTED || value["announcement_outcome"] == "unconfirmed" {
        let warning = if value["status"] == "withdrawn" {
            "warning: change saved, but the blackhole was withdrawn; prefixd will not add it again"
        } else if value["status"] == "expired"
            || value["expires_at"]
                .as_str()
                .and_then(|end| end.parse::<jiff::Timestamp>().ok())
                .is_some_and(|end| end <= jiff::Timestamp::now())
        {
            "warning: change saved, but the blackhole expired; prefixd will not add it again"
        } else {
            "warning: change saved, add not confirmed; prefixd automatically retries the add while the rule remains live"
        };
        let _ = diagnostic(warning);
    }
    match format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&value).unwrap()),
        OutputFormat::Table => {
            let m = serde_json::from_value(value)
                .map_err(|error| CliError::failure(format!("parse error: {error}")))?;
            print_mitigation_detail(&m, false);
        }
    }
    Ok(())
}

async fn cmd_mitigations(
    client: &Client,
    cmd: MitigationCommands,
    format: OutputFormat,
) -> Result<(), CliError> {
    match cmd {
        MitigationCommands::Preview { rule } => {
            cmd_manual_mitigation(client, rule, false, false).await?;
        }
        MitigationCommands::Create {
            rule,
            confirm_destination_any,
        } => {
            cmd_manual_mitigation(client, rule, true, confirm_destination_any).await?;
        }
        MitigationCommands::List {
            router_check: true, ..
        } => history::router_check::run(client).await?,
        MitigationCommands::List {
            status,
            customer,
            page,
            ..
        } => {
            let listing = history::Listing {
                path: "/v1/mitigations",
                noun: "mitigations",
                header: format!(
                    "{:<36}  {:<10}  {:<15}  {:<10}  {:<9}  {:<19}  MATCH",
                    "ID", "STATUS", "VICTIM_IP", "VECTOR", "ACTION", "EXPIRES"
                ),
                row: mitigation_row,
                note: |m| live_intent_note(&m.status, m.origin_mode.as_deref()),
                parse: if page.requested() {
                    history::parse_mitigations
                } else {
                    history::parse_unpaged_mitigations
                },
                // A plain listing accepts zero and may still report more matches.
                refuse_zero: page.requested(),
            };
            let filters = [("status", status), ("customer_id", customer)];
            history::list(client, listing, &filters, page, format).await?;
        }

        MitigationCommands::Get { id } => {
            let path = format!("/v1/mitigations/{}", id);
            let m: MitigationResponse = client.get(&path).await?;

            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&m).unwrap());
                }
                OutputFormat::Table => print_mitigation_detail(&m, true),
            }
        }

        MitigationCommands::Extend {
            id,
            ttl_seconds,
            reason,
        } => {
            let path = format!("/v1/mitigations/{id}/extend");
            let body = serde_json::json!({ "ttl_seconds": ttl_seconds, "reason": reason });
            let check =
                format!("Check `prefixdctl mitigations get {id}` and audit before retrying.");
            let response: ExtendMitigationResponse = client
                .post_change(&path, &body)
                .await
                .map_err(|error| change_outcome_unknown(error, "mitigation extend", &check))?;
            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&response).unwrap());
                }
                OutputFormat::Table => {
                    println!("Mitigation ID:  {}", response.mitigation.mitigation_id);
                    println!(
                        "Lifetime:       {}",
                        if response.extended {
                            "extended"
                        } else {
                            "unchanged"
                        }
                    );
                    println!("Previous expiry: {}", response.previous_expires_at);
                    println!("Saved expiry:    {}", response.mitigation.expires_at);
                }
            }
        }

        MitigationCommands::Upstreams { id, change } => {
            cmd_change_upstreams(client, id, change, format).await?;
        }

        MitigationCommands::Withdraw {
            ids,
            all_active,
            yes,
            reason,
            ..
        } => {
            if all_active {
                withdraw::cmd_withdraw_all_active(client, reason, yes, format).await?;
            } else if ids.len() == 1 {
                cmd_withdraw_mitigation(client, &ids[0], reason, format).await?;
            } else {
                withdraw::cmd_withdraw_bulk(client, ids, reason, format).await?;
            }
        }
    }

    Ok(())
}

/// One line per transit provider of a blackhole, in the words of ADR 029. None
/// says that a provider got the route or discards the traffic.
fn upstream_lines(upstreams: &[serde_json::Value]) -> Vec<String> {
    let mut lines: Vec<_> = (upstreams.iter())
        .map(|line| {
            let state = match (line["state"].as_str(), line["selected"].as_bool()) {
                (Some("sent_to_edge_router"), _) => "sent to edge router",
                (Some("waiting_for_session"), _) => "waiting for session",
                (Some("not_selected"), _) | (None, Some(false)) => "not selected",
                (Some(other), _) => other,
                (None, _) => "selected",
            };
            let warning = line["warning"]
                .as_str()
                .map_or_else(String::new, |warning| format!(". {warning}"));
            let name = line["name"].as_str().unwrap_or("?");
            human_text(&format!("{name}: {state}{warning}"))
        })
        .collect();
    if upstreams.iter().any(|line| line["state"].is_string()) {
        lines.push(
            "This address can be offline for its users too. Less traffic in your detector does not \
             prove that the attack has ended."
                .into(),
        );
    }
    for (index, line) in lines.iter_mut().enumerate() {
        let label = if index == 0 { "Providers:" } else { "" };
        *line = format!("{label:<16}{line}");
    }
    lines
}

/// Table lines for one mitigation. Detector and operator text is escaped.
fn mitigation_row(m: &MitigationResponse) -> String {
    let marker = live_intent_marker(live_intent_note(&m.status, m.origin_mode.as_deref()));
    let action = if m.action_type == "mark" {
        let dscp = m
            .dscp
            .map_or_else(|| "unavailable".into(), |dscp| dscp.to_string());
        format!("mark DSCP {dscp}")
    } else {
        human_text(&m.action_type)
    };
    let mut row = format!(
        "{:<36}  {:<10}  {:<15}  {:<10}  {:<9}  {:<19}  {}",
        human_text(&m.mitigation_id),
        format!("{}{marker}", human_text(&m.status)),
        human_text(m.destination_label()),
        human_text(&m.vector),
        action,
        human_text(m.expires_at.get(..19).unwrap_or(&m.expires_at)),
        human_text(&m.match_summary())
    );
    if let Some(line) = m.pending_withdrawal_line() {
        row.push_str("\n  ");
        row.push_str(&line);
    }
    row
}

fn same_mitigation_id(returned: &str, requested: &str) -> bool {
    match (
        uuid::Uuid::parse_str(returned),
        uuid::Uuid::parse_str(requested),
    ) {
        (Ok(returned), Ok(requested)) => returned == requested,
        _ => false,
    }
}

/// What a withdrawal command names and where it sends the operator to check.
struct WithdrawalSubject {
    name: &'static str,
    check: &'static str,
}

const MITIGATION_WITHDRAWAL: WithdrawalSubject = WithdrawalSubject {
    name: "withdrawal",
    check: "pending withdrawals",
};

const DIVERSION_WITHDRAWAL: WithdrawalSubject = WithdrawalSubject {
    name: "diversion withdrawal",
    check: "the diversions",
};

fn unreadable_withdrawal_answer(
    subject: WithdrawalSubject,
    status: Option<reqwest::StatusCode>,
    error: CliError,
) -> CliError {
    if status.is_none() && error.category != ExitCategory::Connection {
        return error;
    }
    if status.is_none() && error.not_sent {
        return cannot_reach_controller(error);
    }
    let status = status.map(|s| format!(" ({s})")).unwrap_or_default();
    let WithdrawalSubject { name, check } = subject;
    CliError::new(
        error.category,
        format!(
            "{name} outcome unknown{status}: {error}. Check {check} and audit before retrying; do not recreate the rule."
        ),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WithdrawalErrorKind {
    NotSaved,
    AuthRefusal,
    Unknown,
}

fn classify_withdrawal_error(
    failure: &HttpFailure,
    body: &serde_json::Value,
) -> WithdrawalErrorKind {
    match body["withdrawal"].as_str() {
        Some("not_saved") if failure.confirms_refusal() => WithdrawalErrorKind::NotSaved,
        None if failure.auth_refusal() => WithdrawalErrorKind::AuthRefusal,
        _ => WithdrawalErrorKind::Unknown,
    }
}

fn format_withdrawal_http_error(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
    credential: Option<&str>,
    include_role_hint: bool,
) -> (CliError, bool) {
    let failure = HttpFailure::new(status, body);
    let detail = body["error"]
        .as_str()
        .map(human_text)
        .filter(|text| !text.trim().is_empty());
    let retry_after = (status == reqwest::StatusCode::TOO_MANY_REQUESTS)
        .then(|| body["retry_after_seconds"].as_u64())
        .flatten()
        .map(|seconds| format!(" Retry after {seconds}s."));
    let retry = retry_after.as_deref().unwrap_or("");
    match classify_withdrawal_error(&failure, body) {
        WithdrawalErrorKind::AuthRefusal => {
            let err = if include_role_hint && status == reqwest::StatusCode::FORBIDDEN {
                automation::role_error(
                    status,
                    body,
                    credential,
                    "withdraw mitigations",
                    "Operator or Admin",
                )
            } else {
                format_http_error(failure, detail, credential)
            };
            (err, true)
        }
        WithdrawalErrorKind::NotSaved => {
            if include_role_hint
                && status == reqwest::StatusCode::FORBIDDEN
                && failure.auth_refusal()
            {
                let err = automation::role_error(
                    status,
                    body,
                    credential,
                    "withdraw mitigations",
                    "Operator or Admin",
                );
                return (err, true);
            }
            let message = match detail.as_deref() {
                Some(text) if text.ends_with('.') => {
                    format!(
                        "withdrawal not saved: {text}{retry} This attempt saved nothing and sent no delete."
                    )
                }
                Some(text) => {
                    format!(
                        "withdrawal not saved: {text}.{retry} This attempt saved nothing and sent no delete."
                    )
                }
                None => format!(
                    "withdrawal not saved.{retry} This attempt saved nothing and sent no delete."
                ),
            };
            (format_http_error(failure, Some(message), credential), true)
        }
        WithdrawalErrorKind::Unknown => {
            let message = match detail.as_deref() {
                Some(text) if text.ends_with('.') => {
                    format!(
                        "withdrawal outcome unknown: {text} Check pending withdrawals and audit before retrying; do not recreate the rule."
                    )
                }
                Some(text) => {
                    format!(
                        "withdrawal outcome unknown: {text}. Check pending withdrawals and audit before retrying; do not recreate the rule."
                    )
                }
                None => "withdrawal outcome unknown. Check pending withdrawals and audit before retrying; do not recreate the rule.".to_owned(),
            };
            (format_http_error(failure, Some(message), credential), false)
        }
    }
}

fn valid_pending_withdrawal(mitigation_status: Option<&str>, operation_id: Option<&str>) -> bool {
    matches!(mitigation_status, Some("active" | "escalated"))
        && operation_id.is_some_and(|op| uuid::Uuid::parse_str(op).is_ok())
}

async fn cmd_withdraw_mitigation(
    client: &Client,
    id: &str,
    reason: String,
    format: OutputFormat,
) -> Result<(), CliError> {
    let path = format!("/v1/mitigations/{id}/withdraw");
    let body = serde_json::json!({ "reason": reason });
    let resp = client
        .post_change_response(&path, &body)
        .await
        .map_err(|error| unreadable_withdrawal_answer(MITIGATION_WITHDRAWAL, None, error))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
        let (err, _) = format_withdrawal_http_error(status, &body, client.credential(), false);
        return Err(err);
    }
    let answer: serde_json::Value = response_json(resp).await.map_err(|error| {
        unreadable_withdrawal_answer(MITIGATION_WITHDRAWAL, Some(status), error)
    })?;
    if answer["mitigation_id"]
        .as_str()
        .is_some_and(|returned| same_mitigation_id(returned, id))
    {
        match (
            status,
            answer["status"].as_str(),
            answer["operation_id"].as_str(),
        ) {
            (reqwest::StatusCode::OK, Some("withdrawn" | "expired"), None) => {
                match format {
                    OutputFormat::Json => {
                        println_redacted(&serde_json::to_string_pretty(&answer).unwrap());
                    }
                    OutputFormat::Table => {
                        println_redacted(&format!("Withdrawn mitigation {}", human_text(id)));
                        let upstreams = answer["upstreams"].as_array();
                        for line in upstream_lines(upstreams.map_or(&[], Vec::as_slice)) {
                            println_redacted(&line);
                        }
                    }
                }
                return Ok(());
            }
            (reqwest::StatusCode::ACCEPTED, Some(last), Some(operation))
                if answer["withdrawal"] == "pending"
                    && valid_pending_withdrawal(Some(last), Some(operation)) =>
            {
                if matches!(format, OutputFormat::Json) {
                    println_redacted(&serde_json::to_string_pretty(&answer).unwrap());
                }
                return Err(CliError::failure(format!(
                    "withdrawal pending for {} (operation_id {operation}). Saved; prefixd retries until completion. Don't create the rule again. Last known status: {last}.",
                    human_text(id)
                )));
            }
            _ => {}
        }
    }
    Err(CliError::failure(format!(
        "unexpected withdrawal response ({status}); check the mitigation and audit before retrying"
    )))
}

async fn cmd_safelist(
    client: &Client,
    cmd: SafelistCommands,
    format: OutputFormat,
) -> Result<(), CliError> {
    match cmd {
        SafelistCommands::List => {
            let entries: Vec<SafelistEntry> = client.get("/v1/safelist").await?;

            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&entries).unwrap());
                }
                OutputFormat::Table => {
                    if entries.is_empty() {
                        println!("Safelist is empty.");
                        return Ok(());
                    }

                    println!(
                        "{:<20}  {:<15}  {:<20}  REASON",
                        "PREFIX", "ADDED_BY", "ADDED_AT"
                    );
                    println!("{}", "-".repeat(80));

                    for e in &entries {
                        let added = &e.added_at[..19];
                        println!(
                            "{:<20}  {:<15}  {:<20}  {}",
                            human_text(&e.prefix),
                            human_text(&e.added_by),
                            added,
                            human_text(e.reason.as_deref().unwrap_or(""))
                        );
                    }
                }
            }
        }

        SafelistCommands::Add {
            prefix,
            reason,
            confirm_protection_loss,
            ..
        } => {
            const HOST_FLOWSPEC_NOTE: &str = "Covered host FlowSpec rules are not withdrawn.";
            let mut body = serde_json::json!({
                "prefix": &prefix,
                "reason": &reason
            });
            if let Some(digest) = &confirm_protection_loss {
                body["confirm_protection_loss"] = serde_json::json!(digest);
            }
            let resp = client
                .post_change_response("/v1/safelist", &body)
                .await
                .map_err(safelist_connection_unknown)?;
            if !resp.status().is_success() {
                return Err(safelist_add_http_error(resp, client, format, |digest| {
                    safelist_add_retry_command(client, format, &prefix, reason.as_deref(), digest)
                })
                .await);
            }
            const MAY_BE_SAVED: &str = "The safelist entry may be saved; check `prefixdctl safelist list` and `prefixdctl mitigations list --status active --all`.";
            // A body cut off after the 2xx keeps exit 3, but the entry may be saved.
            let bytes = response_body(resp).await.map_err(|error| {
                CliError::new(error.category, format!("{error}. {MAY_BE_SAVED}"))
            })?;
            // Controllers v0.20 and older answer an add with an empty body.
            let (value, response) = if bytes.trim_ascii().is_empty() {
                (serde_json::json!({}), AddSafelistResponse::default())
            } else {
                let saved = |error: serde_json::Error| {
                    CliError::failure(format!("parse error: {error}. {MAY_BE_SAVED}"))
                };
                let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(saved)?;
                let response = serde_json::from_value(value.clone()).map_err(saved)?;
                (value, response)
            };
            let partial = |warning: String| {
                CliError::new(
                    ExitCategory::PartialSuccess,
                    format!("{}\n{HOST_FLOWSPEC_NOTE}", human_text(&warning)),
                )
            };

            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&value).unwrap());
                    if let Some(warning) = response.withdrawal_error {
                        return Err(partial(warning));
                    }
                    eprintln!("{HOST_FLOWSPEC_NOTE}");
                }
                OutputFormat::Table => {
                    for id in &response.withdrawn_mitigation_ids {
                        println!("Withdrawn mitigation {}", human_text(&id.to_string()));
                    }
                    if let Some(warning) = response.withdrawal_error {
                        return Err(partial(warning));
                    }
                    println!("Added {} to safelist", human_text(&prefix));
                    println!("{HOST_FLOWSPEC_NOTE}");
                }
            }
        }

        SafelistCommands::Remove { prefix } => {
            let path = format!("/v1/safelist/{}", urlencoding::encode(&prefix));
            let resp = client
                .delete_change_response(&path)
                .await
                .map_err(safelist_connection_unknown)?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
                return Err(safelist_unknown_outcome(status, &body, client.credential())
                    .unwrap_or_else(|| http_error_from_body(client, status, &body)));
            }
            println!("Removed {} from safelist", human_text(&prefix));
        }
    }

    Ok(())
}

async fn cmd_peers(client: &Client, format: OutputFormat) -> Result<(), CliError> {
    let health: HealthResponse = client.get("/v1/health/detail").await?;
    health.require_peer_observation()?;

    match format {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&health.bgp_sessions).unwrap()
            );
        }
        OutputFormat::Table => {
            if health.bgp_sessions.is_empty() {
                println!("No BGP peers configured.");
                return Ok(());
            }

            let has_admin = health
                .router_sessions
                .as_ref()
                .is_some_and(|r| r.admin_state.is_some());
            let heading = if has_admin { "  ADMIN STATE" } else { "" };
            println!("{:<30}  {:<15}{heading}", "PEER", "STATE");
            println!("{}", "-".repeat(if has_admin { 70 } else { 50 }));
            for (peer, state) in &health.bgp_sessions {
                print!("{:<30}  {:<15}", human_text(peer), human_text(state));
                if let Some(value) = health.peer_admin_state(peer) {
                    print!("  {}", human_text(value));
                }
                println!();
            }
        }
    }

    Ok(())
}

async fn cmd_speaker_routes(client: &Client, format: OutputFormat) -> Result<(), CliError> {
    use prefixd::api::handlers::{FlowSpecObservationScope, SpeakerRoutesResponse};

    let inventory: SpeakerRoutesResponse = client.get("/v1/speaker/routes").await?;
    match format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&inventory).unwrap()),
        OutputFormat::Table => {
            let scope = match inventory.observation_scope {
                FlowSpecObservationScope::RetainedLocalFlowSpecIntent => {
                    "retained local FlowSpec intent"
                }
                FlowSpecObservationScope::AcceptedLocalFlowSpecRib => "accepted local FlowSpec RIB",
                FlowSpecObservationScope::AdapterLocalFlowSpec => {
                    "adapter local FlowSpec read-back"
                }
            };
            println!("Speaker: {}", inventory.backend);
            println!("Observation: {scope}");
            println!("Local FlowSpec rules only; no router enforcement proof.");
            if inventory.routes.is_empty() {
                println!("No local FlowSpec rules observed.");
                return Ok(());
            }
            println!(
                "{:<25}  {:<45}  {:<20}  {:<40}  OWNER",
                "DESTINATION", "MATCH", "ACTION", "SCOPE"
            );
            for rule in inventory.routes {
                let nlri = &rule.nlri;
                let summary = match_summary(
                    nlri.protocol,
                    nlri.src_prefix.as_deref(),
                    &nlri.dst_ports,
                    &nlri.src_ports,
                    nlri.fragment.map(|fragment| match fragment {
                        prefixd::domain::FragmentMatch::NonFirst => "non_first",
                    }),
                    nlri.packet_length.map(|length| (length.min, length.max)),
                    nlri.tcp_flags.as_ref(),
                );
                let actions = rule
                    .actions
                    .iter()
                    .map(|action| match (action.dscp, action.rate_bps) {
                        (Some(dscp), _) => format!("mark DSCP {dscp}"),
                        (_, Some(rate)) => format!("{} {rate} bps", action.action_type),
                        _ => action.action_type.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "{:<25}  {:<45}  {:<20}  {:<40}  {}",
                    if nlri.dst_prefix.is_empty() {
                        "any"
                    } else {
                        &nlri.dst_prefix
                    },
                    summary,
                    actions,
                    vpn_scope_summary(nlri.scope.as_ref(), &rule.route_targets),
                    if rule.owner.is_empty() {
                        "-"
                    } else {
                        &rule.owner
                    }
                );
            }
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize, Serialize)]
struct ReloadResponse {
    reloaded: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protection: Option<ProtectionImpact>,
    #[serde(default)]
    restart_required: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    observe_switches: Vec<serde_json::Value>,
    #[serde(default)]
    observe_switches_incomplete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    timestamp: String,
}

const PROTECTION_CUSTOMERS_SHOWN: usize = 10;
const PROTECTION_NAME_CHARS: usize = 80;

/// Quote one argument for a POSIX shell. Single quotes preserve every
/// character literally, including spaces, quotes, expansion and newlines.
fn shell_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// Remove userinfo from an endpoint before printing it in a retry command.
/// The rest of the endpoint stays verbatim so the command targets the same API.
fn endpoint_without_credentials(endpoint: &str) -> String {
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return endpoint.to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let Some(at) = rest[..authority_end].rfind('@') else {
        return endpoint.to_owned();
    };
    format!("{scheme}://{}", &rest[at + 1..])
}

/// Escape display characters and cap an inventory name or identifier.
fn bounded_human_text(value: &str, max_chars: usize) -> String {
    let mut bounded = String::new();
    let mut chars = value.chars();
    for ch in chars.by_ref().take(max_chars) {
        if prefixd::observability::is_unsafe_display_char(ch) {
            bounded.extend(ch.escape_default());
        } else {
            bounded.push(ch);
        }
    }
    if chars.next().is_some() {
        bounded.push_str("...");
    }
    bounded
}

fn protection_delta_line(label: &str, delta: &ProtectionDelta) -> String {
    format!(
        "Protection {label}: addresses added {}, removed {}; customers added {}, removed {}",
        human_text(&delta.addresses_added),
        human_text(&delta.addresses_removed),
        delta.customers_added,
        delta.customers_removed,
    )
}

fn protection_impact_lines(impact: &ProtectionImpact) -> Vec<String> {
    let mut lines = vec![
        protection_delta_line("IPv4", &impact.ipv4),
        protection_delta_line("IPv6", &impact.ipv6),
    ];
    let customers: Vec<String> = impact
        .customers
        .iter()
        .take(PROTECTION_CUSTOMERS_SHOWN)
        .map(|customer| {
            format!(
                "{} ({})",
                bounded_human_text(&customer.name, PROTECTION_NAME_CHARS),
                bounded_human_text(&customer.id, PROTECTION_NAME_CHARS),
            )
        })
        .collect();
    if customers.is_empty() {
        lines.push("Affected customers: none".to_string());
    } else {
        lines.push(format!("Affected customers: {}", customers.join(", ")));
    }
    let hidden = impact
        .customers
        .len()
        .saturating_sub(PROTECTION_CUSTOMERS_SHOWN);
    let omitted = impact.omitted.saturating_add(hidden);
    if omitted > 0 {
        lines.push(format!("Affected customers omitted: {omitted}"));
    }
    lines
}

/// Command prefix for confirming a refused change. Credential flags, tokens,
/// cookies and URL userinfo are never repeated.
fn retry_command_prefix(client: &Client, format: OutputFormat) -> String {
    let mut command = format!(
        "prefixdctl --api {}",
        shell_quote(&endpoint_without_credentials(&client.base_url))
    );
    if matches!(format, OutputFormat::Json) {
        command.push_str(" --format json");
    }
    command
}

fn reload_retry_command(client: &Client, format: OutputFormat, digest: &str) -> String {
    format!(
        "{} reload --confirm-protection-loss {}",
        retry_command_prefix(client, format),
        shell_quote(digest)
    )
}

fn safelist_add_retry_command(
    client: &Client,
    format: OutputFormat,
    prefix: &str,
    reason: Option<&str>,
    digest: &str,
) -> String {
    let mut command = format!(
        "{} safelist add {}",
        retry_command_prefix(client, format),
        shell_quote(prefix)
    );
    if let Some(reason) = reason {
        command.push_str(&format!(" --reason {}", shell_quote(reason)));
    }
    command.push_str(&format!(
        " --confirm-protection-loss {}",
        shell_quote(digest)
    ));
    command
}

fn http_error_from_body(client: &Client, status: StatusCode, body: &serde_json::Value) -> CliError {
    let message = body["error"].as_str().map(human_text);
    format_http_error(HttpFailure::new(status, body), message, client.credential())
}

/// Name the trigger behind a protection-loss refusal. The stale flag is
/// independent of the trigger, so a stale approval always says both what
/// changed and why the proposal is still refused.
fn protection_review_reason(reason: &str, stale: bool) -> String {
    let trigger = match reason {
        "whole_prefix" => {
            "the exemption covers a default route, a whole customer prefix or all customer assets in one address family".to_owned()
        }
        "empty_inventory" => "the inventory is now empty".to_owned(),
        "coverage_loss" => {
            "at least 10% of eligible addresses or customers in one address family would lose protection".to_owned()
        }
        "customer_loss" => "the change removes all protected addresses for a customer".to_owned(),
        "change_no_longer_risky" => "the proposal now falls below the review thresholds".to_owned(),
        other => human_text(other),
    };
    if stale {
        format!("the previous approval no longer matches; {trigger}")
    } else {
        trigger
    }
}

/// The reload refusal names the other way out: restoring the running inventory
/// lets the same reload apply the remaining edits.
const RESTORE_INVENTORY_HINT: &str =
    "To apply the other edits instead, restore inventory.yaml and reload.";

/// Build the unconfirmed protection-loss refusal when the controller names
/// one (a 409 carrying its digest, reason, stale flag and impact). In JSON
/// output the controller's refusal body stays on stdout; all formats name the
/// impact and the exact confirming command.
fn protection_loss_refusal(
    status: StatusCode,
    body: &serde_json::Value,
    format: OutputFormat,
    retry: impl FnOnce(&str) -> String,
    alternative: Option<&str>,
) -> Option<CliError> {
    if status != StatusCode::CONFLICT
        || body["code"].as_str() != Some("protection_loss_unconfirmed")
    {
        return None;
    }
    let details = serde_json::from_value::<ProtectionLossDetails>(body["details"].clone()).ok()?;
    if details.digest.is_empty() || details.digest.contains('\0') {
        return None;
    }
    if matches!(format, OutputFormat::Json) {
        println!("{}", serde_json::to_string_pretty(body).unwrap());
    }
    let mut message = format!(
        "{status}: nothing applied; review protection loss\nReason: {}",
        protection_review_reason(&details.reason, details.stale)
    );
    for line in protection_impact_lines(&details.impact) {
        message.push('\n');
        message.push_str(&line);
    }
    if let Some(alternative) = alternative {
        message.push('\n');
        message.push_str(alternative);
    }
    let command = retry(&details.digest);
    if command
        .chars()
        .any(prefixd::observability::is_unsafe_display_char)
    {
        message.push_str("\nRetry command withheld: an argument contains unsafe display characters. Review the arguments and use --format json for the digest.");
    } else {
        message.push_str("\nConfirm the exact change with:\n");
        message.push_str(&command);
    }
    Some(CliError::new(
        ExitCategory::ProtectionLossUnconfirmed,
        message,
    ))
}

/// Return the unconfirmed protection-loss refusal when the controller names
/// one (a 409 carrying its digest, reason and impact). Anything else keeps the
/// ordinary status mapping. In JSON output the controller's refusal body stays
/// on stdout; all formats name the impact and the exact confirming command.
async fn protection_loss_or_http_error(
    resp: reqwest::Response,
    client: &Client,
    format: OutputFormat,
    retry: impl FnOnce(&str) -> String,
    alternative: Option<&str>,
) -> CliError {
    let status = resp.status();
    let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
    protection_loss_refusal(status, &body, format, retry, alternative)
        .unwrap_or_else(|| http_error_from_body(client, status, &body))
}

/// A lost safelist COMMIT reply names the entry and covered rules to inspect
/// before retrying. Other errors keep the ordinary refusal mapping.
fn safelist_unknown_outcome(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
    credential: Option<&str>,
) -> Option<CliError> {
    let failure = HttpFailure::new(status, body);
    if failure.code != Some(ApiErrorCode::MutationOutcomeUnknown) {
        return None;
    }
    let detail = body["error"]
        .as_str()
        .map(human_text)
        .map(|detail| format!(" {detail}"))
        .unwrap_or_default();
    Some(format_http_error(
        failure,
        Some(format!(
            "safelist change outcome unknown:{detail} Check the entries and covered rules first with `prefixdctl safelist list` and `prefixdctl mitigations list --status active --all`, then retry."
        )),
        credential,
    ))
}

/// A safelist change whose transport failed may have reached the controller.
fn safelist_connection_unknown(error: CliError) -> CliError {
    if error.category != ExitCategory::Connection {
        return error;
    }
    if error.not_sent {
        return cannot_reach_controller(error);
    }
    CliError::new(
        error.category,
        format!(
            "safelist change outcome unknown: {error}. Check the entries and covered rules first with `prefixdctl safelist list` and `prefixdctl mitigations list --status active --all`, then retry."
        ),
    )
}

/// Admin safelist add error mapping: preserve the protection-loss refusal and
/// give lost commitment its own recovery commands.
async fn safelist_add_http_error(
    resp: reqwest::Response,
    client: &Client,
    format: OutputFormat,
    retry: impl FnOnce(&str) -> String,
) -> CliError {
    let status = resp.status();
    let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
    safelist_unknown_outcome(status, &body, client.credential())
        .or_else(|| protection_loss_refusal(status, &body, format, retry, None))
        .unwrap_or_else(|| http_error_from_body(client, status, &body))
}

/// What a playbook that stopped enforcing leaves behind.
fn observe_switch_line(switch: &serde_json::Value) -> Option<String> {
    let mut next: Vec<String> = switch["may_take_over"]
        .as_array()?
        .iter()
        .filter_map(|next| {
            let (name, action) = (next["playbook"].as_str()?, next["action"].as_str()?);
            Some(format!("{} ({action})", human_text(name)))
        })
        .collect();
    if switch["may_match_nothing"] == true {
        next.push("nothing".into());
    }
    let mut live = switch["live_rule_count"]
        .as_u64()
        .map_or("unknown".into(), |count| count.to_string());
    if let Some(unread @ 1..) = switch["unattributed_rule_count"].as_u64() {
        live += &format!(", and up to {unread} with no known playbook");
    }
    Some(format!(
        "Now observing: {}; its reports may go to: {}; live rules that stay: {live}",
        human_text(switch["playbook"].as_str()?),
        next.join(", ")
    ))
}

async fn cmd_reload(
    client: &Client,
    format: OutputFormat,
    confirm_protection_loss: Option<&str>,
) -> Result<(), CliError> {
    let body = match confirm_protection_loss {
        Some(digest) => serde_json::json!({ "confirm_protection_loss": digest }),
        None => serde_json::json!({}),
    };
    const RELOAD_CHECK: &str = "Check `prefixdctl audit list --action config.reload --limit 1` and the running configuration before retrying.";
    let resp = client
        .post_change_response("/v1/config/reload", &body)
        .await
        .map_err(|error| change_outcome_unknown(error, "reload", RELOAD_CHECK))?;
    if !resp.status().is_success() {
        return Err(protection_loss_or_http_error(
            resp,
            client,
            format,
            |digest| reload_retry_command(client, format, digest),
            Some(RESTORE_INVENTORY_HINT),
        )
        .await);
    }
    let resp: ReloadResponse = response_json(resp)
        .await
        .map_err(|error| change_outcome_unknown(error, "reload", RELOAD_CHECK))?;

    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
        }
        OutputFormat::Table => {
            println!("Reloaded: {}", resp.reloaded.join(", "));
            if let Some(protection) = &resp.protection {
                for line in protection_impact_lines(protection) {
                    println!("{line}");
                }
            }
            if !resp.restart_required.is_empty() {
                println!("Restart required: {}", resp.restart_required.join(", "));
            }
            for warning in &resp.warnings {
                println!("Warning: {}", human_text(warning));
            }
            for line in resp.observe_switches.iter().filter_map(observe_switch_line) {
                println!("{line}");
            }
            if resp.observe_switches_incomplete {
                println!(
                    "More than one playbook moved to observe or others changed in the same edit, so this list may be incomplete"
                );
            }
            println!("Timestamp: {}", resp.timestamp);
        }
    }

    Ok(())
}

#[derive(Debug, Deserialize, Serialize)]
struct CorroboratorResponse {
    signal_id: String,
    status: String,
    attached_group_ids: Vec<String>,
}

#[allow(
    clippy::too_many_arguments,
    reason = "Pass the corroborator subcommand's independent flags directly to its request builder"
)]
async fn cmd_send_corroborator(
    client: &Client,
    source: String,
    vector: Option<String>,
    customer_id: Option<String>,
    pop: Option<String>,
    service_id: Option<String>,
    interface: Option<String>,
    confidence: Option<f32>,
    format: OutputFormat,
) -> Result<(), CliError> {
    if customer_id.is_none() && pop.is_none() && service_id.is_none() && interface.is_none() {
        return Err(
            "at least one of --customer-id, --pop, --service-id, --interface is required".into(),
        );
    }

    let mut body = serde_json::Map::new();
    body.insert("source".to_string(), serde_json::json!(source));
    if let Some(v) = vector {
        body.insert("vector".to_string(), serde_json::json!(v));
    }
    if let Some(v) = customer_id {
        body.insert("customer_id".to_string(), serde_json::json!(v));
    }
    if let Some(v) = pop {
        body.insert("pop".to_string(), serde_json::json!(v));
    }
    if let Some(v) = service_id {
        body.insert("service_id".to_string(), serde_json::json!(v));
    }
    if let Some(v) = interface {
        body.insert("interface".to_string(), serde_json::json!(v));
    }
    if let Some(v) = confidence {
        body.insert("confidence".to_string(), serde_json::json!(v));
    }

    let resp: CorroboratorResponse = client
        .post_change("/v1/signals/corroborator", &serde_json::Value::Object(body))
        .await
        .map_err(|error| {
            change_outcome_unknown(
                error,
                "corroborator send",
                "Check `prefixdctl signal-groups list` and events before retrying.",
            )
        })?;

    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
        }
        OutputFormat::Table => {
            println!("signal_id:          {}", resp.signal_id);
            println!("status:             {}", resp.status);
            println!(
                "attached_groups:    {}",
                if resp.attached_group_ids.is_empty() {
                    "(none - cached)".to_string()
                } else {
                    resp.attached_group_ids.join(", ")
                }
            );
        }
    }
    Ok(())
}

async fn cmd_operators(cmd: OperatorCommands, format: OutputFormat) -> Result<(), CliError> {
    let database_url =
        std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL environment variable not set")?;

    let pool = prefixd::db::pool_options()
        .connect(&database_url)
        .await
        .map_err(|e| format!("failed to connect to database: {}", database_error_text(&e)))?;

    match cmd {
        OperatorCommands::Create {
            username,
            password,
            role,
        } => {
            if !prefixd::domain::is_valid_username(&username) {
                return Err(
                    "username must be 1 to 64 characters of A-Z, a-z, 0-9, _ or -, \
                     and not prefixdctl, anonymous or mtls-client"
                        .into(),
                );
            }
            // Validate role
            let role: prefixd::domain::OperatorRole = role
                .parse()
                .map_err(|_| "role must be 'admin', 'operator', or 'viewer'".to_string())?;

            // Get password (prompt if not provided). Hash prompted passwords
            // exactly as typed so outer spaces match sign-in.
            let password = match password {
                Some(p) => p,
                None => inquire::Password::new("Password:")
                    .prompt()
                    .map_err(|e| format!("failed to read password: {}", e))?,
            };

            if !prefixd::domain::is_valid_password(&password) {
                return Err(format!(
                    "password must be {} to {} bytes",
                    prefixd::domain::MIN_PASSWORD_LEN,
                    prefixd::domain::MAX_PASSWORD_LEN
                )
                .into());
            }

            // Hash password with argon2
            let argon2 = Argon2::default();
            let password_hash = argon2
                .hash_password(password.as_bytes())
                .map_err(|e| format!("failed to hash password: {}", e))?
                .to_string();

            use prefixd::db::RepositoryTrait;

            let repo = prefixd::db::Repository::new(pool.clone());
            let operator = repo
                .create_operator(
                    &username,
                    &password_hash,
                    role,
                    None,
                    &prefixd::domain::AccessWriter::LocalCli,
                )
                .await
                .map_err(|e| match e {
                    prefixd::error::PrefixdError::Conflict { .. } => {
                        format!("operator '{}' already exists", username)
                    }
                    e => format!("failed to create operator: {}", e),
                })?;

            let role = operator.role.to_string();
            match format {
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "id": operator.operator_id.to_string(),
                            "username": operator.username,
                            "role": role
                        })
                    );
                }
                OutputFormat::Table => {
                    println!(
                        "Created operator '{}' (id: {}, role: {})",
                        operator.username, operator.operator_id, role
                    );
                }
            }
        }

        OperatorCommands::List => {
            #[derive(sqlx::FromRow, Serialize)]
            struct OperatorRow {
                id: uuid::Uuid,
                username: String,
                role: String,
                #[sqlx(try_from = "jiff_sqlx::Timestamp")]
                created_at: jiff::Timestamp,
                created_by: Option<String>,
                #[sqlx(try_from = "prefixd::time::NullableColumn")]
                last_login: Option<jiff::Timestamp>,
            }

            let operators: Vec<OperatorRow> = sqlx::query_as(
                "SELECT operator_id AS id, username, role, created_at, created_by, \
                 last_login_at AS last_login FROM operators ORDER BY created_at",
            )
            .fetch_all(&pool)
            .await
            .map_err(|e| format!("database error: {}", database_error_text(&e)))?;

            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&operators).unwrap());
                }
                OutputFormat::Table => {
                    if operators.is_empty() {
                        println!("No operators found.");
                        return Ok(());
                    }

                    println!(
                        "{:<36}  {:<20}  {:<8}  {:<20}  {:<19}  CREATED BY",
                        "ID", "USERNAME", "ROLE", "CREATED", "LAST LOGIN"
                    );
                    println!("{}", "-".repeat(123));

                    for op in &operators {
                        let created = op.created_at.strftime("%Y-%m-%d %H:%M:%S").to_string();
                        let last_login = op
                            .last_login
                            .map(|t| t.strftime("%Y-%m-%d %H:%M:%S").to_string())
                            .unwrap_or_else(|| "never".to_string());
                        println!(
                            "{:<36}  {:<20}  {:<8}  {:<20}  {:<19}  {}",
                            op.id,
                            human_text(&op.username),
                            human_text(&op.role),
                            created,
                            last_login,
                            human_text(op.created_by.as_deref().unwrap_or("Not recorded"))
                        );
                    }
                }
            }
        }
    }

    Ok(())
}

async fn cmd_tokens(cmd: TokenCommands, format: OutputFormat) -> Result<(), CliError> {
    use prefixd::db::RepositoryTrait;

    let database_url =
        std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL environment variable not set")?;
    let pool = prefixd::db::pool_options()
        .connect(&database_url)
        .await
        .map_err(|e| format!("failed to connect to database: {}", database_error_text(&e)))?;
    let repo = prefixd::db::Repository::new(pool);
    let now = jiff::Timestamp::now();
    let when = |at: Option<jiff::Timestamp>, none: &str| {
        at.map(|t| t.strftime("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_else(|| none.to_string())
    };

    match cmd {
        TokenCommands::Create {
            name,
            scope,
            source,
            pop,
            expires_in,
        } => {
            let request = prefixd::auth::token::NewToken {
                name,
                scope,
                source,
                pop,
                expires_at: expires_in
                    .map(|lifetime| {
                        now.checked_add(lifetime)
                            .map_err(|_| "--expires-in is outside the timestamp range")
                    })
                    .transpose()?,
            };
            // Database access already outranks Admin, as for `operators create`.
            let (token, secret) = prefixd::auth::token::create(
                &repo,
                request,
                "prefixdctl",
                &prefixd::domain::AccessWriter::LocalCli,
                now,
            )
            .await
            .map_err(|e| e.to_string())?;
            match format {
                OutputFormat::Json => {
                    let mut value = serde_json::to_value(&token).map_err(|e| e.to_string())?;
                    value["token"] = secret.into();
                    println!("{}", serde_json::to_string_pretty(&value).unwrap());
                }
                OutputFormat::Table => {
                    // Details on stderr; stdout carries only the secret, so
                    // `TOKEN=$(prefixdctl tokens create ...)` captures it.
                    eprintln!(
                        "Created token '{}' (scope: {}, source: {}, pop: {}, expires: {}). \
                         The token below is shown once.",
                        token.name,
                        token.scope,
                        token.source.as_deref().unwrap_or("-"),
                        token.pop.as_deref().unwrap_or("any"),
                        when(token.expires_at, "never"),
                    );
                    println!("{secret}");
                }
            }
        }
        TokenCommands::List { created_by } => {
            let tokens = repo
                .list_api_tokens(created_by.as_deref())
                .await
                .map_err(|e| e.to_string())?;
            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&tokens).unwrap());
                }
                OutputFormat::Table => {
                    if tokens.is_empty() {
                        println!("No tokens found.");
                        return Ok(());
                    }
                    println!(
                        "{:<24}  {:<8}  {:<20}  {:<8}  {:<16}  {:<19}  {:<19}  {:<19}  REVOKED",
                        "NAME",
                        "SCOPE",
                        "SOURCE",
                        "POP",
                        "CREATED BY",
                        "CREATED",
                        "LAST USED",
                        "EXPIRES"
                    );
                    for token in &tokens {
                        println!(
                            "{:<24}  {:<8}  {:<20}  {:<8}  {:<16}  {:<19}  {:<19}  {:<19}  {}",
                            token.name,
                            token.scope,
                            token.source.as_deref().unwrap_or("-"),
                            token.pop.as_deref().unwrap_or("any"),
                            token.created_by,
                            when(Some(token.created_at), "-"),
                            when(token.last_used_at, "never"),
                            when(token.expires_at, "never"),
                            when(token.revoked_at, "-"),
                        );
                    }
                }
            }
        }
        TokenCommands::Revoke { name } => {
            let token = prefixd::auth::token::revoke(&repo, &name, "prefixdctl", now)
                .await
                .map_err(|e| e.to_string())?;
            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&token).unwrap());
                }
                OutputFormat::Table => {
                    println!(
                        "Revoked token '{}' at {} by {}",
                        token.name,
                        when(token.revoked_at, "-"),
                        token.revoked_by.as_deref().unwrap_or("-"),
                    );
                }
            }
        }
        TokenCommands::Verify { token_file } => {
            let secret = match &token_file {
                Some(path) => read_token_file(path)?,
                None => read_token(std::io::stdin().lock(), "on stdin")?,
            };
            // Only the hash reaches the query; no message carries the secret.
            let hash = prefixd::auth::token::parse(secret.as_bytes())
                .ok_or("malformed token: not prefixd_ and 43 canonical base64url characters")?;
            let token = repo
                .get_api_token_by_hash(&hash)
                .await
                .map_err(|e| e.to_string())?
                .ok_or("unknown token: this database has no token with that secret")?;
            let status = if token.revoked_at.is_some() {
                "revoked"
            } else if token.is_expired(now) {
                "expired"
            } else {
                "active"
            };
            match format {
                OutputFormat::Json => {
                    let mut value = serde_json::to_value(&token).map_err(|e| e.to_string())?;
                    value["status"] = status.into();
                    println!("{}", serde_json::to_string_pretty(&value).unwrap());
                }
                OutputFormat::Table => {
                    println!(
                        "Token '{}': scope {}, source {}, pop {}, {}",
                        token.name,
                        token.scope,
                        token.source.as_deref().unwrap_or("-"),
                        token.pop.as_deref().unwrap_or("any"),
                        status,
                    );
                }
            }
            if status != "active" {
                return Err(format!("token '{}' is {status}", token.name).into());
            }
        }
    }
    Ok(())
}

async fn cmd_migrations(format: OutputFormat) -> Result<(), CliError> {
    let database_url =
        std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL environment variable not set")?;

    let pool = prefixd::db::pool_options()
        .connect(&database_url)
        .await
        .map_err(|e| format!("failed to connect to database: {}", database_error_text(&e)))?;

    #[derive(sqlx::FromRow, Serialize)]
    struct MigrationRow {
        version: i32,
        name: String,
        #[sqlx(try_from = "jiff_sqlx::Timestamp")]
        applied_at: jiff::Timestamp,
    }

    let has_table: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_name = 'schema_migrations')",
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| format!("database error: {}", database_error_text(&e)))?;

    if !has_table {
        return Err("No schema_migrations table found. Run prefixd to initialize.".into());
    }

    let rows: Vec<MigrationRow> =
        sqlx::query_as("SELECT version, name, applied_at FROM schema_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .map_err(|e| format!("database error: {}", database_error_text(&e)))?;

    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&rows).unwrap());
        }
        OutputFormat::Table => {
            if rows.is_empty() {
                println!("No migrations applied.");
                return Ok(());
            }

            println!("{:<8}  {:<30}  APPLIED AT", "VERSION", "NAME");
            println!("{}", "-".repeat(65));

            for m in &rows {
                let applied = m.applied_at.strftime("%Y-%m-%d %H:%M:%S").to_string();
                println!("{:<8}  {:<30}  {}", m.version, m.name, applied);
            }

            println!();
            println!("{} migration(s) applied", rows.len());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_reads_controller_version_and_build_and_defaults_missing_to_unknown() {
        let legacy: HealthResponse = serde_json::from_value(serde_json::json!({
            "status": "healthy", "bgp_sessions": {}, "active_mitigations": 0,
            "database": "connected", "gobgp": { "status": "connected" }
        }))
        .unwrap();
        assert_eq!(legacy.version, None);
        assert_eq!(legacy.build.to_string(), "unknown");
        let json = serde_json::to_value(&legacy).unwrap();
        assert!(json.get("version").is_none());
        assert_eq!(
            json["build"],
            serde_json::json!({"channel": "unknown", "commit": null, "dirty": null})
        );

        let current: HealthResponse = serde_json::from_value(serde_json::json!({
            "status": "healthy", "bgp_sessions": {}, "active_mitigations": 0,
            "database": "connected", "gobgp": { "status": "connected" },
            "version": "0.30.0",
            "build": {"channel": "main", "commit": "0123456789ab", "dirty": false}
        }))
        .unwrap();
        assert_eq!(current.version.as_deref(), Some("0.30.0"));
        assert_eq!(current.build.to_string(), "main 0123456789ab clean");
    }

    #[test]
    fn status_keeps_loaded_health_when_version_or_build_is_unreadable() {
        let read = |version: serde_json::Value, build: serde_json::Value| -> HealthResponse {
            serde_json::from_value(serde_json::json!({
                "status": "degraded", "bgp_sessions": {"192.0.2.1": "established"},
                "active_mitigations": 3, "database": "connected",
                "gobgp": { "status": "connected" },
                "version": version, "build": build
            }))
            .unwrap()
        };
        for (build, shown) in [
            (
                serde_json::json!({"channel": "main", "commit": "0123456789ab", "dirty": "false"}),
                "main 0123456789ab dirty unknown",
            ),
            (
                serde_json::json!({"channel": 5, "commit": "0123456789ab", "dirty": false}),
                "unknown 0123456789ab clean",
            ),
            (
                serde_json::json!({"channel": "release", "dirty": true}),
                "release unknown dirty",
            ),
            (
                serde_json::json!({"channel": "main", "commit": "refs/heads/\u{1b}[2J", "dirty": false}),
                "main unknown clean",
            ),
            // Only 12 lowercase hex digits are a short commit.
            (
                serde_json::json!({"channel": "main", "commit": "0123456789AB", "dirty": false}),
                "main unknown clean",
            ),
            (
                serde_json::json!({"channel": "main", "commit": "0123456789abcdef0123456789abcdef01234567", "dirty": false}),
                "main unknown clean",
            ),
            (
                serde_json::json!({"channel": "main", "commit": "0123456789a", "dirty": false}),
                "main unknown clean",
            ),
            (serde_json::json!("main"), "unknown"),
            (serde_json::json!(null), "unknown"),
        ] {
            let health = read(serde_json::json!("0.30.0"), build.clone());
            assert_eq!(health.status, "degraded", "{build}");
            assert_eq!(health.active_mitigations, Some(3), "{build}");
            assert_eq!(health.bgp_sessions.len(), 1, "{build}");
            assert_eq!(health.build.to_string(), shown, "{build}");
        }

        // A version is shown as sent, even when it is not plain semver.
        let rc = read(serde_json::json!("0.30.0-rc.1"), serde_json::json!(null));
        assert_eq!(rc.version.as_deref(), Some("0.30.0-rc.1"));
        let odd = read(serde_json::json!(30), serde_json::json!(null));
        assert_eq!(odd.version, None);
        assert_eq!(odd.status, "degraded");
    }

    #[test]
    fn status_reason_lines_show_degraded_reasons_and_unexported_export_reason() {
        let health: HealthResponse = serde_json::from_value(serde_json::json!({
            "status": "degraded",
            "bgp_sessions": {},
            "active_mitigations": 1,
            "database": "connected",
            "gobgp": { "status": "connected" },
            "speaker": {
                "backend": "rustbgpd",
                "capabilities": { "rule_reader": true, "peer_observer": true },
                "flowspec_exports": {
                    "historical": true,
                    "rules": 2,
                    "unexported": [{
                        "retained": true,
                        "prefix": "203.0.113.9/32",
                        "reason": "export_policy"
                    }, {
                        "retained": false,
                        "mitigation_id": "00000000-0000-0000-0000-000000000001",
                        "prefix": "203.0.113.10/32",
                        "reason": "no_established_peer",
                        "message": "No peer session is Established, so no router is sent the route."
                    }]
                }
            },
            "reasons": [
                {
                    "code": "flowspec_export_unexported",
                    "message": "An active FlowSpec rule is committed to no Established peer; see speaker.flowspec_exports.unexported."
                },
                {
                    "code": "router_session_down",
                    "message": "An enabled router session is not Established; active rules are not applied there. See router_sessions."
                }
            ]
        }))
        .unwrap();
        assert_eq!(
            status_reason_lines(&health),
            vec![
                "Reason: flowspec_export_unexported: An active FlowSpec rule is committed to no Established peer; see speaker.flowspec_exports.unexported.".to_string(),
                "  FlowSpec unexported 203.0.113.10/32: no_established_peer - No peer session is Established, so no router is sent the route.".to_string(),
                "Reason: router_session_down: An enabled router session is not Established; active rules are not applied there. See router_sessions.".to_string(),
            ]
        );
        let json = serde_json::to_value(&health).unwrap();
        assert!(
            json["speaker"].get("flowspec_exports").is_none(),
            "status JSON keeps its established shape: {json}"
        );
        assert!(
            json["speaker"].get("blackhole_exports").is_none(),
            "status JSON keeps its established shape: {json}"
        );
    }

    #[test]
    fn status_reason_lines_are_empty_when_healthy_or_dry_run() {
        let healthy: HealthResponse = serde_json::from_value(serde_json::json!({
            "status": "healthy",
            "bgp_sessions": { "192.0.2.1": "established" },
            "active_mitigations": 0,
            "database": "connected",
            "gobgp": { "status": "connected" },
            "speaker": {
                "backend": "rustbgpd",
                "capabilities": { "rule_reader": true, "peer_observer": true },
                "flowspec_exports": { "rules": 0, "unexported": [] }
            },
            "reasons": []
        }))
        .unwrap();
        assert!(status_reason_lines(&healthy).is_empty());

        // A fresh dry-run mitigation is simulated, not announced, and excluded
        // from export evidence, so status has no reason lines.
        let dry_run: HealthResponse = serde_json::from_value(serde_json::json!({
            "status": "healthy",
            "mode": "dry-run",
            "bgp_sessions": {},
            "active_mitigations": 1,
            "database": "connected",
            "gobgp": { "status": "connected" },
            "speaker": {
                "backend": "rustbgpd",
                "capabilities": { "rule_reader": true, "peer_observer": true },
                "flowspec_exports": { "rules": 0, "unexported": [] }
            },
            "reasons": []
        }))
        .unwrap();
        assert!(status_reason_lines(&dry_run).is_empty());
    }

    #[test]
    fn status_reason_lines_cap_unexported_rules() {
        let unexported: Vec<_> = (0..40)
            .map(|index| {
                serde_json::json!({
                    "retained": false,
                    "prefix": format!("203.0.113.{index}/32"),
                    "reason": "no_established_peer",
                    "message": "No peer session is Established."
                })
            })
            .collect();
        let health: HealthResponse = serde_json::from_value(serde_json::json!({
            "status": "degraded",
            "bgp_sessions": {},
            "active_mitigations": 40,
            "database": "connected",
            "gobgp": { "status": "connected" },
            "speaker": {
                "backend": "rustbgpd",
                "capabilities": { "rule_reader": true, "peer_observer": true },
                "flowspec_exports": { "rules": 40, "unexported": unexported }
            },
            "reasons": [{
                "code": "flowspec_export_unexported",
                "message": "An active FlowSpec rule is committed to no Established peer."
            }]
        }))
        .unwrap();
        let lines = status_reason_lines(&health);
        // One reason, 32 rule lines and the remainder.
        assert_eq!(lines.len(), 34, "{lines:#?}");
        assert_eq!(
            lines[32],
            "  FlowSpec unexported 203.0.113.31/32: no_established_peer - No peer session is Established."
        );
        assert_eq!(lines[33], "  and 8 more");
    }

    #[test]
    fn status_reads_a_malformed_export_summary_as_absent() {
        for exports in [
            serde_json::json!(null),
            serde_json::json!("unreadable"),
            serde_json::json!({ "unexported": "unreadable" }),
            serde_json::json!({ "unexported": [{ "prefix": 5 }] }),
        ] {
            let health: HealthResponse = serde_json::from_value(serde_json::json!({
                "status": "degraded",
                "bgp_sessions": {},
                "active_mitigations": 1,
                "database": "connected",
                "gobgp": { "status": "connected" },
                "speaker": {
                    "backend": "rustbgpd",
                    "capabilities": { "rule_reader": true, "peer_observer": true },
                    "flowspec_exports": exports,
                    "blackhole_exports": exports
                },
                "reasons": [
                    { "code": "flowspec_export_unexported", "message": "FlowSpec." },
                    { "code": "blackhole_export_unexported", "message": "Blackhole." }
                ]
            }))
            .unwrap_or_else(|error| panic!("{exports}: {error}"));
            assert_eq!(
                status_reason_lines(&health),
                vec![
                    "Reason: flowspec_export_unexported: FlowSpec.".to_string(),
                    "Reason: blackhole_export_unexported: Blackhole.".to_string(),
                ],
                "{exports}"
            );
        }
    }

    #[test]
    fn status_reason_lines_escape_health_and_export_text() {
        let health: HealthResponse = serde_json::from_value(serde_json::json!({
            "status": "degraded",
            "bgp_sessions": {},
            "active_mitigations": 1,
            "database": "connected",
            "gobgp": { "status": "connected" },
            "speaker": {
                "backend": "rustbgpd",
                "capabilities": { "rule_reader": true, "peer_observer": true },
                "flowspec_exports": {
                    "unexported": [{
                        "retained": false,
                        "prefix": "203.0.113.10/32\nspoof",
                        "reason": "no_established_peer",
                        "message": "x\u{1b}[31my"
                    }]
                }
            },
            "reasons": [
                {
                    "code": "flowspec_export_unexported",
                    "message": "bad\u{1b}[2J\nline"
                },
                {
                    "code": "schema_mismatch",
                    "message": "a\u{202e}b"
                }
            ]
        }))
        .unwrap();
        let lines = status_reason_lines(&health);
        let joined = lines.join("\n");
        assert_eq!(lines.len(), 3);
        assert!(joined.contains("\\u{1b}[2J\\nline"), "{joined}");
        assert!(joined.contains("a\\u{202e}b"), "{joined}");
        assert!(
            joined.contains("203.0.113.10/32\\nspoof: no_established_peer - x\\u{1b}[31my"),
            "{joined}"
        );
        assert!(!joined.contains('\u{1b}'), "{joined}");
        assert!(!joined.contains('\u{202e}'), "{joined}");
    }

    #[test]
    fn local_version_output_is_marked_local_in_table_and_json() {
        let version = LocalVersion::current();
        assert!(version.local);
        assert_eq!(version.binary, "prefixdctl");
        assert_eq!(version.version, env!("CARGO_PKG_VERSION"));
        let head = format!("prefixdctl {} (local binary)\n", version.version);
        let table = local_version_table(&version);
        assert!(table.starts_with(&head), "{table}");
        assert!(table.contains("Local build: "), "{table}");
        let json = serde_json::to_value(&version).unwrap();
        assert_eq!(json["local"], true);
        assert_eq!(json["binary"], "prefixdctl");
        assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
        assert!(json["build"].is_object());
    }

    #[test]
    fn status_router_sessions_reports_down_peers_beyond_the_cap() {
        let down = (0..32)
            .map(|index| RouterDownPeer {
                peer: format!("192.0.2.{}", index + 1),
                state: "active".into(),
                description: None,
            })
            .collect();
        let lines = router_session_lines(&RouterSessionsHealth {
            status: "observed".into(),
            configured: Some(40),
            disabled: Some(0),
            established: Some(0),
            admin_state: None,
            down,
        });
        assert_eq!(lines[0], "  Router sessions: 0/40 established (0 disabled)");
        assert_eq!(lines[1], "  No router session established");
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.starts_with("  ○ Router "))
                .count(),
            32
        );
        assert_eq!(lines.last().unwrap(), "  and 8 more");
    }

    #[test]
    fn status_no_peers_points_to_the_router_guide() {
        let lines = router_session_lines(&RouterSessionsHealth {
            status: "no_peers".into(),
            configured: Some(0),
            disabled: Some(0),
            established: Some(0),
            admin_state: None,
            down: Vec::new(),
        });
        assert_eq!(
            lines,
            vec![format!(
                "  No BGP peers configured. To connect a router, see {ROUTER_GUIDE}"
            )]
        );
    }

    #[test]
    fn router_session_admin_state_distinguishes_omitted_empty_and_observed() {
        let health = |router_sessions: serde_json::Value| -> HealthResponse {
            serde_json::from_value(serde_json::json!({
                "status": "healthy", "bgp_sessions": {}, "active_mitigations": 0,
                "database": "connected", "gobgp": { "status": "connected" },
                "router_sessions": router_sessions
            }))
            .unwrap()
        };
        let omitted = health(serde_json::json!({
            "status": "observed", "configured": 0, "disabled": 0,
            "established": 0, "down": []
        }));
        let sessions = omitted.router_sessions.as_ref().unwrap();
        assert!(sessions.admin_state.is_none());
        let encoded = serde_json::to_value(sessions).unwrap();
        assert!(encoded.get("admin_state").is_none());

        let empty = health(serde_json::json!({
            "status": "no_peers", "configured": 0, "disabled": 0,
            "established": 0, "admin_state": {}, "down": []
        }));
        assert_eq!(
            empty.router_sessions.as_ref().unwrap().admin_state,
            Some(std::collections::HashMap::new())
        );
        assert_eq!(
            serde_json::to_value(empty.router_sessions.unwrap()).unwrap()["admin_state"],
            serde_json::json!({})
        );

        let observed = health(serde_json::json!({
            "status": "observed", "configured": 1, "disabled": 1,
            "established": 0, "admin_state": {"192.0.2.1": "operator_disabled"},
            "down": []
        }));
        assert_eq!(
            observed
                .router_sessions
                .as_ref()
                .unwrap()
                .admin_state
                .as_ref()
                .unwrap()["192.0.2.1"],
            "operator_disabled"
        );
    }

    #[test]
    fn provider_lines_use_the_exact_words() {
        let text =
            |upstreams: serde_json::Value| upstream_lines(upstreams.as_array().unwrap()).join("\n");
        assert_eq!(
            text(serde_json::json!([
                {"name": "a", "selected": true, "state": "sent_to_edge_router", "warning": "Drop not confirmed."},
                {"name": "b", "selected": true, "state": "waiting_for_session"},
                {"name": "c", "selected": true, "state": "unknown", "warning": "Not checked yet."},
                {"name": "d", "selected": false, "state": "not_selected", "warning": "The attack can still fill this link."},
                {"name": "e", "selected": true, "state": "later\u{1b}"},
            ])),
            "Providers:      a: sent to edge router. Drop not confirmed.
                b: waiting for session
                c: unknown. Not checked yet.
                d: not selected. The attack can still fill this link.
                e: later\\u{1b}
                This address can be offline for its users too. Less traffic in your detector does not prove that the attack has ended."
        );
        // A simulation or an ended rule says nothing about delivery.
        assert_eq!(
            text(serde_json::json!([
                {"name": "a", "selected": true, "warning": "withdrawn here."},
                {"name": "b", "selected": false},
            ])),
            "Providers:      a: selected. withdrawn here.\n                b: not selected"
        );
        assert!(upstream_lines(&[]).is_empty());
    }

    fn mitigation_with_export(export: Option<serde_json::Value>) -> MitigationResponse {
        let mut row = serde_json::json!({
            "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
            "status": "active", "customer_id": null, "victim_ip": "203.0.113.10",
            "dst_prefix": "203.0.113.10/32", "vector": "udp_flood",
            "action_type": "discard", "rate_bps": null, "origin_mode": "enforced",
            "created_at": "2026-01-18T10:30:00Z", "expires_at": "2026-01-18T11:30:00Z",
            "scope_hash": "scope"
        });
        if let Some(evidence) = export {
            row["export_evidence"] = evidence;
        }
        serde_json::from_value(row).unwrap()
    }

    fn export_text(export: Option<serde_json::Value>) -> String {
        mitigation_with_export(export)
            .export_evidence_lines()
            .join("\n")
    }

    fn observed_evidence() -> serde_json::Value {
        serde_json::json!({
            "status": "observed", "historical": false,
            "observed_at": "2026-10-20T12:00:00Z",
            "peers": [
                {"peer_address": "192.0.2.10", "disposition": "committed", "reason": "",
                 "explain_code": "", "detail": "", "advertised_path_id": 0},
                {"peer_address": "192.0.2.11", "disposition": "withheld",
                 "reason": "export_policy", "explain_code": "policy_denied",
                 "detail": "export policy denied this route", "advertised_path_id": 0},
                {"peer_address": "2001:db8::12", "disposition": "pending",
                 "reason": "not_yet_committed", "explain_code": "",
                 "detail": "", "advertised_path_id": 0}
            ],
            "not_established_peers": [{"peer_address": "192.0.2.13", "state": "active"}],
            "counts": {"committed": 1, "withheld": 1, "pending": 1},
            "warning": null, "error": null
        })
    }

    #[test]
    fn export_evidence_words_observed_peers_and_distinct_states() {
        let observed = export_text(Some(observed_evidence()));
        assert!(
            observed.contains(
                "Export:         the rule is in the outgoing table (Adj-RIB-Out) of 1 of 3 Established peers, read at 2026-10-20T12:00:00Z"
            ),
            "{observed}"
        );
        assert!(
            observed.contains(
                "  Peer 192.0.2.11: withheld, reason export_policy, explain code policy_denied: export policy denied this route"
            ),
            "{observed}"
        );
        assert!(
            observed.contains("  Peer 2001:db8::12: pending, reason not_yet_committed"),
            "{observed}"
        );
        assert!(
            observed.contains("  Peer 192.0.2.13: not Established (active); sent nothing"),
            "{observed}"
        );
        assert!(!observed.contains("192.0.2.10"), "{observed}");
        assert!(!observed.to_lowercase().contains("install"), "{observed}");
        assert!(!observed.to_lowercase().contains("enforc"), "{observed}");

        let warning = export_text(Some(serde_json::json!({
            "status": "observed", "historical": false,
            "observed_at": "2026-10-20T12:00:00Z",
            "peers": [{"peer_address": "192.0.2.11", "disposition": "withheld",
                       "reason": "export_policy", "explain_code": "", "detail": ""}],
            "not_established_peers": [], "counts": {"committed": 0, "withheld": 1, "pending": 0},
            "warning": {"reason": "export_policy", "message": "Export policy denies it."},
            "error": null
        })));
        assert!(
            warning.contains(
                "  No Established peer has the rule in its outgoing table (Adj-RIB-Out): Export policy denies it. (export_policy)"
            ),
            "{warning}"
        );

        let no_local_route = export_text(Some(serde_json::json!({
            "status": "no_local_route", "historical": false,
            "observed_at": "2026-10-20T12:00:00Z", "peers": [],
            "not_established_peers": [], "counts": {"committed": 0, "withheld": 0, "pending": 0},
            "warning": null, "error": null
        })));
        assert!(
            no_local_route.contains(
                "Export:         the speaker holds no local route for this rule, read at 2026-10-20T12:00:00Z; reconciliation re-adds it"
            ),
            "{no_local_route}"
        );

        let error = export_text(Some(serde_json::json!({
            "status": "error", "historical": false, "observed_at": "2026-10-20T12:00:00Z",
            "peers": [], "not_established_peers": null,
            "counts": {"committed": 0, "withheld": 0, "pending": 0},
            "warning": null, "error": "RPC failed: Unavailable"
        })));
        assert!(
            error.contains(
                "Export:         export is unknown; the last export read failed: RPC failed: Unavailable; this is not an empty peer list; last complete read at 2026-10-20T12:00:00Z"
            ),
            "{error}"
        );

        let not_observed = export_text(Some(serde_json::json!({
            "status": "not_observed", "historical": false, "observed_at": null,
            "peers": [], "not_established_peers": null,
            "counts": {"committed": 0, "withheld": 0, "pending": 0},
            "warning": null, "error": null
        })));
        assert!(
            not_observed.contains(
                "Export:         no reconciliation pass has read export evidence yet; the next pass reads per-peer export"
            ),
            "{not_observed}"
        );

        let historical = export_text(Some(serde_json::json!({
            "status": "observed", "historical": true,
            "observed_at": "2026-10-20T12:00:00Z",
            "peers": observed_evidence()["peers"].clone(),
            "not_established_peers": [{"peer_address": "192.0.2.13", "state": "active"}],
            "counts": {"committed": 1, "withheld": 1, "pending": 1},
            "warning": null, "error": null
        })));
        assert!(
            historical.contains(
                "Export:         historical export evidence read at 2026-10-20T12:00:00Z; current export is unknown until a fresh complete read"
            ),
            "{historical}"
        );
        assert!(
            historical.contains(
                "  At that read, the rule was in the outgoing table (Adj-RIB-Out) of 1 of 3 Established peers"
            ),
            "{historical}"
        );
        assert!(
            historical.contains("  At that read, peer 192.0.2.11: withheld, reason export_policy"),
            "{historical}"
        );
        assert!(
            historical.contains(
                "  At that read, peer 192.0.2.13: not Established (active); sent nothing"
            ),
            "{historical}"
        );
        assert!(!historical.contains("At that read, Peer"), "{historical}");

        let unsupported = export_text(Some(serde_json::json!({
            "status": "unsupported", "historical": false, "observed_at": null,
            "peers": [], "not_established_peers": null,
            "counts": {"committed": 0, "withheld": 0, "pending": 0},
            "warning": null, "error": null
        })));
        assert!(
            unsupported.contains(
                "Export:         this speaker does not report per-peer export (rustbgpd does; GoBGP does not)"
            ),
            "{unsupported}"
        );

        for text in [&not_observed, &historical, &unsupported] {
            assert!(!text.to_lowercase().contains("not exported"), "{text}");
            assert!(!text.contains("No Established peer has"), "{text}");
        }
        assert_ne!(not_observed, historical);
        assert_ne!(not_observed, unsupported);
        assert_ne!(historical, unsupported);
    }

    #[test]
    fn export_evidence_failed_refresh_counts_rows_and_omits_newer_sessions() {
        let peers = serde_json::json!([
            {"peer_address": "192.0.2.10", "disposition": "committed", "reason": "",
             "explain_code": "", "detail": "", "advertised_path_id": 0},
            {"peer_address": "192.0.2.14", "disposition": "committed", "reason": "",
             "explain_code": "", "detail": "", "advertised_path_id": 0},
            {"peer_address": "192.0.2.12", "disposition": "withheld",
             "reason": "export_policy", "explain_code": "policy_denied",
             "detail": "export policy denied this route", "advertised_path_id": 0}
        ]);
        let evidence = serde_json::json!({
            "status": "error", "historical": false,
            "observed_at": "2026-10-20T12:00:00Z",
            "peers": peers,
            "not_established_peers": [{"peer_address": "192.0.2.13", "state": "active"}],
            "counts": {"committed": 0, "withheld": 0, "pending": 0},
            "warning": null, "error": "speaker unavailable"
        });
        let failed = export_text(Some(evidence.clone()));
        assert!(
            failed.contains(
                "Export:         export is unknown; the last export read failed: speaker unavailable; this is not an empty peer list\n"
            ),
            "{failed}"
        );
        assert!(
            failed.contains(
                "  At the last complete read, 2026-10-20T12:00:00Z, the rule was in the outgoing table (Adj-RIB-Out) of 2 of 3 Established peers\n"
            ),
            "{failed}"
        );
        assert!(
            failed.contains(
                "  At the last complete read, peer 192.0.2.12: withheld, reason export_policy"
            ),
            "{failed}"
        );
        assert!(!failed.contains("read at 2026-10-20T12:00:00Z"), "{failed}");
        assert!(!failed.contains("sent nothing"), "{failed}");
        assert!(!failed.contains("192.0.2.13"), "{failed}");

        let historical = export_text(Some(serde_json::json!({
            "status": "error", "historical": true,
            "observed_at": "2026-10-19T11:00:00Z",
            "peers": evidence["peers"].clone(),
            "not_established_peers": null,
            "counts": {"committed": 0, "withheld": 0, "pending": 0},
            "warning": null, "error": "speaker unavailable"
        })));
        assert!(
            historical.contains(
                "  The last export read failed: speaker unavailable; export is unknown, not empty\n"
            ),
            "{historical}"
        );
        assert!(
            historical.contains(
                "  At the last complete read, 2026-10-19T11:00:00Z, the rule was in the outgoing table (Adj-RIB-Out) of 2 of 3 Established peers\n"
            ),
            "{historical}"
        );
        assert!(
            historical.contains("  At that read, peer 192.0.2.12: withheld, reason export_policy"),
            "{historical}"
        );
    }

    #[test]
    fn export_evidence_keeps_unknown_values_and_escapes_terminal_text() {
        let unknown = export_text(Some(serde_json::json!({
            "status": "future_status", "historical": false, "observed_at": null,
            "peers": [], "not_established_peers": null,
            "counts": {"committed": 0, "withheld": 0, "pending": 0},
            "warning": null, "error": null
        })));
        assert!(
            unknown
                .contains("Export:         unrecognized export evidence status \"future_status\""),
            "{unknown}"
        );
        assert!(
            !unknown.to_lowercase().contains("not exported"),
            "{unknown}"
        );

        let unknown_disposition = export_text(Some(serde_json::json!({
            "status": "observed", "historical": false,
            "observed_at": "2026-10-20T12:00:00Z",
            "peers": [{"peer_address": "192.0.2.9", "disposition": "future_disposition",
                       "reason": "future_reason", "explain_code": "", "detail": ""}],
            "not_established_peers": [], "counts": {"committed": 0, "withheld": 0, "pending": 0},
            "warning": null, "error": null
        })));
        assert!(
            unknown_disposition
                .contains("  Peer 192.0.2.9: future_disposition, reason future_reason"),
            "{unknown_disposition}"
        );

        let escaped = mitigation_with_export(Some(serde_json::json!({
            "status": "observed", "historical": false,
            "observed_at": "2026-10-20T12:00:00Z",
            "peers": [{
                "peer_address": "192.0.2.1\u{202e}",
                "disposition": "withheld",
                "reason": "bad\u{1b}[31m",
                "explain_code": "code\u{202e}",
                "detail": "line\nnext"
            }],
            "not_established_peers": [{"peer_address": "192.0.2.2\u{1b}", "state": "idle\nnow"}],
            "counts": {"committed": 0, "withheld": 1, "pending": 0},
            "warning": {"reason": "w\u{1b}", "message": "m\u{202e}"},
            "error": null
        })))
        .export_evidence_lines();
        let joined = escaped.join("\n");
        assert!(joined.contains("192.0.2.1\\u{202e}"), "{joined}");
        assert!(joined.contains("bad\\u{1b}[31m"), "{joined}");
        assert!(joined.contains("line\\nnext"), "{joined}");
        assert!(joined.contains("192.0.2.2\\u{1b}"), "{joined}");
        assert!(joined.contains("idle\\nnow"), "{joined}");
        assert!(!joined.contains('\u{1b}'), "{joined}");
        assert!(!joined.contains('\u{202e}'), "{joined}");
        assert!(escaped.iter().all(|line| !line.contains('\n')), "{joined}");

        let unreadable = export_text(Some(serde_json::json!({"status": 5})));
        assert!(
            unreadable.contains("Export:         unrecognized export evidence"),
            "{unreadable}"
        );
    }

    #[test]
    fn export_evidence_json_keeps_absent_null_and_unknown_values() {
        let absent = mitigation_with_export(None);
        assert!(
            serde_json::to_value(&absent)
                .unwrap()
                .get("export_evidence")
                .is_none()
        );
        let text = absent.export_evidence_lines().join("\n");
        assert!(
            text.contains(
                "Export:         unavailable (this controller did not report export evidence)"
            ),
            "{text}"
        );

        let null = mitigation_with_export(Some(serde_json::Value::Null));
        let encoded = serde_json::to_value(&null).unwrap();
        assert!(encoded.get("export_evidence").is_some());
        assert!(encoded["export_evidence"].is_null());
        assert_eq!(
            null.export_evidence_lines().join("\n"),
            "Export:         unavailable (the controller sent no export evidence)"
        );

        let evidence = serde_json::json!({
            "status": "future_status", "historical": false, "observed_at": null,
            "peers": [{"peer_address": "192.0.2.9", "disposition": "future_disposition",
                       "reason": "future_reason", "extra": {"future": true}}],
            "counts": {"committed": 0, "withheld": 0, "pending": 0, "future": 7},
            "warning": null, "error": null, "future_field": [1, {"x": 2}]
        });
        let present = mitigation_with_export(Some(evidence.clone()));
        let encoded = serde_json::to_value(&present).unwrap();
        assert_eq!(encoded["export_evidence"], evidence);

        let dry_run = serde_json::from_value::<MitigationResponse>(serde_json::json!({
            "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
            "status": "active", "customer_id": null, "victim_ip": "203.0.113.10",
            "dst_prefix": "203.0.113.10/32", "vector": "udp_flood",
            "action_type": "discard", "rate_bps": null, "origin_mode": "dry-run",
            "created_at": "2026-01-18T10:30:00Z", "expires_at": "2026-01-18T11:30:00Z",
            "scope_hash": "scope"
        }))
        .unwrap();
        assert!(dry_run.export_evidence_lines().is_empty());
    }

    #[test]
    fn live_intent_note_claims_intent_never_delivery() {
        assert_eq!(
            live_intent_note("active", Some("enforced")),
            Some(INTENT_NOTE)
        );
        assert_eq!(
            live_intent_note("escalated", Some("enforced")),
            Some(INTENT_NOTE)
        );
        assert_eq!(
            live_intent_note("active", Some("dry-run")),
            Some(DRY_RUN_NOTE)
        );
        assert_eq!(live_intent_note("active", None), None);
        assert_eq!(live_intent_note("withdrawn", Some("enforced")), None);
        assert_eq!(live_intent_note("expired", Some("dry-run")), None);
        assert!(!INTENT_NOTE.contains("sent to"));
    }

    #[test]
    fn human_output_escapes_controls_and_keeps_unicode() {
        let escaped = human_text("café\u{1b}[31m\nnext \"quoted\"");
        assert!(!escaped.contains('\u{1b}'));
        assert!(!escaped.contains('\n'));
        assert!(escaped.contains("café"));
        assert!(escaped.contains("\\u{1b}[31m"));
        assert!(escaped.contains("\\nnext"));
        assert!(escaped.contains("\"quoted\""));

        // Bidi isolates, zero-width characters and the byte order mark are
        // escaped; combining marks stay raw.
        assert_eq!(
            human_text("a\u{2066}b\u{2069}c\u{feff}d\u{202e}e\u{200b}f"),
            "a\\u{2066}b\\u{2069}c\\u{feff}d\\u{202e}e\\u{200b}f"
        );
        assert_eq!(human_text("e\u{301}"), "e\u{301}");
        // Joiners that Persian, Indic and emoji text need stay raw.
        assert_eq!(human_text("a\u{200c}b\u{200d}c"), "a\u{200c}b\u{200d}c");
    }

    #[test]
    fn expires_in_parses_units_and_refuses_everything_else() {
        assert_eq!(
            parse_expires_in("90d"),
            Ok(jiff::SignedDuration::from_hours(24 * 90))
        );
        assert_eq!(
            parse_expires_in("12h"),
            Ok(jiff::SignedDuration::from_hours(12))
        );
        assert_eq!(
            parse_expires_in("30m"),
            Ok(jiff::SignedDuration::from_mins(30))
        );
        assert_eq!(
            parse_expires_in("45s"),
            Ok(jiff::SignedDuration::from_secs(45))
        );
        // A multibyte last character is an error, not a panic.
        for invalid in [
            "",
            "d",
            "5",
            "0d",
            "-1d",
            "5µ",
            "5日",
            "µ",
            "1.5h",
            "99999999999999999d",
            // Parses as a duration but overflows a timestamp once added.
            "100000000000000s",
            "36526d",
        ] {
            assert!(parse_expires_in(invalid).is_err(), "{invalid:?}");
        }
        // The cap itself is accepted and adds without overflow.
        let cap = parse_expires_in("36525d").unwrap();
        assert!(jiff::Timestamp::now().checked_add(cap).is_ok());
    }

    fn diversion_cli_fixture(family: &str) -> (serde_json::Value, serde_json::Value) {
        let (prefix, target) = if family == "ipv4" {
            ("203.0.113.10/32", "192.0.2.99")
        } else {
            ("2001:db8:1::10/128", "2001:db8::99")
        };
        let request = serde_json::json!({"scope":"TRANSIT","diversion":{
            "profile":"a","scope":{"dst_prefix":prefix,"protocol":6,"dst_ports":[443]},
            "ttl_seconds":60,"reason":"confirmed attack"
        }});
        let candidate: prefixd::scrubber::Diversion = serde_json::from_value(serde_json::json!({
            "id":"7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
            "controller_incarnation":"7f72a903-63d1-4a4a-a5db-0517e0a7df1e",
            "controller_epoch":1,"pop":"p","customer_id":"c",
            "profile":{"id":"a","revision":"r1","scope":"TRANSIT","router_peers":[],
                "policy_binding":"vpn","qualification_receipt":"pilot","destinations":[prefix]},
            "rule":{"nlri":{"dst_prefix":prefix,"protocol":6,"dst_ports":[443],
                "scope":{"family":family,"rd":"64500:40"}},
                "target":target,"route_targets":["64500:777"],"owner":"prefixd.scrub.cli","revision":7},
            "created_at":"2026-11-08T00:00:00Z","expires_at":"2026-11-08T00:01:00Z",
            "actor":"operator","reason":"confirmed attack","dry_run":true,"status":"pending",
            "withdrawal_reason":null,"windows":[],"generation":null,"last_error":null
        })).unwrap();
        let confirmation = prefixd::scrubber::ScrubberController::confirmation(&candidate).unwrap();
        (
            request,
            serde_json::json!({"candidate":candidate,"confirmation":confirmation}),
        )
    }

    #[test]
    fn vrf_diversion_confirmation_keeps_action_target_for_both_families() {
        for family in ["ipv4", "ipv6"] {
            let (body, mut preview) = diversion_cli_fixture(family);
            let request = vpn_diversion_request(&body).unwrap().unwrap();
            let mut candidate: prefixd::scrubber::Diversion =
                serde_json::from_value(preview["candidate"].clone()).unwrap();
            candidate.rule.target = None;
            candidate.rule.redirect_route_target = Some("64500:888".into());
            candidate.profile.redirect_route_target = Some("64500:888".into());
            preview["confirmation"] =
                prefixd::scrubber::ScrubberController::confirmation(&candidate)
                    .unwrap()
                    .into();
            preview["candidate"] = serde_json::to_value(candidate).unwrap();
            assert!(
                require_vpn_diversion_preview(&request, &preview)
                    .unwrap()
                    .contains("VRF RT 64500:888")
            );
            preview["candidate"]["rule"]["redirect_route_target"] = "64500:889".into();
            assert!(
                require_vpn_diversion_preview(&request, &preview).is_err(),
                "changed VRF target requires new confirmation"
            );
        }
    }

    #[test]
    fn diversion_envelopes_and_scope_acknowledgements_fail_closed() {
        for family in ["ipv4", "ipv6"] {
            let (body, preview) = diversion_cli_fixture(family);
            let request = vpn_diversion_request(&body).unwrap().unwrap();
            assert_eq!(
                require_vpn_diversion_preview(&request, &preview).unwrap(),
                preview["confirmation"].as_str().unwrap()
            );
            assert!(vpn_diversion_request(&body["diversion"]).unwrap().is_none());
            for pointer in [
                "/candidate/rule/nlri/scope",
                "/candidate/rule/route_targets",
                "/candidate/profile/scope",
                "/confirmation",
            ] {
                let mut missing = preview.clone();
                *missing.pointer_mut(pointer).unwrap() = serde_json::Value::Null;
                assert!(
                    require_vpn_diversion_preview(&request, &missing).is_err(),
                    "{pointer}"
                );
            }
            for (pointer, value) in [
                (
                    "/candidate/rule/nlri/scope/rd",
                    serde_json::json!("64500:41"),
                ),
                (
                    "/candidate/rule/nlri/scope/family",
                    serde_json::json!(if family == "ipv4" { "ipv6" } else { "ipv4" }),
                ),
                (
                    "/candidate/rule/route_targets",
                    serde_json::json!(["64500:778"]),
                ),
                ("/candidate/profile/scope", serde_json::json!("OTHER")),
                ("/candidate/rule/nlri/protocol", serde_json::json!(17)),
            ] {
                let mut changed = preview.clone();
                *changed.pointer_mut(pointer).unwrap() = value;
                assert!(
                    require_vpn_diversion_preview(&request, &changed).is_err(),
                    "{pointer}"
                );
            }
            for malformed in [
                serde_json::json!({"scope":"global","diversion":body["diversion"]}),
                serde_json::json!({"scope":"bad scope","diversion":body["diversion"]}),
                serde_json::json!({"diversion":body["diversion"]}),
                serde_json::json!({"scope":"TRANSIT"}),
                serde_json::json!({"scope":"TRANSIT","diversion":body["diversion"],"confirmation":"wrong level"}),
                serde_json::json!({"profile":"a","scope":preview["candidate"]["rule"]["nlri"],"ttl_seconds":60,"reason":"test"}),
            ] {
                assert!(vpn_diversion_request(&malformed).is_err(), "{malformed}");
            }
        }
    }

    #[tokio::test]
    async fn diversion_cli_uses_scoped_preview_and_nested_confirmation_without_changing_global_files()
     {
        use std::sync::{Arc, Mutex};
        for family in ["ipv4", "ipv6", "global"] {
            let (mut body, preview) =
                diversion_cli_fixture(if family == "global" { "ipv4" } else { family });
            if family == "global" {
                body = body["diversion"].clone();
            }
            let confirmation = preview["confirmation"].as_str().unwrap().to_string();
            let received = Arc::new(Mutex::new(Vec::new()));
            let requests = received.clone();
            let app = axum::Router::new().fallback(
                move |uri: axum::http::Uri, axum::Json(body): axum::Json<serde_json::Value>| {
                    let requests = requests.clone();
                    let preview = preview.clone();
                    async move {
                        requests
                            .lock()
                            .unwrap()
                            .push((uri.path().to_string(), body));
                        axum::Json(if uri.path().ends_with("/preview") {
                            preview
                        } else {
                            serde_json::json!({"created":true})
                        })
                    }
                },
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client =
                Client::new(format!("http://{}", listener.local_addr().unwrap()), None).unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let result = submit_diversion(&client, body, Some(&confirmation)).await;
            server.abort();
            let _ = server.await;
            assert_eq!(result.unwrap()["created"], true);
            let requests = received.lock().unwrap();
            if family == "global" {
                assert_eq!(requests.len(), 1);
                assert_eq!(requests[0].0, "/v1/diversions");
                assert_eq!(requests[0].1["confirmation"], confirmation);
            } else {
                assert_eq!(
                    requests
                        .iter()
                        .map(|(path, _)| path.as_str())
                        .collect::<Vec<_>>(),
                    ["/v1/vpn/diversions/preview", "/v1/vpn/diversions"]
                );
                assert_eq!(requests[1].1["diversion"]["confirmation"], confirmation);
                assert!(requests[1].1.get("confirmation").is_none());
            }
        }
    }

    #[tokio::test]
    async fn diversion_cli_refuses_missing_acknowledgements_changed_confirmation_and_http_errors() {
        use std::sync::{Arc, Mutex};
        for failure in ["missing_ack", "changed_confirmation", "http_error"] {
            let (body, mut preview) = diversion_cli_fixture("ipv4");
            let mut confirmation = preview["confirmation"].as_str().unwrap().to_string();
            if failure == "missing_ack" {
                preview["candidate"] = serde_json::json!({});
            }
            if failure == "changed_confirmation" {
                confirmation.push_str(" stale");
            }
            let received = Arc::new(Mutex::new(Vec::new()));
            let requests = received.clone();
            let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
                let requests = requests.clone();
                let preview = preview.clone();
                async move {
                    requests.lock().unwrap().push(uri.path().to_string());
                    let status = if failure == "http_error" {
                        axum::http::StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        axum::http::StatusCode::OK
                    };
                    (status, axum::Json(preview))
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client =
                Client::new(format!("http://{}", listener.local_addr().unwrap()), None).unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let result = submit_diversion(&client, body, Some(&confirmation)).await;
            server.abort();
            let _ = server.await;
            assert!(result.is_err(), "{failure}");
            assert_eq!(*received.lock().unwrap(), ["/v1/vpn/diversions/preview"]);
        }
    }

    #[tokio::test]
    async fn diversion_cli_transport_failure_never_retries_through_global() {
        use tokio::io::AsyncReadExt;
        let (body, preview) = diversion_cli_fixture("ipv6");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client =
            Client::new(format!("http://{}", listener.local_addr().unwrap()), None).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            let read = stream.read(&mut bytes).await.unwrap();
            String::from_utf8_lossy(&bytes[..read]).to_string()
        });
        let result = submit_diversion(&client, body, preview["confirmation"].as_str()).await;
        let request = server.await.unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.code(), 3, "{error}");
        assert!(error.to_string().contains("request failed"));
        assert!(request.starts_with("POST /v1/vpn/diversions/preview "));
    }

    fn manual_args(extra: &[&str]) -> ManualMitigationArgs {
        let cli = Cli::try_parse_from(
            ["prefixdctl", "mitigations", "preview"]
                .into_iter()
                .chain(extra.iter().copied()),
        )
        .unwrap();
        match cli.command {
            Commands::Mitigations(MitigationCommands::Preview { rule }) => rule,
            _ => unreachable!(),
        }
    }

    fn vpn_preview(family: &str) -> serde_json::Value {
        serde_json::json!({
            "outcome": "admissible",
            "candidate": {
                "vpn_scope": {"name": "TRANSIT", "identity": {"family": family, "rd": "64500:40"}, "route_targets": ["64500:777"]},
                "destination": "any",
                "scope": {"src_prefix": if family == "ipv4" {"198.51.100.0/24"} else {"2001:db8:2::/64"}},
            }
        })
    }

    #[test]
    fn manual_cli_scoped_request_shapes_and_source_only_constraints() {
        let normal = manual_args(&["192.0.2.1", "--ttl-seconds", "60", "--reason", "test"]);
        let (path, body) = normal.request(false).unwrap();
        assert_eq!(path, "/v1/mitigations");
        assert_eq!(body["victim_ip"], "192.0.2.1");
        assert!(body.get("scope").is_none());
        let scoped = manual_args(&[
            "192.0.2.1",
            "--scope",
            "TRANSIT",
            "--ttl-seconds",
            "60",
            "--reason",
            "test",
        ]);
        let (path, body) = scoped.request(false).unwrap();
        assert_eq!(path, "/v1/vpn/mitigations");
        assert_eq!(body["scope"], "TRANSIT");
        assert_eq!(body["rule"]["victim_ip"], "192.0.2.1");
        for source in ["198.51.100.0/24", "2001:db8:2::/64"] {
            let rule = manual_args(&[
                "--source-only",
                "--scope",
                "TRANSIT",
                "--src-prefix",
                source,
                "--ttl-seconds",
                "30",
                "--reason",
                "test",
            ]);
            let (path, body) = rule.request(true).unwrap();
            assert_eq!(path, "/v1/vpn/source-rules");
            assert_eq!(body["src_prefix"], source);
            assert_eq!(body["confirm_destination_any"], true);
            assert!(body.get("victim_ip").is_none());
            assert!(body.get("dst_prefix").is_none());
        }
        for invalid in [
            vec![
                "--source-only",
                "--scope",
                "TRANSIT",
                "--ttl-seconds",
                "30",
                "--reason",
                "test",
            ],
            vec![
                "--source-only",
                "--src-prefix",
                "198.51.100.0/24",
                "--ttl-seconds",
                "30",
                "--reason",
                "test",
            ],
            vec![
                "--source-only",
                "--scope",
                "TRANSIT",
                "--src-prefix",
                "198.51.100.0/24",
                "--reason",
                "test",
            ],
            vec![
                "192.0.2.1",
                "--source-only",
                "--scope",
                "TRANSIT",
                "--src-prefix",
                "198.51.100.0/24",
                "--ttl-seconds",
                "30",
                "--reason",
                "test",
            ],
            vec![
                "--source-only",
                "--scope",
                "TRANSIT",
                "--src-prefix",
                "198.51.100.0/24",
                "--action",
                "marking",
                "--ttl-seconds",
                "30",
                "--reason",
                "test",
            ],
        ] {
            assert!(
                Cli::try_parse_from(
                    ["prefixdctl", "mitigations", "preview"]
                        .into_iter()
                        .chain(invalid)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn manual_preview_warning_is_optional_text() {
        let warning = "Address 198.51.100.10 belongs to no customer in the inventory.";
        assert_eq!(
            manual_preview_warning(&serde_json::json!({"warning": warning})),
            Some(warning)
        );
        assert_eq!(manual_preview_warning(&serde_json::json!({})), None);
        assert_eq!(
            manual_preview_warning(&serde_json::json!({"warning": 7})),
            None
        );
    }

    #[test]
    fn scoped_preview_must_acknowledge_scope_family_source_and_any_destination() {
        let rule = manual_args(&[
            "--source-only",
            "--scope",
            "TRANSIT",
            "--src-prefix",
            "198.51.100.1/24",
            "--ttl-seconds",
            "30",
            "--reason",
            "test",
        ]);
        let valid = vpn_preview("ipv4");
        assert!(require_manual_preview(&rule, &valid).is_ok());
        for pointer in [
            "/candidate/vpn_scope",
            "/candidate/vpn_scope/identity/rd",
            "/candidate/vpn_scope/route_targets",
            "/candidate/destination",
            "/candidate/scope/src_prefix",
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(pointer).unwrap() = serde_json::Value::Null;
            assert!(require_manual_preview(&rule, &bad).is_err(), "{pointer}");
        }
        let mut wrong_name = valid.clone();
        wrong_name["candidate"]["vpn_scope"]["name"] = "OTHER".into();
        assert!(require_manual_preview(&rule, &wrong_name).is_err());
        assert!(require_manual_preview(&rule, &vpn_preview("ipv6")).is_err());
        let ipv6 = manual_args(&[
            "--source-only",
            "--scope",
            "TRANSIT",
            "--src-prefix",
            "2001:db8:2::/64",
            "--ttl-seconds",
            "30",
            "--reason",
            "test",
        ]);
        assert!(require_manual_preview(&ipv6, &vpn_preview("ipv6")).is_ok());
    }

    #[test]
    fn vpn_output_keeps_scope_and_destination_any_distinct() {
        for family in ["ipv4", "ipv6"] {
            let snapshot: prefixd::domain::VpnScopeSnapshot =
                serde_json::from_value(vpn_preview(family)["candidate"]["vpn_scope"].clone())
                    .unwrap();
            let summary = vpn_scope_summary(Some(&snapshot.identity), &snapshot.route_targets);
            assert!(summary.contains(if family == "ipv4" { "IPv4" } else { "IPv6" }));
            assert!(summary.contains("RD 64500:40 RT 64500:777"));
            let mitigation: MitigationResponse = serde_json::from_value(serde_json::json!({
                "mitigation_id": "m", "status": "active", "customer_id": null,
                "victim_ip": "", "dst_prefix": "", "vector": "manual",
                "action_type": "discard", "rate_bps": null, "created_at": "",
                "expires_at": "", "scope_hash": "s", "vpn_scope": snapshot,
            }))
            .unwrap();
            assert_eq!(mitigation.destination_label(), "any");
            assert!(mitigation.match_summary().contains(&summary));
        }
        assert_eq!(vpn_scope_summary(None, &[]), "global");
    }

    #[tokio::test]
    async fn old_controller_acknowledgement_never_causes_unscoped_retry_or_creation() {
        use std::sync::{Arc, Mutex};
        let paths = Arc::new(Mutex::new(Vec::new()));
        let received = paths.clone();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let received = received.clone();
            async move {
                received.lock().unwrap().push(uri.path().to_string());
                axum::Json(serde_json::json!({"outcome":"admissible", "candidate":{}}))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client =
            Client::new(format!("http://{}", listener.local_addr().unwrap()), None).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let rule = manual_args(&[
            "192.0.2.1",
            "--scope",
            "TRANSIT",
            "--ttl-seconds",
            "60",
            "--reason",
            "test",
        ]);
        let result = cmd_manual_mitigation(&client, rule, true, false).await;
        server.abort();
        let _ = server.await;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("did not acknowledge")
        );
        assert_eq!(*paths.lock().unwrap(), ["/v1/vpn/mitigations/preview"]);
    }

    #[test]
    fn extension_requires_positive_ttl_and_a_bounded_reason() {
        let args = [
            "prefixdctl",
            "mitigations",
            "extend",
            "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
        ];
        let parse =
            |extra: &[&str]| Cli::try_parse_from(args.iter().copied().chain(extra.iter().copied()));
        let cli = parse(&["--ttl-seconds", "600", "--reason", "attack continues"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Mitigations(MitigationCommands::Extend { ttl_seconds: 600, reason, .. })
                if reason == "attack continues"
        ));
        for invalid in [
            vec!["--ttl-seconds", "0", "--reason", "attack continues"],
            vec!["--ttl-seconds", "-1", "--reason", "attack continues"],
            vec![
                "--ttl-seconds",
                "4294967296",
                "--reason",
                "attack continues",
            ],
            vec!["--ttl-seconds", "600"],
            vec!["--reason", "attack continues"],
            vec!["--ttl-seconds", "600", "--reason", " \t\n"],
            vec![
                "--ttl-seconds",
                "600",
                "--reason",
                "test",
                "--operator",
                "forged",
            ],
        ] {
            assert!(parse(&invalid).is_err(), "{invalid:?}");
        }
        assert!(parse_reason(&"é".repeat(512)).is_ok());
        assert!(parse_reason(&"é".repeat(513)).is_err());
    }

    #[test]
    fn withdrawals_require_a_nonblank_reason() {
        let id = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";
        for command in [
            &["prefixdctl", "mitigations", "withdraw", id][..],
            &[
                "prefixdctl",
                "mitigations",
                "withdraw",
                id,
                "--operator",
                "ops",
            ],
            &["prefixdctl", "diversions", "withdraw", id],
        ] {
            assert!(Cli::try_parse_from(command).is_err(), "{command:?}");
            for blank in ["", " \t"] {
                let args = command.iter().copied().chain(["--reason", blank]);
                assert!(Cli::try_parse_from(args).is_err(), "{command:?} {blank:?}");
            }
            let args = command.iter().copied().chain(["--reason", "attack ended"]);
            assert!(Cli::try_parse_from(args).is_ok(), "{command:?}");
        }
    }

    #[test]
    fn a_quoted_cookie_value_is_redacted_from_json() {
        let cookie = "session=\"secret_value_888888\"";
        let echoed = serde_json::json!({ "error": format!("bad cookie {cookie}") }).to_string();
        let shown = redact(&echoed, &secrets(None, Some(cookie)));
        assert!(!shown.contains("secret_value_888888"), "{shown}");
    }

    #[tokio::test]
    async fn actor_flags_are_optional_ignored_and_bare_auth_failures_are_named() {
        use std::sync::{Arc, Mutex};
        // Parsing must not depend on USER, which the container image leaves unset.
        let id = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";
        let commands: [&[&str]; 4] = [
            &["mitigations", "withdraw", id, "--reason", "attack ended"],
            &[
                "mitigations",
                "withdraw",
                id,
                "-r",
                "attack ended",
                "-o",
                "legacy",
            ],
            &["safelist", "add", "10.0.0.1/32"],
            &["safelist", "add", "10.0.0.1/32", "--operator", "legacy"],
        ];
        for status in [
            axum::http::StatusCode::FORBIDDEN,
            axum::http::StatusCode::UNAUTHORIZED,
        ] {
            let received = Arc::new(Mutex::new(Vec::new()));
            let requests = received.clone();
            let app = axum::Router::new().fallback(
                move |axum::Json(body): axum::Json<serde_json::Value>| {
                    requests.lock().unwrap().push(body);
                    async move { status }
                },
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client =
                Client::new(format!("http://{}", listener.local_addr().unwrap()), None).unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            for args in commands {
                let cli =
                    Cli::try_parse_from(std::iter::once("prefixdctl").chain(args.iter().copied()))
                        .unwrap_or_else(|e| panic!("{args:?}: {e}"));
                let err = match cli.command {
                    Commands::Mitigations(cmd) => {
                        cmd_mitigations(&client, cmd, cli.format.unwrap_or_default()).await
                    }
                    Commands::Safelist(cmd) => {
                        cmd_safelist(&client, cmd, cli.format.unwrap_or_default()).await
                    }
                    _ => unreachable!(),
                }
                .unwrap_err()
                .to_string();
                let expected = if status == axum::http::StatusCode::FORBIDDEN {
                    "403 Forbidden: permission denied"
                } else {
                    "401 Unauthorized: authentication failed"
                };
                assert!(err.starts_with(expected), "{args:?}: {err}");
                assert!(!err.contains("unknown error"), "{err}");
            }
            server.abort();
            let _ = server.await;
            let bodies = received.lock().unwrap();
            assert_eq!(bodies.len(), commands.len());
            assert!(
                bodies.iter().all(|b| b.get("operator_id").is_none()),
                "{bodies:?}"
            );
        }
        // A server-supplied message is kept; other bare statuses stay generic.
        assert_eq!(
            format_http_error(
                HttpFailure::new(
                    StatusCode::FORBIDDEN,
                    &serde_json::json!({"code":"forbidden"})
                ),
                Some("operator role required".into()),
                Some("API token")
            )
            .to_string(),
            "403 Forbidden: operator role required"
        );
        assert_eq!(
            format_http_error(
                HttpFailure::new(StatusCode::BAD_GATEWAY, &serde_json::Value::Null),
                None,
                None
            )
            .to_string(),
            "502 Bad Gateway: unknown error"
        );
    }

    /// A 401 names the token variables whenever no credential was sent, with or
    /// without a JSON body, and says a sent credential was rejected without
    /// printing it, on every request method.
    #[tokio::test]
    async fn every_401_says_which_credential_to_send_or_replace() {
        async fn every_method(client: &Client, path: &str) -> [String; 3] {
            let body = serde_json::json!({});
            [
                client
                    .get::<serde_json::Value>(path)
                    .await
                    .unwrap_err()
                    .to_string(),
                client
                    .post::<serde_json::Value>(path, &body)
                    .await
                    .unwrap_err()
                    .to_string(),
                delete_error(client, path).await.to_string(),
            ]
        }
        const TOKEN: &str = "prefixd_hintcanarytokenAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const COOKIE: &str = "id=hint-canary-session";
        const HINT: &str = "set PREFIXD_TOKEN or PREFIXD_TOKEN_FILE to an API token, \
                            or --session-cookie";
        let app = axum::Router::new()
            .route(
                "/json",
                axum::routing::any(|| async {
                    (
                        axum::http::StatusCode::UNAUTHORIZED,
                        axum::Json(serde_json::json!({
                            "code": "authentication_required", "error": "unauthorized: authentication required"
                        })),
                    )
                }),
            )
            .route(
                "/empty",
                axum::routing::any(|| async { axum::http::StatusCode::UNAUTHORIZED }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        for (path, message) in [
            (
                "/json",
                "401 Unauthorized: unauthorized: authentication required (",
            ),
            ("/empty", "401 Unauthorized: authentication failed ("),
        ] {
            let anonymous = Client::new(api.clone(), None).unwrap();
            for err in every_method(&anonymous, path).await {
                assert!(err.starts_with(message), "{path}: {err}");
                assert!(err.contains(HINT), "{path}: {err}");
            }

            let token = Client::new(api.clone(), Some(TOKEN.into())).unwrap();
            let mut cookie = Client::new(api.clone(), None).unwrap();
            cookie.session_cookie = Some(COOKIE.into());
            for (client, rejected) in [
                (token, "the API token was rejected"),
                (cookie, "the session cookie was rejected"),
            ] {
                for err in every_method(&client, path).await {
                    assert!(err.starts_with(message), "{path}: {err}");
                    assert!(err.contains(rejected), "{path}: {err}");
                    assert!(!err.contains(HINT), "{path}: {err}");
                    assert!(!err.contains(TOKEN) && !err.contains(COOKIE), "{err}");
                }
            }
        }
        server.abort();
        let _ = server.await;
        for message in [Some("unauthorized: authentication required".into()), None] {
            let err = format_http_error(
                HttpFailure::new(StatusCode::UNAUTHORIZED, &serde_json::Value::Null),
                message,
                None,
            )
            .to_string();
            assert!(err.contains(HINT), "{err}");
        }
    }

    #[tokio::test]
    async fn http_statuses_choose_exit_codes_without_reading_message_text() {
        let app = axum::Router::new().fallback(|uri: axum::http::Uri| async move {
            let code: u16 = uri.path().trim_start_matches('/').parse().unwrap();
            (
                axum::http::StatusCode::from_u16(code).unwrap(),
                axum::Json(serde_json::json!({
                    "error": "connection refused; not found; authentication failed"
                })),
            )
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = Client::new(base, None).unwrap();
        let body = serde_json::json!({});
        for (status, code) in [
            (reqwest::StatusCode::BAD_REQUEST, 6),
            (reqwest::StatusCode::UNPROCESSABLE_ENTITY, 6),
            (reqwest::StatusCode::UNAUTHORIZED, 4),
            (reqwest::StatusCode::FORBIDDEN, 4),
            (reqwest::StatusCode::NOT_FOUND, 5),
            (reqwest::StatusCode::CONFLICT, 1),
            (reqwest::StatusCode::INTERNAL_SERVER_ERROR, 1),
        ] {
            let path = format!("/{}", status.as_u16());
            let errors = [
                client.get::<serde_json::Value>(&path).await.unwrap_err(),
                client
                    .post::<serde_json::Value>(&path, &body)
                    .await
                    .unwrap_err(),
                delete_error(&client, &path).await,
            ];
            for error in errors {
                assert_eq!(error.code(), code, "{status}: {error}");
            }
        }
        assert_eq!(
            format_http_error(
                HttpFailure::new(
                    StatusCode::NOT_FOUND,
                    &serde_json::json!({"code":"not_found"})
                ),
                Some("401 Unauthorized: could not connect".into()),
                None,
            )
            .code(),
            5
        );
        assert_eq!(
            format_http_error(
                HttpFailure::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({"code":"internal_error"})
                ),
                Some("not found".into()),
                None,
            )
            .code(),
            1
        );
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn transport_failures_use_exit_code_three_and_other_failures_one() {
        // Port 0 is unassignable, so no parallel test can take this target.
        let client = Client::new("http://127.0.0.1:0".into(), None).unwrap();
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.get::<serde_json::Value>("/v1/health"),
        )
        .await
        .expect("connection refusal is immediate")
        .unwrap_err();
        assert_eq!(error.code(), 3, "{error}");
        assert!(error.to_string().contains("request failed"), "{error}");

        let app = axum::Router::new()
            .route(
                "/slow",
                axum::routing::get(|| async {
                    std::future::pending::<()>().await;
                }),
            )
            .route("/invalid", axum::routing::get(|| async { "not json" }))
            .route(
                "/loop",
                axum::routing::get(|| async { axum::response::Redirect::to("/loop") }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut client = Client::new(base.clone(), None).unwrap();
        client.http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(100))
            .build()
            .unwrap();
        let error = client.get::<serde_json::Value>("/slow").await.unwrap_err();
        assert_eq!(error.code(), 3, "{error}");
        let error = client
            .get::<serde_json::Value>("/invalid")
            .await
            .unwrap_err();
        assert_eq!(error.code(), 1, "{error}");
        let redirect = Client::new(base, None).unwrap();
        let error = redirect
            .get::<serde_json::Value>("/loop")
            .await
            .unwrap_err();
        assert_eq!(error.code(), 3, "{error}");
        assert!(error.to_string().contains("redirect"), "{error}");
        let invalid = Client::new("not a url".into(), None).unwrap();
        let error = invalid
            .get::<serde_json::Value>("/v1/health")
            .await
            .unwrap_err();
        assert_eq!(error.code(), 1, "{error}");
        assert!(error.to_string().contains("builder error"), "{error}");
        server.abort();
        let _ = server.await;
        assert_eq!(CliError::failure("local validation refusal").code(), 1);
    }

    async fn read_request(socket: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        let header_end = loop {
            let read = socket.read(&mut buffer).await.unwrap();
            assert!(read > 0, "client closed before sending request headers");
            request.extend_from_slice(&buffer[..read]);
            if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
        };
        let request_headers = String::from_utf8_lossy(&request[..header_end]);
        let request_content_length = request_headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while request.len() < header_end + request_content_length {
            let read = socket.read(&mut buffer).await.unwrap();
            assert!(read > 0, "client closed before sending request body");
            request.extend_from_slice(&buffer[..read]);
        }
    }

    async fn body_response_server(
        status: u16,
        reason: &'static str,
        body: &'static [u8],
        content_length: usize,
        stall: bool,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            let headers = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {content_length}\r\n\r\n"
            );
            socket.write_all(headers.as_bytes()).await.unwrap();
            socket.write_all(body).await.unwrap();
            socket.flush().await.unwrap();
            if stall {
                std::future::pending::<()>().await;
            }
        });
        (format!("http://{addr}"), server)
    }

    fn short_timeout_client(base: String) -> Client {
        let mut client = Client::new(base, None).unwrap();
        client.http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(150))
            .build()
            .unwrap();
        client
    }

    #[tokio::test]
    async fn body_stall_uses_exit_code_three() {
        for method in ["get", "post"] {
            let (base, server) =
                body_response_server(200, "OK", b"{\"incomplete\"", 100, true).await;
            let client = short_timeout_client(base);
            let body = serde_json::json!({});
            let error = match method {
                "get" => client.get::<serde_json::Value>("/body").await.unwrap_err(),
                _ => client
                    .post::<serde_json::Value>("/body", &body)
                    .await
                    .unwrap_err(),
            };
            assert_eq!(error.code(), 3, "{method}: {error}");
            assert!(
                error.to_string().contains("request failed"),
                "{method}: {error}"
            );
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn body_close_uses_exit_code_three_and_complete_invalid_json_uses_one() {
        for method in ["get", "post"] {
            let (base, server) =
                body_response_server(200, "OK", b"{\"incomplete\"", 100, false).await;
            let client = Client::new(base, None).unwrap();
            let body = serde_json::json!({});
            let error = match method {
                "get" => client.get::<serde_json::Value>("/body").await.unwrap_err(),
                _ => client
                    .post::<serde_json::Value>("/body", &body)
                    .await
                    .unwrap_err(),
            };
            assert_eq!(error.code(), 3, "{method}: {error}");
            assert!(
                error.to_string().contains("request failed"),
                "{method}: {error}"
            );
            server.abort();
            let _ = server.await;
        }
        let (base, server) = body_response_server(200, "OK", b"not json", 8, false).await;
        let client = Client::new(base, None).unwrap();
        let error = client.get::<serde_json::Value>("/body").await.unwrap_err();
        assert_eq!(error.code(), 1, "{error}");
        assert!(error.to_string().contains("parse error"), "{error}");
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn arrived_status_decides_exit_code_when_body_is_cut_off() {
        for (status, reason, expected) in
            [(401, "Unauthorized", 4), (500, "Internal Server Error", 1)]
        {
            let (base, server) =
                body_response_server(status, reason, b"{\"error\":\"cut", 100, false).await;
            let client = Client::new(base, None).unwrap();
            let error = client.get::<serde_json::Value>("/body").await.unwrap_err();
            assert_eq!(error.code(), expected, "{status}: {error}");
            server.abort();
            let _ = server.await;
        }

        let (base, server) = body_response_server(200, "OK", b"{\"incomplete\"", 100, false).await;
        let client = Client::new(base, None).unwrap();
        let error = client.get::<serde_json::Value>("/body").await.unwrap_err();
        assert_eq!(error.code(), 3, "{error}");
        server.abort();
        let _ = server.await;

        let (base, server) = body_response_server(201, "Created", b"{", 100, false).await;
        let client = Client::new(base, None).unwrap();
        let result = client.delete_change_response("/body").await;
        server.abort();
        let _ = server.await;
        assert!(result.is_ok(), "{result:?}");
    }

    /// Serve one successful bulk withdrawal response when `first_batch` is
    /// given, then accept one request that either stays silent or sends headers
    /// and stops. `reached` fires after the stalled request arrived.
    async fn stalling_server(
        first_batch: Option<Vec<String>>,
        in_body: bool,
        reached: std::sync::Arc<tokio::sync::Notify>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Some(ids) = first_batch {
                let (mut socket, _) = listener.accept().await.unwrap();
                read_request(&mut socket).await;
                let results: Vec<serde_json::Value> = ids
                    .iter()
                    .map(|id| serde_json::json!({"mitigation_id": id, "status": "withdrawn"}))
                    .collect();
                let body = serde_json::json!({
                    "withdrawn": results.len(),
                    "pending": 0,
                    "failed": 0,
                    "unknown": 0,
                    "results": results,
                })
                .to_string();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
                socket.flush().await.unwrap();
            }
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            if in_body {
                socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"incomplete\"",
                    )
                    .await
                    .unwrap();
                socket.flush().await.unwrap();
            }
            reached.notify_one();
            std::future::pending::<()>().await;
        });
        (format!("http://{addr}"), server)
    }

    #[tokio::test]
    async fn read_requests_use_the_default_deadline_for_headers_and_body() {
        for in_body in [false, true] {
            let reached = std::sync::Arc::new(tokio::sync::Notify::new());
            let (base, server) = stalling_server(None, in_body, reached.clone()).await;
            let client = Client::new(base, None).unwrap();
            let request = client.get::<serde_json::Value>("/v1/events");
            let started = tokio::time::Instant::now();
            tokio::pin!(request);
            tokio::select! {
                result = &mut request => panic!("finished before the server stalled: {result:?}"),
                () = reached.notified() => {}
            }
            tokio::time::pause();
            let result = tokio::time::timeout(READ_TIMEOUT * 2, &mut request)
                .await
                .expect("the default read deadline ends the request");
            assert!(
                started.elapsed() >= READ_TIMEOUT,
                "in_body={in_body}: {:?}",
                started.elapsed()
            );
            tokio::time::resume();
            let error = result.unwrap_err();
            assert_eq!(error.code(), 3, "in_body={in_body}: {error}");
            assert!(
                error.to_string().contains("request failed"),
                "in_body={in_body}: {error}"
            );
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn change_requests_use_the_longer_deadline_for_headers_and_body() {
        for in_body in [false, true] {
            let reached = std::sync::Arc::new(tokio::sync::Notify::new());
            let (base, server) = stalling_server(None, in_body, reached.clone()).await;
            let client = Client::new(base, None).unwrap();
            let pause = automation::run(
                &client,
                automation::AutomationCommands::Pause {
                    reason: "stalled".into(),
                },
                OutputFormat::Table,
            );
            let started = tokio::time::Instant::now();
            tokio::pin!(pause);
            tokio::select! {
                result = &mut pause => panic!("finished before the server stalled: {result:?}"),
                () = reached.notified() => {}
            }
            tokio::time::pause();
            let result = tokio::time::timeout(CHANGE_TIMEOUT * 2, &mut pause)
                .await
                .expect("the change deadline ends the pause");
            assert!(
                started.elapsed() >= CHANGE_TIMEOUT,
                "in_body={in_body}: {:?}",
                started.elapsed()
            );
            tokio::time::resume();
            let error = result.unwrap_err();
            let message = error.to_string();
            assert_eq!(error.code(), 3, "in_body={in_body}: {error}");
            assert!(
                message.contains("automation pause outcome unknown"),
                "in_body={in_body}: {message}"
            );
            assert!(
                message.contains("prefixdctl automation status"),
                "in_body={in_body}: {message}"
            );
            assert!(
                !message.contains("not saved"),
                "in_body={in_body}: {message}"
            );
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn connection_failure_after_a_redirect_is_not_marked_not_sent() {
        use tokio::io::AsyncWriteExt;
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            let reply = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{closed_addr}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
        });
        let client = Client::new(base, None).unwrap();
        let result = automation::run(
            &client,
            automation::AutomationCommands::Pause {
                reason: "redirected".into(),
            },
            OutputFormat::Table,
        )
        .await;
        server.await.unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.code(), 3, "{error}");
        let message = error.to_string();
        assert!(
            message.contains("automation pause outcome unknown"),
            "{message}"
        );
        assert!(!message.contains("nothing was sent"), "{message}");
    }

    #[tokio::test]
    async fn bulk_withdraw_summary_appears_after_a_timeout() {
        let ids: Vec<String> = (1..=45)
            .map(|i| format!("00000000-0000-4000-8000-{i:012}"))
            .collect();
        for in_body in [false, true] {
            for format in [OutputFormat::Table, OutputFormat::Json] {
                let reached = std::sync::Arc::new(tokio::sync::Notify::new());
                let (base, server) =
                    stalling_server(Some(ids[..20].to_vec()), in_body, reached.clone()).await;
                let client = Client::new(base, None).unwrap();
                let mut out = Vec::new();
                let result = {
                    let command = withdraw::cmd_withdraw_bulk_to(
                        &client,
                        ids.clone(),
                        "stalled".into(),
                        format,
                        &mut out,
                    );
                    let started = tokio::time::Instant::now();
                    tokio::pin!(command);
                    tokio::select! {
                        result = &mut command => panic!("finished before the second batch stalled: {result:?}"),
                        () = reached.notified() => {}
                    }
                    tokio::time::pause();
                    let result = tokio::time::timeout(CHANGE_TIMEOUT * 2, &mut command)
                        .await
                        .expect("the change deadline ends the batch");
                    assert!(
                        started.elapsed() >= CHANGE_TIMEOUT,
                        "in_body={in_body}: {:?}",
                        started.elapsed()
                    );
                    tokio::time::resume();
                    result
                };
                let error = result.unwrap_err();
                let message = error.to_string();
                assert_eq!(error.code(), 3, "in_body={in_body}: {error}");
                assert!(
                    message.contains("withdrawal outcome unknown"),
                    "in_body={in_body}: {message}"
                );
                assert!(
                    message.contains("Check pending withdrawals and audit"),
                    "in_body={in_body}: {message}"
                );
                assert!(
                    !message.contains("not saved"),
                    "in_body={in_body}: {message}"
                );
                let text = String::from_utf8_lossy(&out);
                match format {
                    OutputFormat::Json => {
                        let summary: serde_json::Value = serde_json::from_str(&text).unwrap();
                        assert_eq!(summary["withdrawn"], 20, "{summary}");
                        assert_eq!(summary["pending"], 0, "{summary}");
                        assert_eq!(summary["failed"], 0, "{summary}");
                        assert_eq!(summary["unknown"], 20, "{summary}");
                        assert_eq!(summary["not_sent"], 5, "{summary}");
                        assert_eq!(summary["results"].as_array().unwrap().len(), 45);
                    }
                    OutputFormat::Table => {
                        assert!(
                            text.contains(
                                "Summary: 20 withdrawn, 0 pending, 0 failed, 20 unknown, 5 not sent"
                            ),
                            "{text}"
                        );
                        assert!(text.contains("Unknown outcome for"), "{text}");
                        assert!(text.contains("Not sent "), "{text}");
                    }
                }
                server.abort();
                let _ = server.await;
            }
        }
    }

    #[tokio::test]
    async fn diversion_preview_and_create_statuses_map_to_exit_codes() {
        for (preview_status, create_status, expected, paths) in [
            (
                axum::http::StatusCode::FORBIDDEN,
                axum::http::StatusCode::OK,
                4,
                &["/v1/vpn/diversions/preview"][..],
            ),
            (
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                axum::http::StatusCode::OK,
                6,
                &["/v1/vpn/diversions/preview"][..],
            ),
            (
                axum::http::StatusCode::OK,
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                6,
                &["/v1/vpn/diversions/preview", "/v1/vpn/diversions"][..],
            ),
            (
                axum::http::StatusCode::OK,
                axum::http::StatusCode::NOT_FOUND,
                5,
                &["/v1/vpn/diversions/preview", "/v1/vpn/diversions"][..],
            ),
        ] {
            let (body, preview) = diversion_cli_fixture("ipv4");
            let confirmation = preview["confirmation"].as_str().unwrap().to_string();
            let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let preview_requests = received.clone();
            let create_requests = received.clone();
            let preview_body = preview.clone();
            let app = axum::Router::new()
                .route(
                    "/v1/vpn/diversions/preview",
                    axum::routing::post(move || {
                        let requests = preview_requests.clone();
                        let preview = preview_body.clone();
                        async move {
                            requests.lock().unwrap().push("/v1/vpn/diversions/preview");
                            (preview_status, axum::Json(preview))
                        }
                    }),
                )
                .route(
                    "/v1/vpn/diversions",
                    axum::routing::post(move || {
                        let requests = create_requests.clone();
                        async move {
                            requests.lock().unwrap().push("/v1/vpn/diversions");
                            (
                                create_status,
                                axum::Json(serde_json::json!({"created": true})),
                            )
                        }
                    }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client =
                Client::new(format!("http://{}", listener.local_addr().unwrap()), None).unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let error = submit_diversion(&client, body, Some(&confirmation))
                .await
                .unwrap_err();
            server.abort();
            let _ = server.await;
            assert_eq!(
                error.code(),
                expected,
                "{preview_status}/{create_status}: {error}"
            );
            assert_eq!(*received.lock().unwrap(), paths);
        }
    }

    #[test]
    fn automation_summary_shows_unknown_and_escapes_the_reason() {
        let summary = |value| automation_summary(&serde_json::from_value(value).unwrap());
        assert_eq!(summary(serde_json::json!({"state": "unknown"})), "unknown");
        assert_eq!(
            summary(serde_json::json!({"state": "active", "revision": 2})),
            "active"
        );
        assert_eq!(
            summary(serde_json::json!({
                "state": "paused", "revision": 1, "paused_at": "2026-12-20T10:30:00Z",
                "paused_by": "noc", "reason": "bad\u{1b}[2J data"
            })),
            "paused since 2026-12-20T10:30:00Z by noc: bad\\u{1b}[2J data"
        );
    }

    #[test]
    fn withdrawal_backlog_summary_never_invents_zero_and_formats_long_ages() {
        let summary = |status: &str, pending: Option<u64>, oldest: Option<f64>| {
            withdrawal_backlog_summary(&WithdrawalBacklogHealth {
                status: status.into(),
                pending,
                oldest_age_seconds: oldest,
            })
        };
        assert_eq!(summary("unknown", None, None), "unknown");
        assert_eq!(summary("observed", None, None), "unknown");
        assert_eq!(summary("observed", Some(2), None), "2 (oldest: unknown)");
        assert_eq!(summary("observed", Some(0), Some(0.0)), "0 (oldest: none)");
        assert_eq!(
            summary("observed", Some(2), Some(90_061.0)),
            "2 (oldest: 1d 1h ago)"
        );
    }

    #[test]
    fn withdrawal_pending_distinguishes_absent_null_and_pending() {
        let base = serde_json::json!({
            "mitigation_id": "m", "status": "active", "customer_id": null,
            "victim_ip": "203.0.113.10", "vector": "udp_flood",
            "action_type": "discard", "rate_bps": null, "created_at": "",
            "expires_at": "", "scope_hash": "s"
        });
        let parse = |extra: serde_json::Value| {
            let mut value = base.clone();
            for (key, field) in extra.as_object().unwrap() {
                value[key] = field.clone();
            }
            serde_json::from_value::<MitigationResponse>(value).unwrap()
        };

        let absent = parse(serde_json::json!({}));
        assert!(absent.withdrawal_pending.is_none());
        assert_eq!(
            absent.pending_withdrawal_line().as_deref(),
            Some("withdrawal state unknown")
        );
        let absent_json = serde_json::to_value(&absent).unwrap();
        assert!(absent_json.get("withdrawal_pending").is_none());

        let null = parse(serde_json::json!({ "withdrawal_pending": null }));
        assert!(matches!(null.withdrawal_pending, Some(None)));
        assert_eq!(null.pending_withdrawal_line(), None);
        let null_json = serde_json::to_value(&null).unwrap();
        assert!(null_json.get("withdrawal_pending").is_some());
        assert!(null_json["withdrawal_pending"].is_null());

        let pending = parse(serde_json::json!({
            "withdrawal_pending": {
                "requested_at": "2026-01-18T10:31:20Z",
                "operation_id": "op",
                "actor": "alice",
                "reason": "alice: false positive"
            }
        }));
        assert!(matches!(pending.withdrawal_pending, Some(Some(_))));
        assert_eq!(
            pending.pending_withdrawal_line().as_deref(),
            Some("withdrawal pending since 2026-01-18T10:31:20Z: alice: false positive")
        );
        let viewer = parse(serde_json::json!({
            "withdrawal_pending": {
                "requested_at": "2026-01-18T10:31:20Z",
                "operation_id": "op"
            }
        }));
        assert_eq!(
            viewer.pending_withdrawal_line().as_deref(),
            Some("withdrawal pending since 2026-01-18T10:31:20Z")
        );
        let viewer_json = serde_json::to_value(&viewer).unwrap();
        assert!(viewer_json["withdrawal_pending"].get("actor").is_none());
        assert!(viewer_json["withdrawal_pending"].get("reason").is_none());
    }

    #[test]
    fn withdrawal_pending_label_escapes_control_characters() {
        let pending = WithdrawalPending {
            requested_at: "2026-01-18T10:31:20Z".into(),
            operation_id: "op".into(),
            actor: Some("alice".into()),
            reason: Some("café\u{1b}[2J\nforged".into()),
        };
        let line = pending.line();
        assert!(!line.contains('\u{1b}'));
        assert!(!line.contains('\n'));
        assert!(line.contains("café"));
        assert!(line.contains("\\u{1b}[2J\\nforged"));
    }

    fn mitigation_with_policy_decision(extra: serde_json::Value) -> MitigationResponse {
        let mut value = serde_json::json!({
            "mitigation_id": "m", "status": "active", "customer_id": null,
            "victim_ip": "203.0.113.10", "vector": "udp_flood",
            "action_type": "discard", "rate_bps": null, "created_at": "",
            "expires_at": "", "scope_hash": "s"
        });
        for (key, field) in extra.as_object().unwrap() {
            value[key] = field.clone();
        }
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn mitigation_policy_decision_deserializes_typed_fields_and_escapes_output() {
        let response = mitigation_with_policy_decision(serde_json::json!({
            "policy_decision": {
                "version": "v1",
                "selection": {
                    "playbook": "dns\u{1b}[31m\nplaybook",
                    "step_index": 0,
                    "rule_index": null,
                    "chunk_index": 2,
                    "original_vector": "udp_amplification",
                    "effective_vector": "udp_flood",
                    "fallback_reason": "no_reflector_ports",
                    "matched": {
                        "source": "arbor\u{1b}[0m", "customer_id": "cust\nforged",
                        "pps": {"minimum": 1000, "actual": 2500}
                    }
                },
                "reason": "chose café\u{1b}[2J\nnext",
                "correlation": {
                    "status": "recorded",
                    "signal_group_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
                    "min_sources": 2,
                    "confidence_threshold": 0.8,
                    "derived_confidence": 0.9,
                    "source_count": 2,
                    "contributing_sources": ["arbor\u{1b}[0m", "fastnetmon"],
                    "explanation": "sources agreed\u{1b}[33m\n\u{202e}forged",
                    "gate_playbook": "dns\u{1b}[31m"
                }
            }
        }));
        let lines = response.policy_decision_lines();
        assert_eq!(
            lines,
            vec![
                "Policy:         playbook dns\\u{1b}[31m\\nplaybook, step 0, rule none, chunk 2",
                "Policy vector:  udp_amplification -> udp_flood",
                "Policy reason:  chose café\\u{1b}[2J\\nnext",
                "Policy match:   source arbor\\u{1b}[0m, customer cust\\nforged, pps 2500 (minimum 1000)",
                "Fallback:       no reflector source ports",
                "Correlation:    group 7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
                "Sources:        2 (minimum 2): arbor\\u{1b}[0m, fastnetmon",
                "Confidence:     0.9 derived (threshold 0.8, playbook dns\\u{1b}[31m)",
                "Explanation:    sources agreed\\u{1b}[33m\\n\\u{202e}forged",
            ]
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.contains(['\u{1b}', '\n', '\u{202e}']))
        );

        let json = serde_json::to_value(&response).unwrap();
        let decision = &json["policy_decision"];
        assert_eq!(decision["version"], "v1");
        assert!(
            decision["selection"]
                .as_object()
                .unwrap()
                .contains_key("rule_index")
        );
        assert!(decision["selection"]["rule_index"].is_null());
        assert_eq!(decision["reason"], "chose café\u{1b}[2J\nnext");
        assert_eq!(decision["correlation"]["status"], "recorded");
    }

    #[test]
    fn mitigation_policy_decision_output_handles_disabled_and_unavailable() {
        let absent = mitigation_with_policy_decision(serde_json::json!({}));
        assert!(absent.policy_decision.is_none());
        assert_eq!(
            absent.policy_decision_lines(),
            vec!["Policy:         unavailable", "Correlation:    unavailable",]
        );
        assert!(
            serde_json::to_value(&absent)
                .unwrap()
                .get("policy_decision")
                .is_none()
        );

        let null = mitigation_with_policy_decision(serde_json::json!({
            "policy_decision": null
        }));
        assert!(null.policy_decision.is_none());
        assert_eq!(
            null.policy_decision_lines(),
            vec!["Policy:         unavailable", "Correlation:    unavailable",]
        );

        let disabled = mitigation_with_policy_decision(serde_json::json!({
            "policy_decision": {
                "version": "v1",
                "selection": {
                    "playbook": "udp_default",
                    "step_index": 0,
                    "rule_index": 1,
                    "chunk_index": 0,
                    "original_vector": "udp_flood",
                    "effective_vector": "udp_flood",
                    "fallback_reason": null
                },
                "reason": "udp_flood to dns (playbook: udp_default, rule 1)",
                "correlation": { "status": "disabled" }
            }
        }));
        assert_eq!(
            disabled.policy_decision_lines(),
            vec![
                "Policy:         playbook udp_default, step 0, rule 1, chunk 0",
                "Policy vector:  udp_flood",
                "Policy reason:  udp_flood to dns (playbook: udp_default, rule 1)",
                "Correlation:    disabled",
            ]
        );

        let no_correlation = mitigation_with_policy_decision(serde_json::json!({
            "policy_decision": {
                "version": "v1",
                "selection": {
                    "playbook": "udp_default",
                    "step_index": 0,
                    "rule_index": null,
                    "chunk_index": 0,
                    "original_vector": "udp_amplification",
                    "effective_vector": "udp_flood",
                    "fallback_reason": "no_matching_playbook"
                },
                "reason": "fallback"
            }
        }));
        assert_eq!(
            no_correlation.policy_decision_lines(),
            vec![
                "Policy:         playbook udp_default, step 0, rule none, chunk 0",
                "Policy vector:  udp_amplification -> udp_flood",
                "Policy reason:  fallback",
                "Fallback:       no matching udp_amplification playbook",
                "Correlation:    unavailable",
            ]
        );
        let json = serde_json::to_value(&no_correlation).unwrap();
        assert!(json["policy_decision"].get("correlation").is_none());
    }

    #[test]
    fn mitigation_policy_decision_reads_newer_controller_variants() {
        let newer = serde_json::json!({
            "status": "recorded",
            "version": "v2",
            "selection": {
                "playbook": "udp_default",
                "step_index": 0,
                "rule_index": null,
                "chunk_index": 0,
                "original_vector": "udp_amplification",
                "effective_vector": "udp_flood",
                "fallback_reason": "a_future_reason"
            },
            "reason": "fell back",
            "correlation": { "status": "a_future_status" }
        });
        // Control: the server's strict type rejects this fixture.
        assert!(
            serde_json::from_value::<prefixd::api::handlers::PolicyDecisionResponse>(newer.clone())
                .is_err()
        );
        let listed: Vec<MitigationResponse> = serde_json::from_value(serde_json::json!([
            mitigation_with_policy_decision(serde_json::json!({ "policy_decision": newer })),
            mitigation_with_policy_decision(serde_json::json!({
                "policy_decision": { "status": "unreadable" }
            })),
        ]))
        .unwrap();
        assert_eq!(
            listed[0].policy_decision_lines(),
            vec![
                "Policy:         unrecognized",
                "Correlation:    unrecognized"
            ]
        );
        assert_eq!(
            listed[1].policy_decision_lines(),
            vec!["Policy:         unreadable (newer controller or damaged)"]
        );
        // JSON output passes the decision through unchanged.
        assert_eq!(
            serde_json::to_value(&listed[0]).unwrap()["policy_decision"],
            newer
        );

        let capped = mitigation_with_policy_decision(serde_json::json!({
            "policy_decision": {
                "selection": newer["selection"].clone(),
                "correlation": {
                    "status": "recorded",
                    "signal_group_id": "01936b8e-7c4d-7000-8000-000000000001",
                    "min_sources": 2,
                    "confidence_threshold": 0.5,
                    "derived_confidence": 0.9,
                    "source_count": 11,
                    "contributing_sources": ["a", "b"],
                    "explanation": "capped",
                    "gate_playbook": null
                }
            }
        }));
        let lines = capped.policy_decision_lines();
        assert_eq!(lines[0], "Policy:         unrecognized");
        assert_eq!(lines[2], "Sources:        11 (minimum 2): a, b, +9 more");
    }

    #[test]
    fn mitigation_policy_decision_recorded_sources_render_empty_list() {
        let response = mitigation_with_policy_decision(serde_json::json!({
            "policy_decision": {
                "version": "v1",
                "selection": {
                    "playbook": "udp_default",
                    "step_index": 0,
                    "rule_index": 0,
                    "chunk_index": 0,
                    "original_vector": "udp_flood",
                    "effective_vector": "udp_flood",
                    "fallback_reason": null
                },
                "reason": "udp_flood",
                "correlation": {
                    "status": "recorded",
                    "signal_group_id": "01936b8e-7c4d-7000-8000-000000000001",
                    "min_sources": 1,
                    "confidence_threshold": 0.5,
                    "derived_confidence": 0.5,
                    "source_count": 0,
                    "contributing_sources": [],
                    "explanation": "none recorded",
                    "gate_playbook": null
                }
            }
        }));
        let lines = response.policy_decision_lines();
        assert_eq!(
            &lines[3..],
            [
                "Correlation:    group 01936b8e-7c4d-7000-8000-000000000001",
                "Sources:        0 (minimum 1): none",
                "Confidence:     0.5 derived (threshold 0.5, global thresholds)",
                "Explanation:    none recorded",
            ]
        );
    }

    #[test]
    fn mitigation_match_summary_shows_amplification_fields() {
        let base = serde_json::json!({
            "mitigation_id": "m", "status": "active", "customer_id": null,
            "victim_ip": "203.0.113.10", "vector": "udp_amplification",
            "action_type": "discard", "rate_bps": null, "created_at": "",
            "expires_at": "", "scope_hash": "s"
        });
        let summary = |extra: serde_json::Value| {
            let mut value = base.clone();
            for (key, field) in extra.as_object().unwrap() {
                value[key] = field.clone();
            }
            serde_json::from_value::<MitigationResponse>(value)
                .unwrap()
                .match_summary()
        };
        // An older controller sends none of the match fields.
        assert_eq!(summary(serde_json::json!({})), "any");
        assert_eq!(
            summary(serde_json::json!({ "protocol": 6, "src_prefix": "198.51.100.0/24" })),
            "tcp from 198.51.100.0/24"
        );
        assert_eq!(
            summary(
                serde_json::json!({ "protocol": 17, "dst_ports": [], "src_ports": [123, 389] })
            ),
            "udp src 123,389"
        );
        assert_eq!(
            summary(serde_json::json!({ "protocol": 17, "fragment": "non_first" })),
            "udp non-first fragments"
        );
        assert_eq!(
            summary(serde_json::json!({
                "protocol": 17, "src_ports": [11211],
                "packet_length": { "min": 1000, "max": 65535 }
            })),
            "udp src 11211 len 1000-65535"
        );
        assert_eq!(
            summary(serde_json::json!({ "protocol": 6, "dst_ports": [80, 443] })),
            "tcp dst 80,443"
        );
        assert_eq!(
            summary(serde_json::json!({
                "protocol": 6, "src_prefix": "203.0.113.1/32",
                "tcp_flags": { "set": ["syn", "ack"] }
            })),
            "tcp from 203.0.113.1/32 flags SYN+ACK"
        );
    }

    #[test]
    fn peer_commands_distinguish_observation_results_and_accept_older_health() {
        for (status, supported) in [
            ("connected", true),
            ("unsupported", false),
            ("error", false),
        ] {
            let health: HealthResponse = serde_json::from_value(serde_json::json!({
                "status": "healthy", "bgp_sessions": {}, "active_mitigations": 0,
                "database": "connected", "gobgp": { "status": status }
            }))
            .unwrap();
            assert!(health.speaker.is_none());
            assert_eq!(health.require_peer_observation().is_ok(), supported);
            if status == "unsupported" {
                assert!(
                    health
                        .require_peer_observation()
                        .unwrap_err()
                        .contains("unsupported")
                );
            }
            // Successful JSON output remains the original peer-name/state map.
            assert_eq!(
                serde_json::to_value(&health.bgp_sessions).unwrap(),
                serde_json::json!({})
            );
        }
        let health: HealthResponse = serde_json::from_value(serde_json::json!({
            "status": "degraded", "bgp_sessions": {}, "active_mitigations": 0,
            "database": "connected", "gobgp": { "status": "error", "error": "RPC unavailable" },
            "speaker": { "backend": "rustbgpd", "capabilities": { "rule_reader": true, "peer_observer": true } }
        })).unwrap();
        assert_eq!(health.speaker.as_ref().unwrap().backend, "rustbgpd");
        assert!(
            health
                .require_peer_observation()
                .unwrap_err()
                .contains("RPC unavailable")
        );
    }
    #[test]
    fn daemon_health_metadata_keeps_zero_missing_version_and_unavailable_states() {
        for status in ["observed", "error", "unsupported"] {
            let daemon: DaemonHealthObservation = serde_json::from_value(serde_json::json!({
                "status": status, "version": null,
                "uptime_seconds": if status == "observed" { Some(0_u64) } else { None },
                "ready": if status == "observed" { Some(false) } else { None },
                "observed_at": if status == "observed" { Some("2026-01-01T00:00:00Z") } else { None }
            })).unwrap();
            assert_eq!(daemon.status, status);
            assert!(daemon.version.is_none());
            assert_eq!(
                daemon.uptime_seconds,
                if status == "observed" { Some(0) } else { None }
            );
        }
    }
    #[test]
    fn manual_marking_requires_exact_dscp_and_scoped_preview_acknowledgement() {
        for dscp in ["0", "63"] {
            let mark = manual_args(&[
                "203.0.113.10",
                "--scope",
                "TRANSIT",
                "--action",
                "mark",
                "--dscp",
                dscp,
                "--ttl-seconds",
                "30",
                "--reason",
                "mark test",
            ]);
            let (path, body) = mark.request(false).unwrap();
            assert_eq!(path, "/v1/vpn/mitigations");
            assert_eq!(body["rule"]["dscp"], dscp.parse::<u8>().unwrap());
            let mut acknowledged = vpn_preview("ipv4");
            acknowledged["candidate"]["action"] =
                serde_json::json!({"action_type":"mark","dscp":dscp.parse::<u8>().unwrap()});
            require_manual_preview(&mark, &acknowledged).unwrap();
            acknowledged["candidate"]["action"]["dscp"] = serde_json::json!(64);
            assert!(require_manual_preview(&mark, &acknowledged).is_err());
        }
        let global = manual_args(&[
            "203.0.113.10",
            "--action",
            "mark",
            "--dscp",
            "0",
            "--ttl-seconds",
            "30",
            "--reason",
            "refuse global",
        ]);
        assert!(global.request(false).is_err());
        let missing = manual_args(&[
            "203.0.113.10",
            "--scope",
            "TRANSIT",
            "--action",
            "mark",
            "--ttl-seconds",
            "30",
            "--reason",
            "missing dscp",
        ]);
        assert!(missing.request(false).is_err());
    }

    #[tokio::test]
    async fn safelist_add_cli_names_entries_and_covered_rules_for_unknown_outcome() {
        let (base, requests, server) = one_response_server(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({
                "code": "mutation_outcome_unknown",
                "error": "The database could not complete the request; check the current state before retrying."
            }),
        )
        .await;
        let client = Client::new(base, None).unwrap();
        let result = cmd_safelist(
            &client,
            SafelistCommands::Add {
                prefix: "203.0.113.0/24".into(),
                reason: Some("test".into()),
                operator: None,
                confirm_protection_loss: None,
            },
            OutputFormat::Table,
        )
        .await;
        server.abort();
        let _ = server.await;
        let message = cli_error(result, 1);
        assert!(
            message.contains("safelist change outcome unknown"),
            "{message}"
        );
        assert!(message.contains("entries and covered rules"), "{message}");
        assert!(message.contains("`prefixdctl safelist list`"), "{message}");
        assert!(
            message.contains("`prefixdctl mitigations list --status active --all`"),
            "{message}"
        );
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn safelist_remove_cli_names_entries_and_covered_rules_for_unknown_outcome() {
        let (base, requests, server) = one_response_server(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({
                "code": "mutation_outcome_unknown",
                "error": "The database could not complete the request; check the current state before retrying."
            }),
        )
        .await;
        let client = Client::new(base, None).unwrap();
        let result = cmd_safelist(
            &client,
            SafelistCommands::Remove {
                prefix: "203.0.113.0/24".into(),
            },
            OutputFormat::Table,
        )
        .await;
        server.abort();
        let _ = server.await;
        let message = cli_error(result, 1);
        assert!(
            message.contains("safelist change outcome unknown"),
            "{message}"
        );
        assert!(message.contains("entries and covered rules"), "{message}");
        assert!(message.contains("`prefixdctl safelist list`"), "{message}");
        assert!(
            message.contains("`prefixdctl mitigations list --status active --all`"),
            "{message}"
        );
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_reload_names_what_may_take_over_and_the_rules_that_stay() {
        let mut switch = serde_json::json!({
            "playbook": "narrow", "may_match_nothing": true, "live_rule_count": 2,
            "may_take_over": [{"playbook": "rest", "action": "discard"}],
        });
        assert_eq!(
            observe_switch_line(&switch).unwrap(),
            "Now observing: narrow; its reports may go to: rest (discard), nothing; live rules that stay: 2"
        );
        // Unread is not zero.
        switch["live_rule_count"] = serde_json::Value::Null;
        assert!(
            observe_switch_line(&switch)
                .unwrap()
                .ends_with("stay: unknown")
        );
    }

    #[test]
    fn protection_loss_retry_commands_quote_arguments_and_hide_credentials() {
        let client = Client::new(
            "http://operator:secret@127.0.0.1:8080/prefix?x=1&y=2".into(),
            None,
        )
        .unwrap();
        assert_eq!(
            reload_retry_command(&client, OutputFormat::Json, "digest'quote"),
            "prefixdctl --api 'http://127.0.0.1:8080/prefix?x=1&y=2' --format json reload --confirm-protection-loss 'digest'\\''quote'"
        );
        let add = safelist_add_retry_command(
            &client,
            OutputFormat::Table,
            "203.0.113.0/24",
            Some("router 'loop' $(id)"),
            "digest",
        );
        assert_eq!(
            add,
            "prefixdctl --api 'http://127.0.0.1:8080/prefix?x=1&y=2' safelist add '203.0.113.0/24' --reason 'router '\\''loop'\\'' $(id)' --confirm-protection-loss 'digest'"
        );
        assert!(!add.contains("secret") && !add.contains("operator"));
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("plain"), "'plain'");
    }

    #[test]
    fn protection_impact_lines_bound_escape_and_count_omitted_customers() {
        let long_name = format!("\u{1b}[31m{}", "a".repeat(90));
        use prefixd::config::protection::Sample as ProtectionCustomer;
        let mut customers: Vec<ProtectionCustomer> = (0..12)
            .map(|index| ProtectionCustomer {
                id: format!("cust-{index}"),
                name: if index == 0 {
                    long_name.clone()
                } else {
                    format!("Customer {index}")
                },
            })
            .collect();
        customers[0].id = "id\nnext".into();
        let impact = ProtectionImpact {
            ipv4: ProtectionDelta {
                addresses_added: "18446744073709551616".into(),
                addresses_removed: "65536".into(),
                customers_added: 2,
                customers_removed: 3,
            },
            ipv6: ProtectionDelta {
                addresses_added: "0".into(),
                addresses_removed: "340282366920938463463374607431768211456".into(),
                customers_added: 0,
                customers_removed: 1,
            },
            customers,
            omitted: 4,
        };
        let lines = protection_impact_lines(&impact);
        assert_eq!(
            lines[0],
            "Protection IPv4: addresses added 18446744073709551616, removed 65536; customers added 2, removed 3"
        );
        assert_eq!(
            lines[1],
            "Protection IPv6: addresses added 0, removed 340282366920938463463374607431768211456; customers added 0, removed 1"
        );
        assert!(lines[2].starts_with("Affected customers: "), "{lines:?}");
        assert!(!lines[2].contains('\u{1b}'), "{lines:?}");
        assert!(lines[2].contains("\\u{1b}"), "{lines:?}");
        assert!(!lines[2].contains('\n'), "{lines:?}");
        assert!(lines[2].contains("... (id\\nnext)"), "{lines:?}");
        assert!(!lines[2].contains(&long_name), "{lines:?}");
        assert!(lines[2].contains("Customer 9 (cust-9)"), "{lines:?}");
        assert!(!lines[2].contains("Customer 10"), "{lines:?}");
        assert_eq!(lines[3], "Affected customers omitted: 6");
    }

    #[test]
    fn manual_tcp_flags_are_sent_canonically_and_must_be_acknowledged() {
        let rule = manual_args(&[
            "203.0.113.10",
            "--protocol",
            "tcp",
            "--tcp-flags-set",
            "ack,syn",
            "--tcp-flags-not-set",
            "rst",
            "--ttl-seconds",
            "30",
            "--reason",
            "syn flood",
        ]);
        let flags = serde_json::json!({"set": ["syn", "ack"], "not_set": ["rst"]});
        let (path, body) = rule.request(false).unwrap();
        assert_eq!(path, "/v1/mitigations");
        assert_eq!(body["tcp_flags"], flags);
        let mut preview = serde_json::json!({"outcome": "admissible", "candidate": {"scope": {}}});
        // An older controller that ignored the field would admit a wider rule.
        assert!(require_manual_preview(&rule, &preview).is_err());
        preview["candidate"]["scope"]["tcp_flags"] = flags;
        require_manual_preview(&rule, &preview).unwrap();
        let plain = manual_args(&["203.0.113.10", "--ttl-seconds", "30", "--reason", "x"]);
        assert!(plain.request(false).unwrap().1.get("tcp_flags").is_none());
        for invalid in [
            &["203.0.113.10", "--tcp-flags-set", "synack"][..],
            &[
                "--source-only",
                "--scope",
                "TRANSIT",
                "--src-prefix",
                "198.51.100.0/24",
                "--tcp-flags-set",
                "syn",
            ],
        ] {
            let args = ["prefixdctl", "mitigations", "preview"]
                .into_iter()
                .chain(invalid.iter().copied())
                .chain(["--ttl-seconds", "30", "--reason", "x"]);
            assert!(Cli::try_parse_from(args).is_err(), "{invalid:?}");
        }
    }

    const WITHDRAW_ID: &str = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";
    const SHAPES: [(&str, &str); 3] = [
        (
            "203.0.113.10 --ttl-seconds 60 --reason test",
            "/v1/mitigations/preview",
        ),
        (
            "203.0.113.10 --scope TRANSIT --ttl-seconds 60 --reason test",
            "/v1/vpn/mitigations/preview",
        ),
        (
            "--source-only --scope TRANSIT --src-prefix 198.51.100.0/24 \
             --ttl-seconds 30 --reason test",
            "/v1/vpn/source-rules/preview",
        ),
    ];

    fn mitigation_fixture(id: &str, status: &str) -> serde_json::Value {
        serde_json::json!({
            "mitigation_id": id, "status": status, "customer_id": null,
            "victim_ip": "203.0.113.10", "vector": "manual", "action_type": "discard",
            "rate_bps": null, "created_at": "2026-01-18T10:30:00Z",
            "expires_at": "2026-01-18T11:30:00Z", "scope_hash": "scope"
        })
    }

    pub(super) async fn one_response_server(
        status: reqwest::StatusCode,
        body: serde_json::Value,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let app = axum::Router::new().fallback(
            move |method: axum::http::Method, uri: axum::http::Uri| {
                let (recorded, body) = (recorded.clone(), body.clone());
                async move {
                    recorded
                        .lock()
                        .unwrap()
                        .push(format!("{method} {}", uri.path()));
                    (status, axum::Json(body))
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, requests, server)
    }

    async fn run_diversion_withdraw(
        status: reqwest::StatusCode,
        body: serde_json::Value,
    ) -> (Result<(), CliError>, Vec<String>) {
        let (base, requests, server) = one_response_server(status, body).await;
        let client = Client::new(base, None).unwrap();
        let result = cmd_diversions(
            &client,
            DiversionCommands::Withdraw {
                id: uuid::Uuid::parse_str(WITHDRAW_ID).unwrap(),
                reason: "attack ended".into(),
            },
        )
        .await;
        server.abort();
        let _ = server.await;
        (result, requests.lock().unwrap().clone())
    }

    async fn assert_unconfirmed_diversion(status: reqwest::StatusCode, code: &str) {
        let body = serde_json::json!({
            "withdrawal": "not_saved",
            "code": code,
            "error": "operator detail",
        });
        let (result, _) = run_diversion_withdraw(status, body).await;
        let message = cli_error(result, 1);
        assert!(
            message.contains("diversion withdrawal outcome unknown"),
            "{message}"
        );
        assert!(!message.contains("saved nothing"), "{message}");
    }

    #[tokio::test]
    async fn diversion_withdrawal_cli_rejects_internal_error_at_501() {
        assert_unconfirmed_diversion(reqwest::StatusCode::NOT_IMPLEMENTED, "internal_error").await;
    }

    #[tokio::test]
    async fn diversion_withdrawal_cli_rejects_withdrawal_unknown_at_503() {
        assert_unconfirmed_diversion(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "withdrawal_unknown",
        )
        .await;
    }

    #[tokio::test]
    async fn diversion_withdrawal_cli_reads_the_saved_marker() {
        use reqwest::StatusCode;
        for (status, marker, code, exit, label) in [
            (
                StatusCode::BAD_REQUEST,
                "not_saved",
                "invalid_reason",
                6,
                "diversion withdrawal not saved",
            ),
            (
                StatusCode::CONFLICT,
                "pending",
                "conflict_scrubber_state",
                1,
                "diversion withdrawal pending",
            ),
            (
                StatusCode::CONFLICT,
                "not_saved",
                "conflict_scrubber_state",
                1,
                "diversion withdrawal not saved",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "pending",
                "fence_lost",
                1,
                "diversion withdrawal pending",
            ),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "unknown",
                "mutation_outcome_unknown",
                1,
                "diversion withdrawal outcome unknown",
            ),
            (
                StatusCode::CONFLICT,
                "pending",
                "conflict_wrong_pop",
                1,
                "diversion withdrawal pending",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "not_saved",
                "storage_unavailable",
                1,
                "diversion withdrawal not saved",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "unknown",
                "withdrawal_unknown",
                1,
                "diversion withdrawal outcome unknown",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "unknown",
                "fence_lost",
                1,
                "diversion withdrawal outcome unknown",
            ),
        ] {
            let body = serde_json::json!({
                "withdrawal": marker,
                "code": code,
                "error": "operator detail",
            });
            let (result, requests) = run_diversion_withdraw(status, body).await;
            let message = cli_error(result, exit);
            assert!(message.contains(label), "{message}");
            assert!(message.contains("operator detail"), "{message}");
            assert_eq!(
                requests,
                [format!("POST /v1/diversions/{WITHDRAW_ID}/withdraw")]
            );
        }

        // A response with no marker is never reported as a confirmed refusal.
        let body = serde_json::json!({"code":"mutation_outcome_unknown","error":"lost"});
        let (result, _) = run_diversion_withdraw(StatusCode::INTERNAL_SERVER_ERROR, body).await;
        let message = cli_error(result, 1);
        assert!(
            message.contains("diversion withdrawal outcome unknown"),
            "{message}"
        );

        // A `not_saved` marker without a recognized code is not trusted.
        for code in [serde_json::json!("no_such_code"), serde_json::Value::Null] {
            let body = serde_json::json!({
                "withdrawal": "not_saved",
                "code": code,
                "error": "operator detail",
            });
            let (result, _) = run_diversion_withdraw(StatusCode::CONFLICT, body).await;
            let message = cli_error(result, 1);
            assert!(
                message.contains("diversion withdrawal outcome unknown"),
                "{message}"
            );
        }

        // A missing `error` leaves no double space.
        let body = serde_json::json!({"withdrawal":"not_saved","code":"invalid_reason"});
        let (result, _) = run_diversion_withdraw(StatusCode::BAD_REQUEST, body).await;
        let message = cli_error(result, 6);
        assert!(
            message.contains("diversion withdrawal not saved: This attempt"),
            "{message}"
        );
        assert!(!message.contains("  "), "{message}");
    }

    /// A `2xx` whose body cannot be read may still have saved the withdrawal.
    #[tokio::test]
    async fn diversion_withdrawal_cli_reports_an_unreadable_accepted_answer_as_unknown() {
        let (base, server) = body_response_server(202, "Accepted", b"not json", 8, false).await;
        let client = Client::new(base, None).unwrap();
        let result = cmd_diversions(
            &client,
            DiversionCommands::Withdraw {
                id: uuid::Uuid::parse_str(WITHDRAW_ID).unwrap(),
                reason: "attack ended".into(),
            },
        )
        .await;
        server.abort();
        let message = result.unwrap_err().to_string();
        assert!(
            message.contains("diversion withdrawal outcome unknown (202 Accepted)"),
            "{message}"
        );
        assert!(
            message.contains("Check the diversions and audit"),
            "{message}"
        );
    }

    async fn run_mitigation_withdraw(
        status: reqwest::StatusCode,
        body: serde_json::Value,
    ) -> (Result<(), CliError>, Vec<String>) {
        run_mitigation_withdraw_as(WITHDRAW_ID, status, body).await
    }

    async fn run_mitigation_withdraw_as(
        id: &str,
        status: reqwest::StatusCode,
        body: serde_json::Value,
    ) -> (Result<(), CliError>, Vec<String>) {
        let (base, requests, server) = one_response_server(status, body).await;
        let client = Client::new(base, None).unwrap();
        let result =
            cmd_withdraw_mitigation(&client, id, "false positive".into(), OutputFormat::Table)
                .await;
        server.abort();
        let _ = server.await;
        (result, requests.lock().unwrap().clone())
    }

    fn cli_error(result: Result<(), CliError>, code: u8) -> String {
        let error = result.unwrap_err();
        assert_eq!(error.code(), code, "{error}");
        error.to_string()
    }

    async fn delete_error(client: &Client, path: &str) -> CliError {
        let resp = client.delete_change_response(path).await.unwrap();
        let status = resp.status();
        assert!(!status.is_success(), "expected an error response");
        let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
        safelist_unknown_outcome(status, &body, client.credential())
            .unwrap_or_else(|| http_error_from_body(client, status, &body))
    }

    #[tokio::test]
    async fn typed_error_credential_guidance_requires_an_auth_code() {
        for (code, hint) in [
            (Some("token_revoked"), true),
            (Some("validation_failed"), false),
            (Some("standby"), false),
            (None, false),
        ] {
            let mut body = serde_json::json!({"error": "same message"});
            if let Some(code) = code {
                body["code"] = code.into();
            }
            let (base, _, server) =
                one_response_server(reqwest::StatusCode::UNAUTHORIZED, body).await;
            let client = Client::new(base, None).unwrap();
            let error = client
                .get::<serde_json::Value>("/v1/events")
                .await
                .unwrap_err();
            server.abort();
            assert_eq!(error.code(), 4);
            assert_eq!(
                error.to_string().contains("set PREFIXD_TOKEN"),
                hint,
                "{code:?}"
            );
        }
    }

    #[tokio::test]
    async fn typed_error_preview_does_not_infer_a_lookup_failure_from_503() {
        for (status, outcome, code, exit, show) in [
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                Some("lookup_unavailable"),
                1,
                true,
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                Some("standby"),
                1,
                false,
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                None,
                1,
                false,
            ),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "refused",
                Some("quota_exceeded"),
                6,
                true,
            ),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "refused",
                Some("invalid_body"),
                6,
                false,
            ),
            (
                StatusCode::CONFLICT,
                "refused",
                Some("conflict_lifetime_state"),
                1,
                true,
            ),
            (StatusCode::NOT_FOUND, "refused", Some("not_found"), 5, true),
            (
                StatusCode::BAD_REQUEST,
                "refused",
                Some("malformed_json"),
                6,
                false,
            ),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "refused",
                Some("config_invalid"),
                6,
                false,
            ),
            // A code whose status does not match the response is no code.
            (
                StatusCode::CONFLICT,
                "refused",
                Some("quota_exceeded"),
                1,
                false,
            ),
            (StatusCode::OK, "admissible", Some("standby"), 1, false),
        ] {
            let mut body = serde_json::json!({"outcome":outcome,"failed_check":"timeout","reason":"check timed out"});
            if let Some(code) = code {
                body["code"] = code.into();
            }
            let (base, requests, server) = one_response_server(status, body).await;
            let client = Client::new(base, None).unwrap();
            let (shape, path) = SHAPES[0];
            let rule = manual_args(&shape.split_whitespace().collect::<Vec<_>>());
            let result = cmd_manual_mitigation(&client, rule, true, true).await;
            server.abort();
            let message = cli_error(result, exit);
            assert_eq!(message.contains("check timed out"), show, "{code:?}");
            assert_eq!(*requests.lock().unwrap(), [format!("POST {path}")]);
        }
    }

    #[tokio::test]
    async fn typed_error_withdrawal_requires_a_compatible_refusal_code() {
        for code in [
            Some("fence_lost"),
            Some("withdrawal_incomplete"),
            Some("invalid_reason"),
            Some("withdrawal_not_saved"),
            None,
        ] {
            let mut body = serde_json::json!({"withdrawal":"not_saved","error":"same detail"});
            if let Some(code) = code {
                body["code"] = code.into();
            }
            let (result, _) =
                run_mitigation_withdraw(reqwest::StatusCode::SERVICE_UNAVAILABLE, body).await;
            let message = cli_error(result, 1);
            assert_eq!(
                message.contains("withdrawal not saved"),
                code == Some("fence_lost"),
                "{code:?}"
            );
            assert_eq!(
                message.contains("outcome unknown"),
                code != Some("fence_lost"),
                "{code:?}"
            );
        }
    }

    /// Walks the server's `not_saved` set end to end, then every other code at
    /// every status a withdrawal can answer with.
    #[tokio::test]
    async fn withdrawal_refusals_match_the_server_not_saved_set() {
        use reqwest::StatusCode;
        for &code in ApiErrorCode::WITHDRAWAL_NOT_SAVED {
            let status = code.status();
            let body =
                serde_json::json!({"withdrawal":"not_saved","code":code,"error":"server detail"});
            let (result, _) = run_mitigation_withdraw(status, body).await;
            let message = cli_error(result, http_error_category(status).code());
            assert!(
                message.contains("withdrawal not saved") && !message.contains("outcome unknown"),
                "{code:?}: {message}"
            );
        }
        let statuses = [400, 401, 403, 404, 409, 422, 429, 500, 502, 503, 504];
        for &code in ApiErrorCode::ALL {
            for status in statuses.map(|status| StatusCode::from_u16(status).unwrap()) {
                let body = serde_json::json!({"withdrawal":"not_saved","code":code});
                let failure = HttpFailure::new(status, &body);
                let listed = ApiErrorCode::WITHDRAWAL_NOT_SAVED.contains(&code)
                    && code.allows_status(status)
                    && (code != ApiErrorCode::InternalError
                        || status == StatusCode::INTERNAL_SERVER_ERROR);
                assert_eq!(failure.confirms_refusal(), listed, "{code:?} at {status}");
            }
        }
        let failure = HttpFailure::new(
            StatusCode::CONFLICT,
            &serde_json::json!({"withdrawal":"not_saved","code":"conflict_from_a_newer_server"}),
        );
        assert!(!failure.confirms_refusal());
    }

    #[tokio::test]
    async fn manual_preview_refusals_show_check_and_reason_without_creating() {
        use reqwest::StatusCode;
        for (shape, path) in SHAPES {
            for create in [false, true] {
                for (status, code, check, reason) in [
                    (StatusCode::BAD_REQUEST, 6, "guardrails", "TTL too short"),
                    (
                        StatusCode::CONFLICT,
                        1,
                        "ownership",
                        "destination already owned",
                    ),
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        1,
                        "timeout",
                        "check timed out",
                    ),
                    (StatusCode::OK, 1, "capability", "unsupported scope"),
                ] {
                    let body = serde_json::json!({
                        "outcome": if status == StatusCode::SERVICE_UNAVAILABLE {"unavailable"} else {"refused"},
                        "code": match status {
                            StatusCode::BAD_REQUEST => "validation_failed",
                            StatusCode::CONFLICT => "conflict_active_mitigation",
                            StatusCode::SERVICE_UNAVAILABLE => "lookup_unavailable",
                            _ => "unsupported_flowspec_scope",
                        },
                        "failed_check": check, "reason": reason, "error": "private diagnostics"
                    });
                    let (base, requests, server) = one_response_server(status, body).await;
                    let client = Client::new(base, None).unwrap();
                    let rule = manual_args(&shape.split_whitespace().collect::<Vec<_>>());
                    let result = cmd_manual_mitigation(&client, rule, create, create).await;
                    server.abort();
                    let message = cli_error(result, code);
                    assert!(
                        message.contains(check) && message.contains(reason),
                        "{message}"
                    );
                    assert!(!message.contains("private diagnostics"));
                    assert_eq!(*requests.lock().unwrap(), [format!("POST {path}")]);
                }
            }
        }
    }

    #[tokio::test]
    async fn withdrawal_cli_requires_matching_terminal_200_and_reports_pending() {
        use reqwest::StatusCode;
        let done = mitigation_fixture(WITHDRAW_ID, "withdrawn");
        let (result, requests) = run_mitigation_withdraw(StatusCode::OK, done.clone()).await;
        result.unwrap();
        assert_eq!(
            requests,
            [format!("POST /v1/mitigations/{WITHDRAW_ID}/withdraw")]
        );
        let operation = "1f8c3d0e-2b4a-4c6d-8e0f-1a2b3c4d5e6f";
        let mut pending = serde_json::json!({
            "mitigation_id": WITHDRAW_ID, "status": "active", "withdrawal": "pending",
            "operation_id": operation, "requested_at": "2026-01-18T10:31:00Z",
            "actor": "alice", "reason": "false positive"
        });
        let (result, _) = run_mitigation_withdraw(StatusCode::ACCEPTED, pending.clone()).await;
        let message = cli_error(result, 1);
        for text in [
            operation,
            "Saved; prefixd retries",
            "Don't create the rule again",
            "Last known status: active",
        ] {
            assert!(message.contains(text), "{message}");
        }
        pending["operation_id"] = serde_json::Value::Null;
        for (status, body) in [
            (StatusCode::OK, mitigation_fixture(operation, "withdrawn")),
            (StatusCode::OK, mitigation_fixture(WITHDRAW_ID, "active")),
            (StatusCode::ACCEPTED, pending),
            (StatusCode::ACCEPTED, done.clone()),
            (StatusCode::CREATED, done),
        ] {
            let message = cli_error(run_mitigation_withdraw(status, body).await.0, 1);
            assert!(
                message.contains("unexpected withdrawal response"),
                "{message}"
            );
        }
    }

    #[tokio::test]
    async fn withdrawal_cli_accepts_hyphenless_ids_for_terminal_and_pending_answers() {
        use reqwest::StatusCode;
        let short = WITHDRAW_ID.replace('-', "");
        let done = mitigation_fixture(WITHDRAW_ID, "withdrawn");
        let (result, requests) = run_mitigation_withdraw_as(&short, StatusCode::OK, done).await;
        result.unwrap();
        assert_eq!(requests, [format!("POST /v1/mitigations/{short}/withdraw")]);
        let operation = "1f8c3d0e-2b4a-4c6d-8e0f-1a2b3c4d5e6f";
        let pending = serde_json::json!({
            "mitigation_id": WITHDRAW_ID, "status": "escalated", "withdrawal": "pending",
            "operation_id": operation, "requested_at": "2026-01-18T10:31:00Z",
            "actor": "alice", "reason": "false positive"
        });
        let (result, _) = run_mitigation_withdraw_as(&short, StatusCode::ACCEPTED, pending).await;
        let message = cli_error(result, 1);
        for text in [
            operation,
            "withdrawal pending for",
            "Saved; prefixd retries",
            "Last known status: escalated",
        ] {
            assert!(message.contains(text), "{message}");
        }
        let compact_returned = mitigation_fixture(&short, "withdrawn");
        let (result, _) = run_mitigation_withdraw(StatusCode::OK, compact_returned).await;
        result.unwrap();
    }

    #[tokio::test]
    async fn withdrawal_cli_reports_unknown_outcome_when_connection_closes_before_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            // The entire POST arrived, but the client receives no response.
        });
        let client = Client::new(format!("http://{addr}"), None).unwrap();
        let result =
            cmd_withdraw_mitigation(&client, WITHDRAW_ID, "over".into(), OutputFormat::Table).await;
        server.await.unwrap();
        let message = cli_error(result, 3);
        assert!(message.contains("request failed"), "{message}");
        assert!(message.contains("withdrawal outcome unknown"), "{message}");
        assert!(
            message.contains("Check pending withdrawals and audit before retrying"),
            "{message}"
        );
        assert!(message.contains("do not recreate the rule"), "{message}");
        assert!(!message.contains("not saved"), "{message}");
    }

    #[tokio::test]
    async fn withdrawal_cli_reports_unknown_outcome_for_unreadable_and_non_json_answers() {
        let raw = b"raw-server-detail";
        for (status, expected_exit, reason) in [
            (200u16, 3u8, "OK"),
            (202, 3, "Accepted"),
            (200, 1, "OK"),
            (202, 1, "Accepted"),
        ] {
            let content_length = if expected_exit == 3 { 100 } else { raw.len() };
            let (base, server) =
                body_response_server(status, reason, raw, content_length, false).await;
            let client = Client::new(base, None).unwrap();
            let result =
                cmd_withdraw_mitigation(&client, WITHDRAW_ID, "over".into(), OutputFormat::Table)
                    .await;
            server.abort();
            let _ = server.await;
            let message = cli_error(result, expected_exit);
            for text in [
                "withdrawal outcome unknown",
                "Check pending withdrawals and audit before retrying",
                "do not recreate the rule",
            ] {
                assert!(message.contains(text), "{status}: {message}");
            }
            if expected_exit == 3 {
                assert!(message.contains("request failed"), "{message}");
            } else {
                assert!(message.contains("parse error"), "{message}");
            }
            assert!(!message.contains("raw-server-detail"), "{message}");
            assert!(!message.contains("not saved"), "{message}");
        }
    }

    #[tokio::test]
    async fn withdrawal_cli_distinguishes_errors_and_refuses_unreadable_answers() {
        use reqwest::StatusCode;
        for (status, outcome, code, exit, label) in [
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "not_saved",
                "mutation_outcome_unknown",
                1,
                "withdrawal outcome unknown",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "unknown",
                "withdrawal_unknown",
                1,
                "withdrawal outcome unknown",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "not_saved",
                "storage_unavailable",
                1,
                "withdrawal not saved",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "not_saved",
                "standby",
                1,
                "withdrawal not saved",
            ),
            (
                StatusCode::CONFLICT,
                "not_saved",
                "conflict_wrong_pop",
                1,
                "withdrawal not saved",
            ),
            (
                StatusCode::BAD_REQUEST,
                "not_saved",
                "mitigation_not_active",
                6,
                "withdrawal not saved",
            ),
        ] {
            let body = serde_json::json!({"withdrawal": outcome, "code": code, "error": "operator detail"});
            let message = cli_error(run_mitigation_withdraw(status, body).await.0, exit);
            assert!(
                message.contains(label) && message.contains("operator detail"),
                "{message}"
            );
        }
        for (status, reason, exit) in [(202, "Accepted", 3), (503, "Service Unavailable", 1)] {
            let (base, server) =
                body_response_server(status, reason, b"raw-server-detail", 100, false).await;
            let client = Client::new(base, None).unwrap();
            let result =
                cmd_withdraw_mitigation(&client, WITHDRAW_ID, "over".into(), OutputFormat::Table)
                    .await;
            server.abort();
            let message = cli_error(result, exit);
            assert!(!message.contains("raw-server-detail") && !message.contains("not saved"));
        }
    }

    #[test]
    fn confirm_prompt_accepts_only_yes() {
        for (input, expected) in [
            ("y\n", true),
            ("YES\n", true),
            ("  Yes  \n", true),
            ("n\n", false),
            ("no\n", false),
            ("\n", false),
            ("", false),
        ] {
            let mut out = Vec::new();
            let accepted =
                confirm_prompt_from("Proceed? [y/N]: ", input.as_bytes(), &mut out).unwrap();
            assert_eq!(accepted, expected, "input={input:?}");
            assert_eq!(String::from_utf8(out).unwrap(), "Proceed? [y/N]: ");
        }
    }
}
