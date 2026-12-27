use once_cell::sync::Lazy;
use prometheus::core::Collector;
use prometheus::{
    Counter, CounterVec, Encoder, Gauge, GaugeVec, HistogramVec, TextEncoder, register_counter,
    register_counter_vec, register_gauge, register_gauge_vec, register_histogram_vec,
};

/// Running controller package version. Unlike operational samples, this is
/// present in enforced mode, dry run and standby.
pub static BUILD_INFO: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_build_info",
        "Running prefixd package version",
        &["version"]
    )
    .unwrap()
});

/// Event-rule refusal label values seeded at zero so the first refusal is
/// visible to increase().
const EVENT_QUOTA_TYPES: &[&str] = &[
    "customer",
    "pop",
    "global",
    "source_only",
    "prefix_customer",
    "blackhole_pop",
    "blackhole_global",
];
const EVENT_RULE_KINDS: &[&str] = &["fragment", "source_ports", "other"];
const EVENT_ACTIONS: &[&str] = &["police", "discard", "mark", "blackhole"];

pub static SCRUBBER_READY: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_scrubber_ready",
        "Fresh authenticated scrubber readiness by configured profile",
        &["profile"]
    )
    .unwrap()
});
pub static SCRUBBER_ARMED: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_scrubber_armed",
        "Explicit scrubber arm state by configured profile",
        &["profile"]
    )
    .unwrap()
});
pub static SCRUBBER_INTENTS: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_scrubber_intents",
        "Outstanding durable diversion intent, not router forwarding",
        &["profile", "status"]
    )
    .unwrap()
});
pub static SCRUBBER_LIFECYCLE_FAILURES: Lazy<Counter> = Lazy::new(|| {
    register_counter!(
        "prefixd_scrubber_lifecycle_failures_total",
        "Scrubber lifecycle operations or passes that could not be confirmed"
    )
    .unwrap()
});

pub(crate) static RUSTBGPD_READ_ABORTS: Lazy<CounterVec> = Lazy::new(|| {
    let aborts = register_counter_vec!(
        "prefixd_rustbgpd_read_aborts_total",
        "Paged rustbgpd read attempts aborted by a changed speaker view, by read and final walk outcome",
        &["read", "outcome"]
    )
    .unwrap();
    for read in [
        "ListFlowSpecRoutes",
        "GuardedListFlowSpecRoutes",
        "ListReceivedRoutes",
        "ListPathExportDispositions",
        "ListFlowSpecExportDispositions",
        "BatchListPathExportDispositions",
        "BatchListFlowSpecExportDispositions",
    ] {
        for outcome in ["failed", "recovered"] {
            aborts.with_label_values(&[read, outcome]);
        }
    }
    aborts
});

// Event metrics
pub static ATTACK_RULES_RENEWED: Lazy<Counter> = Lazy::new(|| {
    register_counter!(
        "prefixd_attack_rules_renewed_total",
        "Rule deadlines moved by acknowledged open attack renewals"
    )
    .unwrap()
});
pub static ATTACK_RENEWAL_FAILURES: Lazy<Counter> = Lazy::new(|| {
    register_counter!(
        "prefixd_attack_renewal_failures_total",
        "Failed open attack renewal passes, including unknown commit outcomes"
    )
    .unwrap()
});
pub static ATTACK_ALREADY_ENDED: Lazy<Counter> = Lazy::new(|| {
    register_counter!(
        "prefixd_attack_already_ended_total",
        "Bans recorded after the matching detector unban, excluding replays"
    )
    .unwrap()
});
pub static OUTGOING_ONLY: Lazy<Counter> = Lazy::new(|| {
    register_counter!(
        "prefixd_outgoing_only_total",
        "Bans recorded without a destination rule because traffic was outgoing only"
    )
    .unwrap()
});
const BUILTIN_SOURCES: &[&str] = &["fastnetmon", "fastnetmon-hostgroup", "alertmanager"];

static EVENTS_NOT_OWNED: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_events_not_owned_total",
        "Stored bans outside customer inventory",
        &["source"]
    )
    .unwrap()
});

pub(crate) fn count_not_owned(source: &str) {
    let label = if BUILTIN_SOURCES.contains(&source) {
        source
    } else {
        "other"
    };
    EVENTS_NOT_OWNED.with_label_values(&[label]).inc();
}

pub static EVENTS_INGESTED: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_events_ingested_total",
        "Total number of attack events ingested",
        &["source", "vector"]
    )
    .unwrap()
});

pub static EVENTS_REJECTED: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_events_rejected_total",
        "Total number of attack events rejected at ingest",
        &["source", "reason"]
    )
    .unwrap()
});

// Mitigation metrics
pub static MITIGATIONS_ACTIVE: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_mitigations_active",
        "Number of currently active mitigations",
        &["action_type", "pop"]
    )
    .unwrap()
});

/// Last complete leased-intent inventory; absent until a successful read.
pub static LEASED_MITIGATIONS_ACTIVE: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_leased_mitigations_active",
        "Active enforced mitigations under this controller's injection owner from the last successful inventory, not installed routes",
        &["pop"]
    ).unwrap()
});

/// Desired ordinary FlowSpec intent by bounded routing family, not installed routes.
pub static FLOWSPEC_ACTIVE_BY_FAMILY: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_flowspec_active_by_family",
        "Active desired FlowSpec mitigations by routing family, not speaker acceptance or router enforcement",
        &["family"]
    ).unwrap()
});

pub static MITIGATIONS_CREATED: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_mitigations_created_total",
        "Total number of mitigations created",
        &["action_type", "pop"]
    )
    .unwrap()
});

pub static MITIGATIONS_EXPIRED: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_mitigations_expired_total",
        "Total number of mitigations expired",
        &["action_type", "pop"]
    )
    .unwrap()
});

pub static MITIGATIONS_WITHDRAWN: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_mitigations_withdrawn_total",
        "Total number of mitigations withdrawn",
        &["action_type", "pop", "reason"]
    )
    .unwrap()
});

/// Detector unbans deferred to the mitigation's lowered expiry (ADR 036).
/// No `source` label, to keep cardinality bounded.
pub static UNBANS_DEFERRED: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_unbans_deferred_total",
        "Total detector unbans deferred inside the ban hold",
        &["pop"]
    )
    .unwrap()
});

// BGP metrics
pub static ANNOUNCEMENTS_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_announcements_total",
        "Total number of BGP announcements",
        &["backend", "status"]
    )
    .unwrap()
});

pub static ANNOUNCEMENTS_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "prefixd_announcements_latency_seconds",
        "BGP announcement latency in seconds",
        &["backend"],
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0]
    )
    .unwrap()
});

pub(crate) fn peer_metrics(backend: &str, peers: &[crate::bgp::PeerStatus]) -> GaugeVec {
    let gauge = GaugeVec::new(
        prometheus::Opts::new(
            "prefixd_bgp_session_up",
            "BGP session state (1 = established, 0 = down)",
        ),
        &["backend", "peer"],
    )
    .unwrap();
    let backend = backend_label(backend);
    for peer in peers {
        gauge
            .with_label_values(&[backend, &peer.name])
            .set(f64::from(peer.state.is_established()));
    }
    gauge
}

pub static SPEAKER_CAPABILITY: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_speaker_capability",
        "Selected speaker capability (1 = available, 0 = unsupported); not current health or router enforcement",
        &["backend", "capability"]
    )
    .unwrap()
});

/// Bound labels even when a third-party adapter supplies its own backend name.
pub fn backend_label(backend: &str) -> &'static str {
    match backend {
        "rustbgpd" => "rustbgpd",
        "gobgp" => "gobgp",
        "mock" => "mock",
        _ => "other",
    }
}

/// Cheap local capability reads only; a scrape never probes the speaker.
pub fn update_speaker_metrics(speaker: &dyn crate::bgp::FlowSpecAnnouncer) {
    let backend = backend_label(speaker.backend());
    for status in ["announced", "withdrawn"] {
        ANNOUNCEMENTS_TOTAL.with_label_values(&[backend, status]);
    }
    ANNOUNCEMENTS_LATENCY.with_label_values(&[backend]);
    let capabilities = speaker.capabilities();
    for (capability, available) in [
        ("rule_reader", capabilities.rule_reader),
        ("peer_observer", capabilities.peer_observer),
        ("daemon_health", capabilities.daemon_health),
        ("blackhole", capabilities.blackhole),
        ("blackhole_lease", capabilities.blackhole_lease),
        ("blackhole_export", capabilities.blackhole_export),
        ("flowspec_export", capabilities.flowspec_export),
        (
            "flowspec_source_prefix",
            capabilities.flowspec_match.source_prefix,
        ),
        (
            "flowspec_source_ports",
            capabilities.flowspec_match.source_ports,
        ),
        ("flowspec_icmp_type", capabilities.flowspec_match.icmp_type),
        ("flowspec_icmp_code", capabilities.flowspec_match.icmp_code),
        ("flowspec_fragment", capabilities.flowspec_match.fragment),
        (
            "flowspec_packet_length",
            capabilities.flowspec_match.packet_length,
        ),
        ("flowspec_tcp_flags", capabilities.flowspec_match.tcp_flags),
    ] {
        SPEAKER_CAPABILITY
            .with_label_values(&[backend, capability])
            .set(f64::from(u8::from(available)));
    }
}

// Guardrail metrics
pub static GUARDRAIL_REJECTIONS: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_guardrail_rejections_total",
        "Total number of guardrail rejections",
        &["reason"]
    )
    .unwrap()
});

/// Bounded rule categories; exact scopes belong in responses and audit entries.
pub static EVENT_RULE_QUOTA_REJECTIONS: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_event_rule_quota_rejections_total",
        "Event rules refused by active quotas, by quota, match kind and action",
        &["quota_type", "rule_kind", "action_type"]
    )
    .unwrap()
});

// Observe mode (ADR 044). Playbook names stay in the API, not in labels.
pub static PLAYBOOKS_OBSERVING: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "prefixd_playbooks_observing",
        "Loaded playbooks that only observe and install no rules"
    )
    .unwrap()
});
pub static OBSERVED_RULES: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_observed_rules_total",
        "Rules recorded for observing playbooks, by result; none was installed",
        &["result"]
    )
    .unwrap()
});
pub static OBSERVATIONS_DROPPED: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_observations_dropped_total",
        "Bans and unbans not recorded for observing playbooks; real rules are unaffected",
        &["reason"]
    )
    .unwrap()
});
pub static OBSERVATION_QUEUE: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "prefixd_observation_queue_length",
        "Bans and unbans waiting to be recorded for observing playbooks"
    )
    .unwrap()
});

// Controller fence metrics (ADR 027)
pub static CONTROLLER_FENCE_ACTIVE: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "prefixd_controller_fence_active",
        "1 while this controller holds its POP's fence and may mutate the speaker, 0 in standby"
    )
    .unwrap()
});

/// 1 when enforced detector blackholes run without the rustbgpd injection lease (ADR 027).
pub static BLACKHOLE_DETECTOR_UNLEASED: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "prefixd_blackhole_detector_unleased",
        "1 when enforced detector blackholes run without the rustbgpd injection lease and can outlive a stopped controller"
    )
    .unwrap()
});

/// Unleased admissions that replaced an untracked local route, by configured POP.
pub static BLACKHOLE_REPLACED: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_blackhole_replaced_total",
        "Unleased blackhole admissions that replaced an untracked local route, by POP",
        &["pop"]
    )
    .unwrap()
});

/// Injection lease renewals by result: success, not_live (FAILED_PRECONDITION) or error (ADR 027).
pub static INJECTION_LEASE_RENEWALS: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_injection_lease_renewals_total",
        "RenewLease results for this controller's injection owner: success, not_live or error",
        &["result"]
    )
    .unwrap()
});

pub static INJECTION_LEASE_RENEWAL_OVERDUE: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "prefixd_injection_lease_renewal_overdue",
        "1 when renewal is stopped, no generation is held, or two renewal intervals passed since the last live lease observation; refreshed at scrape time"
    ).unwrap()
});

/// Refreshes the independent overdue alarm. The one-hot injection lease state
/// series is built from a single keeper snapshot per collection in
/// `gather_controller_metrics`, never from a shared mutable vector.
pub fn update_lease_metrics(lease: Option<&crate::domain::LeaseKeeper>) {
    INJECTION_LEASE_RENEWAL_OVERDUE.set(f64::from(u8::from(
        lease.is_some_and(|lease| lease.renewal_overdue()),
    )));
}

/// Established-peer export dispositions summed over active enforced blackholes,
/// from the last reconciliation pass. Committed is Adj-RIB-Out, not enforcement.
pub static BLACKHOLE_EXPORT_PEERS: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_blackhole_export_peers",
        "Established-peer export dispositions (committed, withheld, pending) summed over active blackholes; committed means the peer's Adj-RIB-Out, not router enforcement",
        &["disposition"]
    )
    .unwrap()
});

/// Active enforced blackholes committed to no Established peer, by bounded reason.
pub static BLACKHOLE_UNEXPORTED: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_blackhole_unexported",
        "Active blackholes the speaker committed to no Established peer at the last reconciliation pass, by reason",
        &["reason"]
    )
    .unwrap()
});

/// Active enforced blackholes whose export read failed at the last pass.
pub static BLACKHOLE_EXPORT_READ_ERRORS: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "prefixd_blackhole_export_read_errors",
        "Blackhole export read failures; unknown inventory counts retained rules or one inventory-level failure before any keys are known"
    )
    .unwrap()
});

/// Established-peer dispositions of active FlowSpec rules, excluding recorded dry-run intent.
pub static FLOWSPEC_EXPORT_PEERS: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_flowspec_export_peers",
        "Established-peer export dispositions of active FlowSpec rules excluding recorded dry-run intent; committed means Adj-RIB-Out, not enforcement",
        &["disposition"]
    ).unwrap()
});

/// FlowSpec rules committed to no Established peer, by the closed reason set.
pub static FLOWSPEC_UNEXPORTED: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_flowspec_unexported",
        "Active FlowSpec rules committed to no Established peer at the last reconciliation pass, by reason",
        &["reason"]
    ).unwrap()
});

/// Failed FlowSpec export reads in the last pass: current export is unknown.
pub static FLOWSPEC_EXPORT_READ_ERRORS: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "prefixd_flowspec_export_read_errors",
        "FlowSpec export read failures; unknown inventory counts retained rules or one inventory-level failure before any keys are known"
    )
    .unwrap()
});

/// Publish only evidence belonging to the held ownership epoch. The caller keeps
/// the fence read lock through publication and, for HTTP, encoding the scrape.
pub fn update_export_metrics(state: &crate::state::AppState, epoch: Option<u64>) {
    for (store, peers, unexported, errors) in [
        (
            &state.export_evidence,
            &*BLACKHOLE_EXPORT_PEERS,
            &*BLACKHOLE_UNEXPORTED,
            &*BLACKHOLE_EXPORT_READ_ERRORS,
        ),
        (
            &state.flowspec_export_evidence,
            &*FLOWSPEC_EXPORT_PEERS,
            &*FLOWSPEC_UNEXPORTED,
            &*FLOWSPEC_EXPORT_READ_ERRORS,
        ),
    ] {
        let summary = store.current_summary(epoch);
        for disposition in crate::bgp::ExportDisposition::ALL {
            peers
                .with_label_values(&[disposition.as_str()])
                .set(summary.counts.get(disposition) as f64);
        }
        for reason in crate::domain::UNEXPORTED_REASONS {
            let count = summary
                .unexported
                .iter()
                .filter(|route| route.warning.reason == reason)
                .count();
            unexported.with_label_values(&[reason]).set(count as f64);
        }
        errors.set(summary.errors as f64);
    }
}

// Reconciliation metrics
pub static RECONCILIATION_RUNS: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_reconciliation_runs_total",
        "Total number of reconciliation loop runs",
        &["status"]
    )
    .unwrap()
});

pub static RECONCILIATION_REPAIRS: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_reconciliation_repairs_total",
        "Missing or differing-action local announcement repair attempts, by RPC outcome (not router enforcement)",
        &["status"]
    )
    .unwrap()
});

pub static LEASE_READDS: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_lease_readds_total",
        "Leased local announcements sent again although the speaker already held them unchanged, by RPC outcome; not repairs",
        &["status"]
    )
    .unwrap()
});

/// Serializes unit tests that assert on these process-global series.
#[cfg(test)]
pub(crate) static METRICS_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub static UNKNOWN_LOCAL_ROUTES: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_unknown_local_routes",
        "Local speaker routes prefixd does not own, reported and never modified, from the last successful read",
        &["kind"]
    )
    .unwrap()
});

pub static RECONCILIATION_ACTIVE_COUNT: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_reconciliation_active_count",
        "Number of active mitigations seen during last reconciliation",
        &["pop"]
    )
    .unwrap()
});

// Config reload metrics
pub static CONFIG_RELOADS: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_config_reload_total",
        "Total number of configuration reloads",
        &["status"]
    )
    .unwrap()
});

// Escalation metrics
pub static ESCALATIONS_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_escalations_total",
        "Total number of mitigations escalated",
        &["from_action", "to_action", "pop"]
    )
    .unwrap()
});

// Database metrics
pub static ROW_PARSE_ERRORS: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_db_row_parse_errors_total",
        "Count of database rows that failed to parse",
        &["table"]
    )
    .unwrap()
});

// Database pool metrics
pub static DB_POOL_SIZE: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_db_pool_connections",
        "Database connection pool size",
        &["state"]
    )
    .unwrap()
});

// HTTP metrics
pub static HTTP_REQUESTS_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_http_requests_total",
        "Total HTTP requests",
        &["method", "route", "status_class"]
    )
    .unwrap()
});

pub static HTTP_REQUEST_DURATION: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "prefixd_http_request_duration_seconds",
        "HTTP request duration in seconds",
        &["method", "route", "status_class"],
        vec![
            0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0
        ]
    )
    .unwrap()
});

pub static HTTP_RATE_LIMITED: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_http_rate_limited_total",
        "HTTP requests rejected with 429 by the rate limiter, by request class",
        &["class"]
    )
    .unwrap()
});

pub static HTTP_IN_FLIGHT: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_http_in_flight_requests",
        "In-flight HTTP requests",
        &["method", "route"]
    )
    .unwrap()
});

// ── Correlation engine metrics ─────────────────────────────────────────

/// Total signal groups created, by status and vector.
pub static SIGNAL_GROUPS_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_signal_groups_total",
        "Total number of signal groups created",
        &["status", "vector"]
    )
    .unwrap()
});

/// Histogram of source count per signal group (observed when group resolves/expires).
pub static SIGNAL_GROUP_SOURCES: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "prefixd_signal_group_sources",
        "Number of distinct sources per signal group",
        &["vector"],
        vec![1.0, 2.0, 3.0, 4.0, 5.0, 8.0, 10.0]
    )
    .unwrap()
});

/// Histogram of derived confidence values per signal group.
pub static CORRELATION_CONFIDENCE: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "prefixd_correlation_confidence",
        "Derived confidence of signal groups",
        &["vector"],
        vec![0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
    )
    .unwrap()
});

/// Counter for signal groups that met corroboration requirements.
pub static CORROBORATION_MET_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_corroboration_met_total",
        "Total signal groups that met corroboration requirements",
        &["vector"]
    )
    .unwrap()
});

/// Counter for signal groups that expired without meeting corroboration.
pub static CORROBORATION_TIMEOUT_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_corroboration_timeout_total",
        "Total signal groups that expired without meeting corroboration",
        &["vector"]
    )
    .unwrap()
});

/// Counter for corroborating signals ingested (before any match check).
pub static CORROBORATOR_INGESTED_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_corroborator_ingested_total",
        "Total corroborating signals ingested via /v1/signals/corroborator",
        &["source"]
    )
    .unwrap()
});

/// Counter for corroborating signals successfully attached to a signal group,
/// either immediately at ingest or later by cache drain.
pub static CORROBORATOR_ATTACHED_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_corroborator_attached_total",
        "Total corroborating signals attached to a signal group",
        &["source"]
    )
    .unwrap()
});

/// Counter for corroborating signals that expired without ever attaching
/// to a signal group (swept by the cache reaper).
pub static CORROBORATOR_EXPIRED_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "prefixd_corroborator_expired_total",
        "Corroborating signals removed by cache sweep without ever attaching",
        &["source"]
    )
    .unwrap()
});

/// Currently-cached, unattached, unexpired corroborating signals by source.
/// Updated by the reconcile loop every tick after the sweep. Operators can
/// alert on this gauge growing without bound (e.g. a source posting heavily
/// while no matching primary event ever lands).
pub static CORROBORATOR_CACHE_SIZE: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "prefixd_corroborator_cache_size",
        "Currently-cached unattached corroborating signals, by source",
        &["source"]
    )
    .unwrap()
});

/// Counter of confidence-decay refresh sweeps performed by the
/// reconciliation loop (one sample per tick, regardless of how many groups
/// were refreshed). Useful as a heartbeat for ADR 022 plumbing.
pub static SIGNAL_GROUP_DECAY_REFRESHES_TOTAL: Lazy<Counter> = Lazy::new(|| {
    register_counter!(
        "prefixd_signal_group_decay_refreshes_total",
        "Number of reconcile-loop ticks that refreshed decayed confidence for open signal groups"
    )
    .unwrap()
});

/// A fresh injection lease state vector owned by one collection. Scrapes never
/// share it with each other or with a publisher.
fn lease_state_gauge() -> GaugeVec {
    GaugeVec::new(
        prometheus::Opts::new(
            "prefixd_injection_lease_state",
            "1 for this controller's current injection lease state (none, live, renewal_failing, estimate_lapsed, expired, unknown, not_renewing, standby), 0 for the others",
        ),
        &["state"],
    )
    .expect("valid lease state gauge")
}

/// Write every state label from one snapshot: always one-hot, and all zero
/// when no keeper is configured.
fn write_lease_state(
    gauge: &GaugeVec,
    current: Option<crate::domain::LeaseState>,
    labels: &[crate::domain::LeaseState],
) {
    for &state in labels {
        gauge
            .with_label_values(&[state.as_str()])
            .set(f64::from(u8::from(Some(state) == current)));
    }
}

fn lease_state_family(
    current: Option<crate::domain::LeaseState>,
) -> prometheus::proto::MetricFamily {
    let gauge = lease_state_gauge();
    write_lease_state(&gauge, current, &crate::domain::LeaseState::ALL);
    let mut families = gauge.collect();
    families
        .pop()
        .expect("lease state gauge exports one family")
}

/// Construct once per successful read, never mutate a published vector.
pub(crate) fn token_expiry_metrics(counts: crate::db::TokenExpiryCounts) -> GaugeVec {
    let expiry = GaugeVec::new(
        prometheus::Opts::new(
            "prefixd_api_token_expiry_count",
            "Unrevoked API tokens expiring within 14 days or expired in the last 14 days",
        ),
        &["scope", "window"],
    )
    .expect("valid API token expiry gauge");
    for (window, values) in [
        ("soon", counts.soon),
        ("expired_recent_use", counts.expired_recent_use),
        ("expired_other", counts.expired_other),
    ] {
        for (scope, count) in crate::db::TokenExpiryCounts::SCOPES.into_iter().zip(values) {
            expiry
                .with_label_values(&[scope.as_str(), window])
                .set(count as f64);
        }
    }
    expiry
}

/// Append only observed samples to this scrape. Registering zero-initialized
/// global gauges would invent successes before the first read and on takeover.
pub(crate) fn gather_controller_metrics(
    state: &crate::state::AppState,
    epoch: Option<u64>,
) -> String {
    use crate::scheduler::operations::{SpeakerSample, freshness};
    use prometheus::proto::{Gauge, Metric, MetricFamily, MetricType};

    CONTROLLER_FENCE_ACTIVE.set(f64::from(epoch.is_some()));
    let mut families = prometheus::gather();
    // Sample the keeper once, then build this scrape's own series from that
    // snapshot. Overlapping scrapes and state transitions cannot share or
    // interleave label writes.
    let lease_state = state
        .lease
        .as_deref()
        .map(|lease| lease.metric_state(epoch));
    families.push(lease_state_family(lease_state));
    if let Some(epoch) = epoch {
        use crate::domain::{WatchLiveness, WatchTraffic};
        let counts = state
            .detector_watches
            .counts_under_fence(&state.fence, epoch);
        let mut publish = |name, help, samples: &mut dyn Iterator<Item = (&'static str, usize)>| {
            let gauge = GaugeVec::new(prometheus::Opts::new(name, help), &["state"])
                .expect("valid detector state gauge");
            for (label, count) in samples {
                gauge.with_label_values(&[label]).set(count as f64);
            }
            families.extend(gauge.collect());
        };
        publish(
            "prefixd_detector_watches",
            "Detector watches by heartbeat state",
            &mut WatchLiveness::ALL
                .iter()
                .map(|s| (s.as_str(), counts.live[*s as usize])),
        );
        publish(
            "prefixd_detector_traffic",
            "Traffic-enabled detector watches by counter state",
            &mut WatchTraffic::ALL
                .iter()
                .filter(|&&s| s != WatchTraffic::NotMonitored)
                .map(|s| (s.as_str(), counts.traffic[*s as usize])),
        );
    }
    let mut gauge = |name: &str, help: &str, value: f64| {
        let mut sample = Gauge::default();
        sample.set_value(value);
        let mut metric = Metric::default();
        metric.set_gauge(sample);
        let mut family = MetricFamily::default();
        family.set_name(name.into());
        family.set_help(help.into());
        family.set_field_type(MetricType::GAUGE);
        family.set_metric(vec![metric]);
        families.push(family);
    };
    let draining = state.is_shutting_down();
    gauge(
        "prefixd_controller_draining",
        "1 after shutdown was requested, 0 otherwise",
        f64::from(draining),
    );
    gauge(
        "prefixd_operational_monitoring_enabled",
        "1 in enforced mode outside shutdown, 0 otherwise",
        f64::from(!draining && !state.is_dry_run()),
    );
    gauge(
        "prefixd_observation_freshness_seconds",
        "Maximum gap between consecutive pass or peer observations",
        freshness(state).as_secs_f64(),
    );
    if epoch.is_some() {
        gauge(
            "prefixd_operational_active_seconds",
            "Seconds since this controller acquired the fence",
            state.fence.active_duration().as_secs_f64(),
        );
    }
    let snapshot = state.observations.current(epoch);
    if let Some(ok) = snapshot.sample_success {
        gauge(
            "prefixd_withdrawal_sample_success",
            "1 if the latest pending withdrawal read succeeded",
            f64::from(ok),
        );
    }
    if let Some(backlog) = snapshot.backlog {
        gauge(
            "prefixd_withdrawal_last_success_timestamp_seconds",
            "Unix time of last successful pending withdrawal read",
            backlog.timestamp as f64,
        );
        gauge(
            "prefixd_withdrawals_pending",
            "Pending requests at the last successful read",
            backlog.pending as f64,
        );
        if let Some(age) = backlog.oldest_seconds {
            gauge(
                "prefixd_withdrawal_oldest_age_seconds",
                "Oldest pending age at the last successful post-pass read, zero if empty",
                age,
            );
        }
    }
    macro_rules! stream {
        ($prefix:literal, $stream:expr) => {{
            let stream = $stream;
            gauge(
                concat!($prefix, "_last_completed_timestamp_seconds"),
                "Unix time of latest completion",
                stream.completed as f64,
            );
            gauge(
                concat!($prefix, "_consecutive_failures"),
                "Consecutive failed completions since success or fence acquisition",
                stream.failures as f64,
            );
            gauge(
                concat!($prefix, "_failure_span_seconds"),
                "Elapsed time between first and latest consecutive failure",
                stream.failure_span(),
            );
        }};
    }
    if let Some(sample) = snapshot.speaker {
        gauge(
            "prefixd_speaker_observation_supported",
            "1 if session observation was supported on the latest attempt",
            f64::from(matches!(sample, SpeakerSample::Observed(_))),
        );
        match sample {
            SpeakerSample::Unsupported(now) => gauge(
                "prefixd_speaker_observation_last_completed_timestamp_seconds",
                "Unix time of latest completion",
                now as f64,
            ),
            SpeakerSample::Observed(observation) => {
                stream!("prefixd_speaker_observation", observation)
            }
        }
    }
    if let Some(run) = snapshot.reconciliation {
        stream!("prefixd_reconciliation", run);
    }
    let monitor_tokens = epoch.is_some()
        && !draining
        && state.settings.http.auth.mode == crate::config::AuthMode::Credentials;
    gauge(
        "prefixd_api_token_expiry_monitoring_enabled",
        "1 on an active credentials controller outside shutdown",
        f64::from(monitor_tokens),
    );
    if monitor_tokens {
        if let Some(ok) = snapshot.token_expiry_ok {
            gauge(
                "prefixd_api_token_expiry_sample_success",
                "1 if the latest API token expiry read succeeded",
                f64::from(ok),
            );
        }
        if let Some(sample) = &snapshot.token_expiry {
            gauge(
                "prefixd_api_token_expiry_last_success_timestamp_seconds",
                "Unix time sampled by the last successful API token expiry read",
                sample.timestamp as f64,
            );
        }
    }
    if let Some(ok) = snapshot.quota_read_ok {
        gauge(
            "prefixd_quota_read_ok",
            "1 if the latest active quota usage read succeeded",
            f64::from(ok),
        );
    }
    if let Some(sample) = snapshot.quota {
        gauge(
            "prefixd_quota_last_success_timestamp_seconds",
            "Unix time of the last successful active quota usage read",
            sample.timestamp as f64,
        );
        let usage = prometheus::GaugeVec::new(
            prometheus::Opts::new(
                "prefixd_quota_usage",
                "Active quota usage from the last successful read, using admission predicates",
            ),
            &["quota_type", "pop"],
        )
        .expect("valid quota usage gauge");
        let limit = prometheus::GaugeVec::new(
            prometheus::Opts::new(
                "prefixd_quota_limit",
                "Configured active quota limit at scrape time",
            ),
            &["quota_type", "pop"],
        )
        .expect("valid quota limit gauge");
        let add = |quota_type: &str, pop: &str, current: u32, max: u32| {
            usage
                .with_label_values(&[quota_type, pop])
                .set(f64::from(current));
            limit
                .with_label_values(&[quota_type, pop])
                .set(f64::from(max));
        };
        add(
            "pop",
            &state.settings.pop,
            sample.usage.flowspec_pop,
            state.settings.quotas.max_active_per_pop,
        );
        add(
            "global",
            "",
            sample.usage.flowspec_global,
            state.settings.quotas.max_active_global,
        );
        if state.settings.blackhole.enabled {
            add(
                "blackhole_pop",
                &state.settings.pop,
                sample.usage.blackhole_pop,
                state.settings.blackhole.max_active_per_pop,
            );
            add(
                "blackhole_global",
                "",
                sample.usage.blackhole_global,
                state.settings.blackhole.max_active_global,
            );
        }
        families.extend(usage.collect());
        families.extend(limit.collect());
    }
    if monitor_tokens && let Some(sample) = snapshot.token_expiry {
        families.extend(sample.counts.collect());
    }
    if let Some(peers) = snapshot.peers {
        families.extend(peers.collect());
    }
    // Absent until read and after a failed read, so 0 always means "read as active".
    if let Some(sample) = snapshot.automation {
        let gauge = prometheus::GaugeVec::new(
            prometheus::Opts::new(
                "prefixd_automation_paused",
                "1 while automatic mitigations are paused at this POP, 0 when the last read found them active",
            ),
            &["pop"],
        )
        .expect("valid automation gauge");
        gauge
            .with_label_values(&[&state.settings.pop])
            .set(f64::from(sample.paused));
        families.extend(gauge.collect());
    }
    // Absent until read and after a failed read: 0 always means "none open".
    if let Some(counts) = snapshot.attacks {
        let gauge = prometheus::GaugeVec::new(
            prometheus::Opts::new(
                "prefixd_open_attacks",
                "Open attacks at this POP by the state of their rules, from the last read",
            ),
            &["pop", "coverage"],
        )
        .expect("valid open attacks gauge");
        for (coverage, count) in counts {
            gauge
                .with_label_values(&[state.settings.pop.as_str(), coverage.as_str()])
                .set(count as f64);
        }
        families.extend(gauge.collect());
    }
    encode_metrics(&families)
}

/// Generate Prometheus metrics output
pub fn gather_metrics() -> String {
    encode_metrics(&prometheus::gather())
}

fn encode_metrics(metric_families: &[prometheus::proto::MetricFamily]) -> String {
    let encoder = TextEncoder::new();
    let mut buffer = Vec::new();
    encoder.encode(metric_families, &mut buffer).unwrap();
    String::from_utf8(buffer).unwrap()
}

/// Initialize all metrics (forces lazy statics to be created). The configured
/// POP's replacement counter is exported at zero so increase() sees its first
/// replacement.
pub fn init_metrics(pop: &str) {
    // Touch all lazy statics to initialize them
    std::sync::LazyLock::force(&crate::alerting::ALERTS_SENT);
    std::sync::LazyLock::force(&crate::alerting::ALERTS_DROPPED);
    for destination in crate::alerting::DESTINATION_TYPES {
        crate::alerting::ALERTS_DROPPED.with_label_values(&[destination]);
        crate::alerting::ALERTS_SENT.with_label_values(&[*destination, "error"]);
    }
    BUILD_INFO
        .with_label_values(&[env!("CARGO_PKG_VERSION")])
        .set(1.0);
    Lazy::force(&RUSTBGPD_READ_ABORTS);
    Lazy::force(&EVENTS_INGESTED);
    Lazy::force(&OUTGOING_ONLY);
    Lazy::force(&ATTACK_ALREADY_ENDED);
    // Give increase() a baseline before the first missing prefix is reported.
    for source in BUILTIN_SOURCES.iter().copied().chain(["other"]) {
        EVENTS_NOT_OWNED.with_label_values(&[source]);
    }
    Lazy::force(&EVENTS_REJECTED);
    Lazy::force(&MITIGATIONS_ACTIVE);
    Lazy::force(&LEASED_MITIGATIONS_ACTIVE);
    Lazy::force(&FLOWSPEC_ACTIVE_BY_FAMILY);
    Lazy::force(&MITIGATIONS_CREATED);
    Lazy::force(&MITIGATIONS_EXPIRED);
    Lazy::force(&MITIGATIONS_WITHDRAWN);
    Lazy::force(&UNBANS_DEFERRED);
    Lazy::force(&ANNOUNCEMENTS_TOTAL);
    Lazy::force(&ANNOUNCEMENTS_LATENCY);
    Lazy::force(&SPEAKER_CAPABILITY);
    Lazy::force(&GUARDRAIL_REJECTIONS);
    Lazy::force(&EVENT_RULE_QUOTA_REJECTIONS);
    for quota_type in EVENT_QUOTA_TYPES {
        for rule_kind in EVENT_RULE_KINDS {
            for action_type in EVENT_ACTIONS {
                EVENT_RULE_QUOTA_REJECTIONS.with_label_values(&[
                    quota_type,
                    rule_kind,
                    action_type,
                ]);
            }
        }
    }
    Lazy::force(&PLAYBOOKS_OBSERVING);
    for result in crate::domain::ObservedResult::ALL {
        OBSERVED_RULES.with_label_values(&[result.as_str()]);
    }
    for reason in ["queue_full", "too_large", "failed", "stale_turn"] {
        OBSERVATIONS_DROPPED.with_label_values(&[reason]);
    }
    Lazy::force(&OBSERVATION_QUEUE);
    Lazy::force(&CONTROLLER_FENCE_ACTIVE);
    Lazy::force(&BLACKHOLE_DETECTOR_UNLEASED);
    BLACKHOLE_REPLACED.with_label_values(&[pop]);
    for result in ["success", "not_live", "error"] {
        INJECTION_LEASE_RENEWALS.with_label_values(&[result]);
    }
    Lazy::force(&INJECTION_LEASE_RENEWAL_OVERDUE);
    for disposition in crate::bgp::ExportDisposition::ALL {
        BLACKHOLE_EXPORT_PEERS.with_label_values(&[disposition.as_str()]);
        FLOWSPEC_EXPORT_PEERS.with_label_values(&[disposition.as_str()]);
    }
    for reason in crate::domain::UNEXPORTED_REASONS {
        BLACKHOLE_UNEXPORTED.with_label_values(&[reason]);
        FLOWSPEC_UNEXPORTED.with_label_values(&[reason]);
    }
    Lazy::force(&BLACKHOLE_EXPORT_READ_ERRORS);
    Lazy::force(&FLOWSPEC_EXPORT_READ_ERRORS);
    Lazy::force(&ATTACK_RULES_RENEWED);
    Lazy::force(&ATTACK_RENEWAL_FAILURES);
    Lazy::force(&RECONCILIATION_RUNS);
    Lazy::force(&RECONCILIATION_REPAIRS);
    Lazy::force(&LEASE_READDS);
    for status in ["success", "error"] {
        RECONCILIATION_RUNS.with_label_values(&[status]);
        RECONCILIATION_REPAIRS.with_label_values(&[status]);
        LEASE_READDS.with_label_values(&[status]);
    }
    Lazy::force(&RECONCILIATION_ACTIVE_COUNT);
    Lazy::force(&UNKNOWN_LOCAL_ROUTES);
    Lazy::force(&CONFIG_RELOADS);
    Lazy::force(&ESCALATIONS_TOTAL);
    Lazy::force(&ROW_PARSE_ERRORS);
    Lazy::force(&DB_POOL_SIZE);
    Lazy::force(&HTTP_REQUESTS_TOTAL);
    Lazy::force(&HTTP_REQUEST_DURATION);
    Lazy::force(&HTTP_IN_FLIGHT);
    for class in crate::api::ratelimit::RateLimitClass::ALL {
        HTTP_RATE_LIMITED.with_label_values(&[class.as_str()]);
    }
    // Correlation engine metrics
    Lazy::force(&SIGNAL_GROUPS_TOTAL);
    Lazy::force(&SIGNAL_GROUP_SOURCES);
    Lazy::force(&CORRELATION_CONFIDENCE);
    Lazy::force(&CORROBORATION_MET_TOTAL);
    Lazy::force(&CORROBORATION_TIMEOUT_TOTAL);
    Lazy::force(&CORROBORATOR_INGESTED_TOTAL);
    Lazy::force(&CORROBORATOR_ATTACHED_TOTAL);
    Lazy::force(&CORROBORATOR_EXPIRED_TOTAL);
    Lazy::force(&CORROBORATOR_CACHE_SIZE);
    Lazy::force(&SIGNAL_GROUP_DECAY_REFRESHES_TOTAL);
}

/// Update database pool metrics from sqlx pool stats
pub fn update_db_pool_metrics(pool: &sqlx::PgPool) {
    let size = pool.size() as f64;
    let idle = pool.num_idle() as f64;
    let active = size - idle;
    DB_POOL_SIZE.with_label_values(&["active"]).set(active);
    DB_POOL_SIZE.with_label_values(&["idle"]).set(idle);
    DB_POOL_SIZE.with_label_values(&["total"]).set(size);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::{FlowSpecAnnouncer, FlowSpecWriter, MockAnnouncer};

    fn assert_one_hot(text: &str, expected: crate::domain::LeaseState) {
        for state in crate::domain::LeaseState::ALL {
            let sample = format!(
                "prefixd_injection_lease_state{{state=\"{}\"}} {}",
                state.as_str(),
                u8::from(state == expected)
            );
            assert!(
                text.lines().any(|line| line == sample),
                "missing {sample}:\n{text}"
            );
        }
    }

    /// Pause the old scrape just after writing live=1. A shared vector would
    /// then lose both live (second scrape) and estimate_lapsed (first scrape).
    #[tokio::test(start_paused = true)]
    async fn overlapping_scrapes_keep_one_hot_state_from_their_own_snapshot() {
        let lease = crate::domain::LeaseKeeper::new("metrics-scrape.0123456789abcdef".into(), 60);
        lease.observe_add(crate::bgp::LeaseGeneration {
            incarnation: 1,
            sequence: 1,
        });
        lease.observe_intent_expiry(Some(
            jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
        ));
        let epoch = Some(0);

        // Scrape A samples before the transition and keeps its own vector.
        let old_state = lease.metric_state(epoch);
        assert_eq!(old_state, crate::domain::LeaseState::Live);
        let old_gauge = lease_state_gauge();
        let labels = crate::domain::LeaseState::ALL;
        let (first, rest) =
            labels.split_at(labels.iter().position(|s| *s == old_state).unwrap() + 1);
        write_lease_state(&old_gauge, Some(old_state), first);

        // Paused time passes the local deadline without a renewal tick; the
        // stalled renewal must derive the lapsed estimate.
        tokio::time::advance(std::time::Duration::from_secs(60)).await;
        let new_state = lease.metric_state(epoch);
        assert_eq!(new_state, crate::domain::LeaseState::EstimateLapsed);
        let new = encode_metrics(&[lease_state_family(Some(new_state))]);
        write_lease_state(&old_gauge, Some(old_state), rest);
        assert_one_hot(&encode_metrics(&old_gauge.collect()), old_state);
        assert_one_hot(&new, new_state);
        assert!(lease.renewal_overdue(), "independent of the owner read");
    }

    #[test]
    fn init_exports_the_configured_pop_replacement_counter_at_zero() {
        super::init_metrics("init-zero-pop");
        let expected = r#"prefixd_blackhole_replaced_total{pop="init-zero-pop"} 0"#;
        assert!(super::gather_metrics().lines().any(|line| line == expected));
    }

    #[test]
    fn init_exports_every_dropped_alert_destination_type() {
        super::init_metrics("init-zero-pop");
        let scrape = super::gather_metrics();
        for destination in crate::alerting::DESTINATION_TYPES {
            let prefix =
                format!(r#"prefixd_alerts_dropped_total{{destination="{destination}"}} "#,);
            assert!(
                scrape.lines().any(|line| line.starts_with(&prefix)),
                "missing gathered sample for {destination}"
            );
            let error = format!(
                r#"prefixd_alerts_sent_total{{destination="{destination}",status="error"}} "#,
            );
            assert!(
                scrape.lines().any(|line| line.starts_with(&error)),
                "missing seeded error sample for {destination}"
            );
        }
    }

    #[tokio::test]
    async fn init_exports_build_info_and_seeds_quota_refusals() {
        let _guard = METRICS_TEST_LOCK.lock().await;
        super::init_metrics("init-zero-pop");
        let scrape = super::gather_metrics();
        let build = format!(
            r#"prefixd_build_info{{version="{}"}} 1"#,
            env!("CARGO_PKG_VERSION")
        );
        assert!(scrape.lines().any(|line| line == build), "missing {build}");
        for quota_type in EVENT_QUOTA_TYPES {
            for rule_kind in EVENT_RULE_KINDS {
                for action_type in EVENT_ACTIONS {
                    let expected = format!(
                        r#"prefixd_event_rule_quota_rejections_total{{action_type="{action_type}",quota_type="{quota_type}",rule_kind="{rule_kind}"}} "#
                    );
                    assert!(
                        scrape.lines().any(|line| line.starts_with(&expected)),
                        "missing seeded quota refusal sample for {expected}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn speaker_metrics_bound_labels_and_report_actual_capabilities_without_probing() {
        let _guard = METRICS_TEST_LOCK.lock().await;
        struct WriteOnly;
        impl FlowSpecAnnouncer for WriteOnly {
            fn backend(&self) -> &'static str {
                "third-party-speaker"
            }
        }
        #[async_trait::async_trait]
        impl FlowSpecWriter for WriteOnly {
            async fn announce(
                &self,
                _: &crate::domain::FlowSpecRule,
                _auth: crate::bgp::AddAuth<'_>,
            ) -> crate::error::Result<()> {
                unreachable!("a scrape must not mutate the speaker")
            }
            async fn withdraw(
                &self,
                _: &crate::domain::FlowSpecRule,
                _turn: &crate::fence::Turn,
            ) -> crate::error::Result<()> {
                unreachable!("a scrape must not mutate the speaker")
            }
        }
        for backend in ["rustbgpd", "gobgp", "mock"] {
            assert_eq!(backend_label(backend), backend);
        }
        assert_eq!(backend_label("third-party-speaker"), "other");
        assert_eq!(backend_label("another-private-name"), "other");
        update_speaker_metrics(&WriteOnly);
        for capability in [
            "rule_reader",
            "peer_observer",
            "blackhole",
            "blackhole_lease",
        ] {
            assert_eq!(
                SPEAKER_CAPABILITY
                    .with_label_values(&["other", capability])
                    .get(),
                0.0
            );
        }
        let speaker = MockAnnouncer::new();
        update_speaker_metrics(&speaker);
        for (capability, expected) in [
            ("rule_reader", 1.0),
            ("peer_observer", 1.0),
            ("daemon_health", 0.0),
            ("blackhole", 1.0),
            ("blackhole_lease", 1.0),
            ("blackhole_export", 1.0),
            ("flowspec_export", 1.0),
            ("flowspec_source_prefix", 1.0),
            ("flowspec_source_ports", 1.0),
            ("flowspec_icmp_type", 1.0),
            ("flowspec_icmp_code", 1.0),
            ("flowspec_fragment", 1.0),
            ("flowspec_packet_length", 1.0),
            ("flowspec_tcp_flags", 1.0),
        ] {
            assert_eq!(
                SPEAKER_CAPABILITY
                    .with_label_values(&["mock", capability])
                    .get(),
                expected
            );
        }
        let scrape = gather_metrics();
        assert!(
            scrape.contains(r#"prefixd_announcements_total{backend="other",status="announced"} 0"#)
        );
        assert!(
            scrape.contains(r#"prefixd_announcements_latency_seconds_count{backend="other"} 0"#)
        );
        assert!(!scrape.contains("third-party-speaker"));
        assert!(!scrape.contains("another-private-name"));
    }
}
