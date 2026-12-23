use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Adapter secrets live in this namespace, so a configuration change cannot
/// point an adapter at a guessable variable such as `PATH` (ADR 034 §5).
pub const WEBHOOK_SECRET_ENV_PREFIX: &str = "PREFIXD_WEBHOOK_";

/// Whether an HMAC adapter's `secret_env` is a variable name: the prefix, then
/// one or more of `A-Z`, `0-9` or `_`. Anything else may be a secret pasted in
/// its place, so it is refused and never repeated.
fn is_webhook_secret_env(name: &str) -> bool {
    name.strip_prefix(WEBHOOK_SECRET_ENV_PREFIX)
        .is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        })
}
/// Shortest adapter secret accepted: 256 bits.
pub const MIN_WEBHOOK_SECRET_BYTES: usize = 32;

/// What the correlation refusals read from `prefixd.yaml` (ADR 034 §5).
#[derive(Debug, Clone, Copy)]
pub struct IngestAuthorization<'a> {
    pub auth_mode: crate::config::AuthMode,
    /// `blackhole.detector_sources`
    pub detector_sources: &'a [String],
    /// `guardrails.detector_prefix_sources`
    pub prefix_sources: &'a [String],
}

/// Configuration for the multi-signal correlation engine.
///
/// When `enabled` is false (the default), the correlation engine is bypassed
/// and events follow the direct path to policy evaluation — identical to
/// pre-correlation behavior.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CorrelationConfig {
    /// Whether the correlation engine is active.
    #[serde(default)]
    pub enabled: bool,

    /// Time window (in seconds) for grouping signals by (victim_ip, vector).
    /// Events arriving within this window are added to the same signal group.
    #[serde(default = "default_window_seconds")]
    pub window_seconds: u32,

    /// Global minimum number of distinct sources required before a signal group
    /// can trigger a mitigation. Set to 1 for backward-compatible single-source
    /// behavior.
    #[serde(default = "default_min_sources")]
    pub min_sources: u32,

    /// Global minimum derived confidence threshold. A signal group must reach
    /// this threshold (in addition to `min_sources`) before triggering.
    #[serde(default = "default_confidence_threshold")]
    pub confidence_threshold: f32,

    /// Per-source configuration: weight and type for known detection sources.
    #[serde(default)]
    pub sources: HashMap<String, SourceConfig>,

    /// Default weight assigned to events from sources not listed in `sources`.
    #[serde(default = "default_weight")]
    pub default_weight: f32,

    /// Exponential half-life (in seconds) applied to the contribution of each
    /// event's confidence to the group's `derived_confidence`. An event of
    /// age `t` contributes `weight * 0.5^(t / half_life_seconds)`. A value of
    /// `0` (the default) disables decay entirely — equivalent to v0.17.x
    /// behavior. See ADR 022.
    #[serde(default)]
    pub confidence_decay_half_life_seconds: u32,

    /// Generic webhook adapters, each exposed at `POST /v1/signals/webhook/{name}`.
    /// See `docs/reference/configuration.md` for the schema.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub webhook_adapters: Vec<super::webhook::WebhookAdapter>,
}

/// Whether a signal source is allowed to create / trigger mitigations on its
/// own (`Primary`) or can only corroborate signal groups created by primary
/// sources (`Corroborating`). See ADR 021.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SourceMode {
    #[default]
    Primary,
    Corroborating,
}

/// Dimensions a corroborating signal can present for matching to open signal
/// groups. Every group aggregates the same dimensions from its primary events
/// (via inventory lookup) and a corroborator matches if ANY of its present
/// dimensions equals the group's corresponding dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchDimension {
    CustomerId,
    Pop,
    ServiceId,
    Interface,
}

impl MatchDimension {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CustomerId => "customer_id",
            Self::Pop => "pop",
            Self::ServiceId => "service_id",
            Self::Interface => "interface",
        }
    }
}

/// The shipped sources that report ends. `prefixd --check` names each one that
/// has no `reports_end` key.
pub const REPORTS_END_SOURCES: [&str; 2] = ["fastnetmon", "alertmanager"];

/// Configuration for a single detection/signal source.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SourceConfig {
    /// Weight applied to events from this source when computing derived
    /// confidence. Higher weight = more influence on the weighted average.
    #[serde(default = "default_weight")]
    pub weight: f32,

    /// Descriptive type of the source (e.g., "detector", "telemetry", "manual").
    #[serde(default)]
    pub r#type: String,

    /// Optional per-action confidence mapping. Keys are action types (e.g.,
    /// "ban", "partial_block", "alert") and values are confidence scores (0.0–1.0).
    /// Used by signal adapters (e.g., FastNetMon) to map action types to confidence.
    #[serde(default)]
    pub confidence_mapping: HashMap<String, f32>,

    /// Whether this source can trigger mitigations on its own (`primary`) or
    /// only corroborates existing signal groups (`corroborating`). Defaults
    /// to `primary` for backward compatibility.
    #[serde(default)]
    pub mode: SourceMode,

    /// For corroborating sources: which dimensions this source supplies when
    /// sending signals. Must be non-empty when `mode: corroborating`.
    /// Ignored for primary sources.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_dimensions: Vec<MatchDimension>,

    /// Whether this source reports the end of each attack, with an unban or a
    /// resolve. `true` keeps its attacks open until then (ADR 045); missing is
    /// off. It works with correlation off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reports_end: Option<bool>,

    /// Maximum gap between detector heartbeats, in seconds. `None` leaves the
    /// watch off; a watch needs 60 to 86400 seconds (ADR 047). It works with
    /// correlation off.
    #[serde(
        default,
        deserialize_with = "crate::config::present",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(minimum = 60, maximum = 86400, nullable = false)]
    pub heartbeat_interval_seconds: Option<u64>,

    /// Whether heartbeats must also report transport counter progress.
    /// Defaults to off and requires `heartbeat_interval_seconds`.
    #[serde(
        default,
        deserialize_with = "crate::config::present",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(nullable = false)]
    pub heartbeat_traffic: Option<bool>,
}

impl Default for SourceConfig {
    fn default() -> Self {
        Self {
            weight: default_weight(),
            r#type: String::new(),
            confidence_mapping: HashMap::new(),
            mode: SourceMode::Primary,
            match_dimensions: Vec::new(),
            reports_end: None,
            heartbeat_interval_seconds: None,
            heartbeat_traffic: None,
        }
    }
}

/// Per-playbook correlation override. When present on a playbook, these values
/// override the global `min_sources` and `confidence_threshold` for events
/// matching that playbook.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlaybookCorrelationOverride {
    /// Override for the minimum number of distinct sources.
    #[serde(default)]
    pub min_sources: Option<u32>,

    /// Override for the minimum derived confidence threshold.
    #[serde(default)]
    pub confidence_threshold: Option<f32>,

    /// Override for the exponential half-life applied to event confidence
    /// contributions. `Some(0)` explicitly disables decay for this
    /// playbook even when the global value is non-zero; `None` falls
    /// through to the global setting. See ADR 022.
    #[serde(default)]
    pub confidence_decay_half_life_seconds: Option<u32>,
}

impl Default for CorrelationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window_seconds: default_window_seconds(),
            min_sources: default_min_sources(),
            confidence_threshold: default_confidence_threshold(),
            sources: HashMap::new(),
            default_weight: default_weight(),
            confidence_decay_half_life_seconds: 0,
            webhook_adapters: Vec::new(),
        }
    }
}

fn default_window_seconds() -> u32 {
    300
}

fn default_min_sources() -> u32 {
    1
}

fn default_confidence_threshold() -> f32 {
    0.5
}

fn default_weight() -> f32 {
    1.0
}

impl CorrelationConfig {
    /// Resolve the effective weight for a given source name.
    /// Returns the configured weight if the source is known, or `default_weight` otherwise.
    pub fn source_weight(&self, source: &str) -> f32 {
        self.sources
            .get(source)
            .map(|s| s.weight)
            .unwrap_or(self.default_weight)
    }

    /// Resolve the `SourceMode` for a given source name. Unknown sources default
    /// to `Primary` for backward-compatibility with v0.15.0 and earlier.
    pub fn source_mode(&self, source: &str) -> SourceMode {
        self.sources
            .get(source)
            .map(|s| s.mode)
            .unwrap_or(SourceMode::Primary)
    }

    /// Resolve the `match_dimensions` declared for a corroborating source.
    /// Returns an empty slice for unknown / primary sources.
    pub fn match_dimensions(&self, source: &str) -> &[MatchDimension] {
        self.sources
            .get(source)
            .map(|s| s.match_dimensions.as_slice())
            .unwrap_or(&[])
    }

    /// Whether attacks of this source stay open until their end (ADR 045).
    pub fn reports_end(&self, source: &str) -> bool {
        (self.sources.get(source)).is_some_and(|config| config.reports_end == Some(true))
    }

    /// The effective `reports_end` of each source this configuration names, and
    /// of the two built-in adapters that can use it.
    pub fn reports_end_by_source(&self) -> std::collections::BTreeMap<String, bool> {
        let adapters = self.webhook_adapters.iter().map(|adapter| &adapter.name);
        self.sources
            .keys()
            .chain(adapters)
            .cloned()
            .chain(REPORTS_END_SOURCES.map(String::from))
            .map(|name| {
                let on = self.reports_end(&name);
                (name, on)
            })
            .collect()
    }

    /// Resolve effective min_sources, using a per-playbook override if provided.
    pub fn effective_min_sources(
        &self,
        playbook_override: Option<&PlaybookCorrelationOverride>,
    ) -> u32 {
        playbook_override
            .and_then(|o| o.min_sources)
            .unwrap_or(self.min_sources)
    }

    /// Resolve effective confidence_threshold, using a per-playbook override if provided.
    pub fn effective_confidence_threshold(
        &self,
        playbook_override: Option<&PlaybookCorrelationOverride>,
    ) -> f32 {
        playbook_override
            .and_then(|o| o.confidence_threshold)
            .unwrap_or(self.confidence_threshold)
    }

    /// Resolve the effective confidence-decay half-life (seconds), using a
    /// per-playbook override if provided. `0` means decay disabled.
    pub fn effective_decay_half_life(
        &self,
        playbook_override: Option<&PlaybookCorrelationOverride>,
    ) -> u32 {
        playbook_override
            .and_then(|o| o.confidence_decay_half_life_seconds)
            .unwrap_or(self.confidence_decay_half_life_seconds)
    }

    /// Resolve confidence for a given source and action type using the per-source
    /// `confidence_mapping`. Falls back to `default_confidence_mapping` if no
    /// source-specific mapping is configured.
    pub fn source_action_confidence(&self, source: &str, action: &str) -> f32 {
        if let Some(source_config) = self.sources.get(source) {
            if let Some(&confidence) = source_config.confidence_mapping.get(action) {
                return confidence;
            }
        }
        // Default mapping: ban=0.9, partial_block=0.7, alert=0.5
        default_confidence_mapping(action)
    }

    /// Load correlation config from a YAML file.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        Ok(Self::load_with_unknown_keys(path)?.0)
    }

    /// [`CorrelationConfig::load`], also returning the keys the document
    /// contains but this release ignores. Startup warns about each of them.
    pub fn load_with_unknown_keys<P: AsRef<Path>>(path: P) -> Result<(Self, Vec<String>)> {
        let (config, unknown_keys) = Self::from_yaml(&std::fs::read_to_string(path)?)?;
        let errors = config.validate_fields();
        if !errors.is_empty() {
            return Err(anyhow::anyhow!(
                "invalid correlation config: {}",
                errors.join("; ")
            ));
        }
        Ok((config, unknown_keys))
    }

    /// Parse a `correlation.yaml` document and collect its unknown keys.
    /// Validation stays separate ([`CorrelationConfig::validate`]) so
    /// `--check` can report every error.
    pub fn from_yaml(content: &str) -> Result<(Self, Vec<String>)> {
        let (config, mut unknown_keys) = crate::config::parse_secret_yaml(content)?;
        // Adapter `auth` and `transforms` are internally tagged, which
        // serde_ignored cannot see inside; the webhook module checks them.
        if let Ok(probe) = crate::config::parse_yaml::<super::webhook::AdapterKeys>(content) {
            unknown_keys.extend(probe.unknown());
        }
        Ok((config, unknown_keys))
    }

    /// Save correlation config to a YAML file with atomic write and backup.
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        self.save_with_bytes(path)
            .map(|_| ())
            .map_err(anyhow::Error::from)
    }

    /// Save and return the exact bytes written, for the config revision.
    pub(crate) fn save_with_bytes<P: AsRef<Path>>(
        &self,
        path: P,
    ) -> std::result::Result<Vec<u8>, crate::config::ConfigWriteError> {
        let yaml = serde_saphyr::to_string(self).map_err(anyhow::Error::from)?;
        crate::config::write_config_file(path.as_ref(), &yaml)?;
        Ok(yaml.into_bytes())
    }

    /// Every check, including the ones that read `prefixd.yaml` (ADR 034 §5).
    /// Startup, reload and `PUT /v1/config/correlation` all run it, so none of
    /// them can introduce a refused shape. Returns the errors; empty is valid.
    pub fn validate(&self, ingest: &IngestAuthorization<'_>) -> Vec<String> {
        self.validate_for_load(ingest, true)
    }

    pub(crate) fn validate_for_load(
        &self,
        ingest: &IngestAuthorization<'_>,
        check_secrets: bool,
    ) -> Vec<String> {
        let mut errors = self.validate_fields();
        errors.extend(self.adapter_errors(ingest, check_secrets));
        errors
    }

    /// The refusals that bind an adapter's source to a credential. They need
    /// the auth mode and both allowlists, which live in `prefixd.yaml`, and the
    /// adapter secrets in the environment.
    pub fn ingest_errors(&self, ingest: &IngestAuthorization<'_>) -> Vec<String> {
        self.adapter_errors(ingest, true)
    }

    fn adapter_errors(&self, ingest: &IngestAuthorization<'_>, check_secrets: bool) -> Vec<String> {
        let mut errors = self.heartbeat_auth_errors(ingest);
        // A disabled adapter serves no requests, so it is no credential; reload
        // and the editor check it again when it is enabled.
        for adapter in self
            .webhook_adapters
            .iter()
            .filter(|adapter| adapter.enabled)
        {
            let name = &adapter.name;
            match &adapter.auth {
                super::webhook::WebhookAuth::None
                    if ingest.auth_mode != crate::config::AuthMode::None =>
                {
                    errors.push(format!(
                        "webhook_adapter '{name}': auth.type none lets any caller claim the adapter's source; use hmac or bearer (none is allowed only with http.auth.mode none)"
                    ));
                }
                super::webhook::WebhookAuth::Hmac { secret_env, .. } => {
                    let allowlisted = ingest.detector_sources.contains(name)
                        || ingest.prefix_sources.contains(name);
                    if allowlisted && adapter.fields.source_id.is_none() {
                        errors.push(format!(
                            "webhook_adapter '{name}': an HMAC adapter named in blackhole.detector_sources or guardrails.detector_prefix_sources must map fields.source_id, so a replayed signed ban is a duplicate"
                        ));
                    }
                    if adapter.fields.action.is_some() && adapter.fields.source_id.is_none() {
                        errors.push(format!(
                            "webhook_adapter '{name}': an HMAC adapter that maps fields.action must map fields.source_id, so a replayed signed unban reuses its original targets"
                        ));
                    }
                    // `validate_fields` refuses a malformed name.
                    if check_secrets && is_webhook_secret_env(secret_env) {
                        // The value is the credential: never echo it.
                        match std::env::var_os(secret_env) {
                            None => errors.push(format!(
                                "webhook_adapter '{name}': auth.secret_env {secret_env} is not set"
                            )),
                            Some(value) if value.len() < MIN_WEBHOOK_SECRET_BYTES => {
                                errors.push(format!(
                                    "webhook_adapter '{name}': auth.secret_env {secret_env} must hold at least {MIN_WEBHOOK_SECRET_BYTES} bytes"
                                ))
                            }
                            Some(_) => {}
                        }
                    }
                }
                _ => {}
            }
        }
        errors
    }

    /// The checks that need nothing outside this file.
    pub fn validate_fields(&self) -> Vec<String> {
        let mut errors = Vec::new();

        if self.window_seconds == 0 {
            errors.push("window_seconds must be > 0".to_string());
        }

        if self.min_sources == 0 {
            errors.push("min_sources must be >= 1".to_string());
        }

        if !self.confidence_threshold.is_finite()
            || self.confidence_threshold < 0.0
            || self.confidence_threshold > 1.0
        {
            errors.push("confidence_threshold must be finite and between 0.0 and 1.0".to_string());
        }

        if !self.default_weight.is_finite() || self.default_weight < 0.0 {
            errors.push("default_weight must be finite and >= 0.0".to_string());
        }

        // Sanity bound: a half-life shorter than 1s or much larger than the
        // correlation window is almost certainly a config error. We allow
        // up to 10x the window so operators can keep long-lived correlation
        // groups with slower decay without tripping validation.
        if self.confidence_decay_half_life_seconds > 0 {
            if self.confidence_decay_half_life_seconds > self.window_seconds.saturating_mul(10) {
                errors.push(format!(
                    "confidence_decay_half_life_seconds ({}) must be <= 10 * window_seconds ({})",
                    self.confidence_decay_half_life_seconds,
                    self.window_seconds.saturating_mul(10)
                ));
            }
        }

        for (name, source) in &self.sources {
            if !source.weight.is_finite() || source.weight < 0.0 {
                errors.push(format!(
                    "source '{}': weight must be finite and >= 0.0",
                    name
                ));
            }
            for (action, &confidence) in &source.confidence_mapping {
                if !(0.0..=1.0).contains(&confidence) {
                    errors.push(format!(
                        "source '{}': confidence_mapping '{}' must be between 0.0 and 1.0",
                        name, action
                    ));
                }
            }
            match source.mode {
                SourceMode::Primary => {
                    if !source.match_dimensions.is_empty() {
                        errors.push(format!(
                            "source '{}': match_dimensions is only valid for mode=corroborating",
                            name
                        ));
                    }
                }
                SourceMode::Corroborating => {
                    if source.match_dimensions.is_empty() {
                        errors.push(format!(
                            "source '{}': match_dimensions must be non-empty when mode=corroborating",
                            name
                        ));
                    }
                }
            }
        }

        errors.extend(self.heartbeat_field_errors());

        // Sorted, so that the same file always gives the same text.
        let mut names: Vec<_> = self
            .sources
            .keys()
            .filter(|n| self.reports_end(n))
            .collect();
        names.sort();
        for name in names {
            let mut refuse = |reason: &str| {
                errors.push(format!("source '{name}': reports_end is refused: {reason}"));
            };
            if self.source_mode(name) == SourceMode::Corroborating {
                refuse("a corroborating source reports no attacks");
            }
            if name == "fastnetmon-hostgroup" {
                refuse("prefixd cannot match the end of a hostgroup attack to its ban yet");
            }
            if let Some(adapter) = self.webhook_adapters.iter().find(|a| a.name == *name) {
                if adapter.fields.source_id.is_none() {
                    refuse("its webhook adapter must map fields.source_id");
                }
                if adapter.fields.action.is_none() {
                    refuse("its webhook adapter must map fields.action, so an unban can arrive");
                }
            }
        }

        let mut seen_names = std::collections::HashSet::new();
        for (index, adapter) in self.webhook_adapters.iter().enumerate() {
            if adapter
                .source_id_prefix
                .as_deref()
                .is_some_and(|prefix| prefix.contains('\0'))
            {
                errors.push(format!(
                    "webhook_adapter[{index}]: source_id_prefix must not contain a NUL character"
                ));
            }
            // The name is the adapter's source, so it must be one a token
            // can be bound to as well as a URL path segment.
            if !super::webhook::is_valid_name(&adapter.name)
                || !crate::domain::is_valid_token_source(&adapter.name)
            {
                errors.push(format!(
                    "webhook_adapter '{}': name must match ^[a-z0-9][a-z0-9-]{{0,63}}$",
                    adapter.name
                ));
            }
            if !seen_names.insert(adapter.name.clone()) {
                errors.push(format!(
                    "webhook_adapter '{}': duplicate name",
                    adapter.name
                ));
            }
            if let Err(e) = super::webhook::CompiledAdapter::compile(adapter) {
                errors.push(format!(
                    "webhook_adapter '{}': invalid JSONPath: {}",
                    adapter.name, e
                ));
            }

            if let Some(scale) = adapter.confidence_scale {
                if !scale.is_finite() || scale <= 0.0_f32 {
                    errors.push(format!(
                        "webhook_adapter '{}': confidence_scale must be a finite value > 0 (got {})",
                        adapter.name, scale
                    ));
                }
            }

            if let super::webhook::WebhookAuth::Hmac {
                secret_env,
                header,
                algorithm,
            } = &adapter.auth
            {
                if !is_webhook_secret_env(secret_env) {
                    errors.push(format!(
                        "webhook_adapter '{}': auth.secret_env must be {WEBHOOK_SECRET_ENV_PREFIX} followed by one or more of A-Z, 0-9 or _",
                        adapter.name
                    ));
                }
                if header.trim().is_empty() {
                    errors.push(format!(
                        "webhook_adapter '{}': auth.header must not be empty for HMAC",
                        adapter.name
                    ));
                }
                if algorithm != "sha256" {
                    errors.push(format!(
                        "webhook_adapter '{}': auth.algorithm must be \"sha256\" (got \"{}\")",
                        adapter.name, algorithm
                    ));
                }
            }
        }

        errors
    }

    /// Watched sources in name order, paired with their configuration.
    fn watched_sources(&self) -> Vec<(&str, &SourceConfig)> {
        let mut watched: Vec<_> = self
            .sources
            .iter()
            .filter(|(_, source)| {
                source.heartbeat_interval_seconds.is_some()
                    || source.heartbeat_traffic == Some(true)
            })
            .map(|(name, source)| (name.as_str(), source))
            .collect();
        watched.sort_by_key(|(name, _)| *name);
        watched
    }

    fn heartbeat_field_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (name, source) in self.watched_sources() {
            if !crate::domain::is_valid_token_source(name) {
                errors.push(format!(
                    "source '{name}': heartbeat watch source name must match ^[a-z0-9][a-z0-9_-]{{0,63}}$, the token source pattern"
                ));
            }
            if let Some(seconds) = source.heartbeat_interval_seconds
                && !(60..=86_400).contains(&seconds)
            {
                errors.push(format!(
                    "source '{name}': heartbeat_interval_seconds must be 60 to 86400 seconds inclusive (got {seconds})"
                ));
            }
            if source.heartbeat_traffic == Some(true) && source.heartbeat_interval_seconds.is_none()
            {
                errors.push(format!(
                    "source '{name}': heartbeat_traffic requires heartbeat_interval_seconds"
                ));
            }
        }
        errors
    }

    fn heartbeat_auth_errors(&self, ingest: &IngestAuthorization<'_>) -> Vec<String> {
        let mut errors = Vec::new();
        if ingest.auth_mode != crate::config::AuthMode::Credentials {
            let mode = match ingest.auth_mode {
                crate::config::AuthMode::None => "none",
                crate::config::AuthMode::Mtls => "mtls",
                crate::config::AuthMode::Credentials => "credentials",
            };
            for (name, _) in self.watched_sources() {
                errors.push(format!(
                    "source '{name}': heartbeat watch needs http.auth.mode credentials; mode {mode} supplies no detector identity"
                ));
            }
        }
        errors
    }

    /// Return an allowlist-redacted view of the config suitable for API responses.
    /// Following ADR 014: only explicitly safe fields are included.
    pub fn redacted(&self) -> serde_json::Value {
        let sources: serde_json::Map<String, serde_json::Value> = self
            .sources
            .iter()
            .map(|(name, source)| {
                let mut view = serde_json::json!({
                    "weight": source.weight,
                    "type": source.r#type,
                    "confidence_mapping": source.confidence_mapping,
                    "mode": source.mode,
                    "match_dimensions": source.match_dimensions,
                });
                // The editor sends this view back, so a missing key stays missing.
                if let Some(reports_end) = source.reports_end {
                    view["reports_end"] = reports_end.into();
                }
                if let Some(interval) = source.heartbeat_interval_seconds {
                    view["heartbeat_interval_seconds"] = interval.into();
                }
                if let Some(traffic) = source.heartbeat_traffic {
                    view["heartbeat_traffic"] = traffic.into();
                }
                (name.clone(), view)
            })
            .collect();

        let webhook_adapters: Vec<serde_json::Value> = self
            .webhook_adapters
            .iter()
            .map(|a| {
                let auth_json = match &a.auth {
                    super::webhook::WebhookAuth::Hmac {
                        secret_env,
                        header,
                        algorithm,
                    } => {
                        let mut auth = serde_json::json!({
                            "type": "hmac",
                            "header": header,
                            "algorithm": algorithm,
                        });
                        if is_webhook_secret_env(secret_env) {
                            auth["secret_env"] = secret_env.as_str().into();
                        }
                        auth
                    }
                    super::webhook::WebhookAuth::Bearer => serde_json::json!({ "type": "bearer" }),
                    super::webhook::WebhookAuth::None => serde_json::json!({ "type": "none" }),
                };
                serde_json::json!({
                    "name": a.name,
                    "description": a.description,
                    "enabled": a.enabled,
                    "auth": auth_json,
                    "root_path": a.root_path,
                    "fields": a.fields,
                    "vector_map": a.vector_map,
                    "default_vector": a.default_vector,
                    "confidence_scale": a.confidence_scale,
                    "source_id_prefix": a.source_id_prefix,
                    "transforms": a.transforms,
                })
            })
            .collect();

        serde_json::json!({
            "enabled": self.enabled,
            "window_seconds": self.window_seconds,
            "min_sources": self.min_sources,
            "confidence_threshold": self.confidence_threshold,
            "default_weight": self.default_weight,
            "confidence_decay_half_life_seconds": self.confidence_decay_half_life_seconds,
            "sources": sources,
            "webhook_adapters": webhook_adapters,
        })
    }
}

/// Default confidence mapping for FastNetMon action types.
fn default_confidence_mapping(action: &str) -> f32 {
    match action {
        "ban" => 0.9,
        "partial_block" => 0.7,
        "alert" => 0.5,
        _ => 0.5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = CorrelationConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.window_seconds, 300);
        assert_eq!(config.min_sources, 1);
        assert_eq!(config.confidence_threshold, 0.5);
        assert!(config.sources.is_empty());
        assert_eq!(config.default_weight, 1.0);
    }

    #[test]
    fn reports_end_is_off_unless_set_and_refused_where_an_end_cannot_arrive() {
        let errors = |yaml: &str| {
            let config: CorrelationConfig = crate::config::parse_yaml(yaml).unwrap();
            let errors = config.validate_fields();
            errors.iter().filter(|e| e.contains("reports_end")).count()
        };
        let config: CorrelationConfig =
            crate::config::parse_yaml("sources: {fastnetmon: {weight: 1.0}}").unwrap();
        assert!(!config.reports_end("fastnetmon"));
        assert!(!config.reports_end("absent"));
        for (refused, yaml) in [
            (0, "sources: {any: {reports_end: true}}"),
            (0, "sources: {fastnetmon-hostgroup: {reports_end: false}}"),
            (1, "sources: {fastnetmon-hostgroup: {reports_end: true}}"),
            (
                1,
                "sources: {cpu: {reports_end: true, mode: corroborating, match_dimensions: [pop]}}",
            ),
            (
                0,
                "{sources: {hook: {reports_end: true}}, webhook_adapters: [{name: hook, auth: {type: none}, fields: {victim_ip: $.ip, source_id: $.id, action: $.a}}]}",
            ),
            (
                1,
                "{sources: {hook: {reports_end: true}}, webhook_adapters: [{name: hook, auth: {type: none}, fields: {victim_ip: $.ip, action: $.a}}]}",
            ),
            (
                1,
                "{sources: {hook: {reports_end: true}}, webhook_adapters: [{name: hook, auth: {type: none}, fields: {victim_ip: $.ip, source_id: $.id}}]}",
            ),
        ] {
            assert_eq!(errors(yaml), refused, "{yaml}");
        }
    }

    #[test]
    fn heartbeat_watch_fields_and_auth_mode_are_validated() {
        use crate::config::AuthMode;
        let ingest = |auth_mode| IngestAuthorization {
            auth_mode,
            detector_sources: &[],
            prefix_sources: &[],
        };
        let parse = |yaml: &str| -> CorrelationConfig { crate::config::parse_yaml(yaml).unwrap() };

        let off = parse("sources: {fastnetmon: {weight: 1.0}}");
        assert_eq!(off.sources["fastnetmon"].heartbeat_interval_seconds, None);
        assert_eq!(off.sources["fastnetmon"].heartbeat_traffic, None);
        assert!(off.validate(&ingest(AuthMode::None)).is_empty());

        for (interval, accepted) in [
            (0, false),
            (59, false),
            (60, true),
            (86_400, true),
            (86_401, false),
        ] {
            let config = parse(&format!(
                "sources: {{fastnetmon: {{heartbeat_interval_seconds: {interval}}}}}"
            ));
            let field_errors = config.validate_fields();
            assert_eq!(
                field_errors.is_empty(),
                accepted,
                "interval {interval}: {field_errors:?}"
            );
            for mode in [AuthMode::None, AuthMode::Mtls] {
                let errors = config.validate(&ingest(mode));
                assert!(
                    errors
                        .iter()
                        .any(|e| e.contains("heartbeat watch needs http.auth.mode credentials")),
                    "{interval} {mode:?}: {errors:?}"
                );
            }
            let errors = config.validate(&ingest(AuthMode::Credentials));
            assert_eq!(errors.is_empty(), accepted, "{interval}: {errors:?}");
        }

        let traffic_without_interval = parse("sources: {fastnetmon: {heartbeat_traffic: true}}");
        assert_eq!(
            traffic_without_interval
                .validate_fields()
                .iter()
                .filter(|e| e.contains("heartbeat_traffic requires"))
                .count(),
            1
        );
        let traffic_false_without_interval =
            parse("sources: {fastnetmon: {heartbeat_traffic: false}}");
        assert!(traffic_false_without_interval.validate_fields().is_empty());

        let bad_name =
            parse("sources: {Fast_Net: {heartbeat_interval_seconds: 60, heartbeat_traffic: true}}");
        let errors = bad_name.validate_fields();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("token source pattern"), "{errors:?}");
        // The same name is untouched by unrelated source settings.
        let unwatched = parse("sources: {Fast_Net: {weight: 1.0}}");
        assert!(unwatched.validate_fields().is_empty());

        // A watch works with correlation off and without reports_end or a ban.
        let off_watch = parse(
            "enabled: false\nsources: {watchdog: {heartbeat_interval_seconds: 60, heartbeat_traffic: true}}",
        );
        assert!(
            off_watch
                .validate(&ingest(AuthMode::Credentials))
                .is_empty()
        );
    }

    #[test]
    fn heartbeat_redaction_and_editor_round_trip_keep_absent_fields_absent() {
        let mut config = CorrelationConfig::default();
        config.sources.insert(
            "fastnetmon".into(),
            SourceConfig {
                heartbeat_interval_seconds: Some(90),
                heartbeat_traffic: Some(true),
                ..Default::default()
            },
        );
        config.sources.insert(
            "watchdog".into(),
            SourceConfig {
                heartbeat_interval_seconds: Some(300),
                ..Default::default()
            },
        );
        config
            .sources
            .insert("plain".into(), SourceConfig::default());

        let view = config.redacted();
        assert_eq!(
            view["sources"]["fastnetmon"]["heartbeat_interval_seconds"],
            90
        );
        assert_eq!(view["sources"]["fastnetmon"]["heartbeat_traffic"], true);
        assert_eq!(
            view["sources"]["watchdog"]["heartbeat_interval_seconds"],
            300
        );
        assert!(
            view["sources"]["watchdog"]
                .get("heartbeat_traffic")
                .is_none()
        );
        assert!(
            view["sources"]["plain"]
                .get("heartbeat_interval_seconds")
                .is_none()
        );
        assert!(view["sources"]["plain"].get("heartbeat_traffic").is_none());

        // The editor sends this view back: it must deserialize and validate.
        let round_trip: CorrelationConfig = serde_json::from_value(view).unwrap();
        assert_eq!(
            round_trip.sources["fastnetmon"].heartbeat_interval_seconds,
            Some(90)
        );
        assert_eq!(
            round_trip.sources["fastnetmon"].heartbeat_traffic,
            Some(true)
        );
        assert_eq!(
            round_trip.sources["watchdog"].heartbeat_interval_seconds,
            Some(300)
        );
        assert_eq!(round_trip.sources["watchdog"].heartbeat_traffic, None);
        let ingest = IngestAuthorization {
            auth_mode: crate::config::AuthMode::Credentials,
            detector_sources: &[],
            prefix_sources: &[],
        };
        assert!(round_trip.validate(&ingest).is_empty());

        // Absent watch fields stay absent in the serialized YAML.
        let yaml = serde_saphyr::to_string(&config).unwrap();
        assert!(!yaml.contains("heartbeat_traffic: false"), "{yaml}");
        let parsed: CorrelationConfig = crate::config::parse_yaml(&yaml).unwrap();
        assert_eq!(
            parsed.sources["fastnetmon"].heartbeat_interval_seconds,
            Some(90)
        );
        assert_eq!(parsed.sources["fastnetmon"].heartbeat_traffic, Some(true));
        assert_eq!(parsed.sources["plain"].heartbeat_interval_seconds, None);
        assert_eq!(parsed.sources["plain"].heartbeat_traffic, None);
        config
            .sources
            .get_mut("watchdog")
            .unwrap()
            .heartbeat_traffic = Some(false);
        assert_eq!(
            config.redacted()["sources"]["watchdog"]["heartbeat_traffic"],
            false
        );
    }

    #[test]
    fn test_deserialize_empty_yaml() {
        // Missing correlation section should result in defaults
        let yaml = "";
        let config: CorrelationConfig = crate::config::parse_yaml(yaml).unwrap_or_default();
        assert!(!config.enabled);
        assert_eq!(config.window_seconds, 300);
        assert_eq!(config.min_sources, 1);
    }

    #[test]
    fn test_deserialize_minimal_enabled() {
        let yaml = r#"
enabled: true
"#;
        let config: CorrelationConfig = crate::config::parse_yaml(yaml).unwrap();
        assert!(config.enabled);
        assert_eq!(config.window_seconds, 300);
        assert_eq!(config.min_sources, 1);
        assert_eq!(config.confidence_threshold, 0.5);
        assert!(config.sources.is_empty());
        assert_eq!(config.default_weight, 1.0);
    }

    #[test]
    fn test_deserialize_full_config() {
        let yaml = r#"
enabled: true
window_seconds: 600
min_sources: 2
confidence_threshold: 0.7
default_weight: 0.5
sources:
  fastnetmon:
    weight: 2.0
    type: detector
  alertmanager:
    weight: 0.8
    type: telemetry
  radware:
    weight: 1.0
    type: detector
"#;
        let config: CorrelationConfig = crate::config::parse_yaml(yaml).unwrap();
        assert!(config.enabled);
        assert_eq!(config.window_seconds, 600);
        assert_eq!(config.min_sources, 2);
        assert_eq!(config.confidence_threshold, 0.7);
        assert_eq!(config.default_weight, 0.5);
        assert_eq!(config.sources.len(), 3);
        assert_eq!(config.sources["fastnetmon"].weight, 2.0);
        assert_eq!(config.sources["fastnetmon"].r#type, "detector");
        assert_eq!(config.sources["alertmanager"].weight, 0.8);
        assert_eq!(config.sources["radware"].weight, 1.0);
    }

    #[test]
    fn test_source_weight_known() {
        let mut config = CorrelationConfig::default();
        config.sources.insert(
            "fastnetmon".to_string(),
            SourceConfig {
                weight: 2.0,
                r#type: "detector".to_string(),
                confidence_mapping: HashMap::new(),
                ..Default::default()
            },
        );
        assert_eq!(config.source_weight("fastnetmon"), 2.0);
    }

    #[test]
    fn test_source_weight_unknown_uses_default() {
        let config = CorrelationConfig::default();
        assert_eq!(config.source_weight("unknown_detector"), 1.0);
    }

    #[test]
    fn test_source_weight_unknown_uses_custom_default() {
        let config = CorrelationConfig {
            default_weight: 0.5,
            ..Default::default()
        };
        assert_eq!(config.source_weight("unknown"), 0.5);
    }

    #[test]
    fn test_effective_min_sources_no_override() {
        let config = CorrelationConfig {
            min_sources: 2,
            ..Default::default()
        };
        assert_eq!(config.effective_min_sources(None), 2);
    }

    #[test]
    fn test_effective_min_sources_with_override() {
        let config = CorrelationConfig {
            min_sources: 2,
            ..Default::default()
        };
        let override_ = PlaybookCorrelationOverride {
            min_sources: Some(3),
            ..Default::default()
        };
        assert_eq!(config.effective_min_sources(Some(&override_)), 3);
    }

    #[test]
    fn test_effective_min_sources_with_none_override() {
        let config = CorrelationConfig {
            min_sources: 2,
            ..Default::default()
        };
        let override_ = PlaybookCorrelationOverride {
            min_sources: None,
            ..Default::default()
        };
        assert_eq!(config.effective_min_sources(Some(&override_)), 2);
    }

    #[test]
    fn test_effective_confidence_threshold_no_override() {
        let config = CorrelationConfig {
            confidence_threshold: 0.7,
            ..Default::default()
        };
        assert_eq!(config.effective_confidence_threshold(None), 0.7);
    }

    #[test]
    fn test_effective_confidence_threshold_with_override() {
        let config = CorrelationConfig {
            confidence_threshold: 0.5,
            ..Default::default()
        };
        let override_ = PlaybookCorrelationOverride {
            confidence_threshold: Some(0.8),
            ..Default::default()
        };
        assert_eq!(config.effective_confidence_threshold(Some(&override_)), 0.8);
    }

    #[test]
    fn test_playbook_correlation_override_deserialize() {
        let yaml = r#"
min_sources: 3
confidence_threshold: 0.9
"#;
        let override_: PlaybookCorrelationOverride = crate::config::parse_yaml(yaml).unwrap();
        assert_eq!(override_.min_sources, Some(3));
        assert_eq!(override_.confidence_threshold, Some(0.9));
    }

    #[test]
    fn test_playbook_correlation_override_partial() {
        let yaml = r#"
min_sources: 2
"#;
        let override_: PlaybookCorrelationOverride = crate::config::parse_yaml(yaml).unwrap();
        assert_eq!(override_.min_sources, Some(2));
        assert_eq!(override_.confidence_threshold, None);
    }

    #[test]
    fn test_playbook_correlation_override_empty() {
        let yaml = "{}";
        let override_: PlaybookCorrelationOverride = crate::config::parse_yaml(yaml).unwrap();
        assert_eq!(override_.min_sources, None);
        assert_eq!(override_.confidence_threshold, None);
    }

    #[test]
    fn test_settings_without_correlation_section() {
        // Simulates parsing a prefixd.yaml that has no correlation key.
        // The CorrelationConfig field uses #[serde(default)] so this must not fail.
        let yaml = r#"
pop: iad1
mode: dry-run
http:
  listen: "0.0.0.0:8080"
  auth:
    mode: none
bgp:
  mode: mock
  gobgp_grpc: "localhost:50051"
  local_asn: 65010
  router_id: "10.10.0.10"
guardrails:
  require_ttl: true
  dst_prefix_minlen: 32
  dst_prefix_maxlen: 32
  max_ports: 8
  allow_src_prefix_match: false
quotas:
  max_active_per_customer: 5
  max_active_per_pop: 200
  max_active_global: 500
  max_new_per_minute: 30
timers:
  default_ttl_seconds: 120
  min_ttl_seconds: 30
  max_ttl_seconds: 1800
  reconciliation_interval_seconds: 30
storage:
  connection_string: "postgres://user:pass@localhost/prefixd"
observability:
  log_format: pretty
  log_level: info
"#;
        // This will be tested via the Settings struct after we add the field
        let _config: crate::config::Settings = crate::config::parse_yaml(yaml).unwrap();
    }

    #[test]
    fn test_settings_with_correlation_section() {
        // Simulates parsing a prefixd.yaml that includes a correlation section
        let yaml = r#"
enabled: true
window_seconds: 120
min_sources: 3
confidence_threshold: 0.8
sources:
  netflow:
    weight: 1.5
    type: telemetry
"#;
        let config: CorrelationConfig = crate::config::parse_yaml(yaml).unwrap();
        assert!(config.enabled);
        assert_eq!(config.window_seconds, 120);
        assert_eq!(config.min_sources, 3);
        assert_eq!(config.confidence_threshold, 0.8);
        assert_eq!(config.sources.len(), 1);
        assert_eq!(config.sources["netflow"].weight, 1.5);
    }

    #[test]
    fn test_source_action_confidence_default_mapping() {
        let config = CorrelationConfig::default();
        assert_eq!(config.source_action_confidence("fastnetmon", "ban"), 0.9);
        assert_eq!(
            config.source_action_confidence("fastnetmon", "partial_block"),
            0.7
        );
        assert_eq!(config.source_action_confidence("fastnetmon", "alert"), 0.5);
        assert_eq!(
            config.source_action_confidence("fastnetmon", "unknown_action"),
            0.5
        );
    }

    #[test]
    fn test_source_action_confidence_override() {
        let mut config = CorrelationConfig::default();
        let mut mapping = HashMap::new();
        mapping.insert("ban".to_string(), 0.95);
        mapping.insert("alert".to_string(), 0.3);
        config.sources.insert(
            "fastnetmon".to_string(),
            SourceConfig {
                weight: 1.0,
                r#type: "detector".to_string(),
                confidence_mapping: mapping,
                ..Default::default()
            },
        );
        // Overridden values
        assert_eq!(config.source_action_confidence("fastnetmon", "ban"), 0.95);
        assert_eq!(config.source_action_confidence("fastnetmon", "alert"), 0.3);
        // Not overridden — falls back to default
        assert_eq!(
            config.source_action_confidence("fastnetmon", "partial_block"),
            0.7
        );
    }

    #[test]
    fn test_source_action_confidence_unknown_source() {
        let config = CorrelationConfig::default();
        // Unknown source gets default mapping
        assert_eq!(
            config.source_action_confidence("unknown_source", "ban"),
            0.9
        );
    }

    #[test]
    fn test_confidence_mapping_deserialization() {
        let yaml = r#"
enabled: true
sources:
  fastnetmon:
    weight: 1.0
    type: detector
    confidence_mapping:
      ban: 0.95
      partial_block: 0.8
      alert: 0.3
"#;
        let config: CorrelationConfig = crate::config::parse_yaml(yaml).unwrap();
        let fnm = &config.sources["fastnetmon"];
        assert_eq!(fnm.confidence_mapping["ban"], 0.95);
        assert_eq!(fnm.confidence_mapping["partial_block"], 0.8);
        assert_eq!(fnm.confidence_mapping["alert"], 0.3);
    }

    #[test]
    fn test_validate_valid_config() {
        let config = CorrelationConfig::default();
        let errors = config.validate_fields();
        assert!(errors.is_empty(), "default config should be valid");
    }

    fn non_finite_yaml_cases() -> Vec<(&'static str, String)> {
        [".nan", ".inf", "-.inf"]
            .into_iter()
            .flat_map(|value| {
                [
                    (
                        "confidence_threshold",
                        format!("confidence_threshold: {value}\n"),
                    ),
                    ("default_weight", format!("default_weight: {value}\n")),
                    (
                        "weight",
                        format!("sources:\n  detector:\n    weight: {value}\n"),
                    ),
                ]
            })
            .collect()
    }

    #[test]
    fn non_finite_correlation_yaml_validation() {
        for (field, yaml) in non_finite_yaml_cases() {
            let config: CorrelationConfig = crate::config::parse_yaml(&yaml).unwrap();
            let value = match field {
                "confidence_threshold" => config.confidence_threshold,
                "default_weight" => config.default_weight,
                _ => config.sources["detector"].weight,
            };
            assert!(
                !value.is_finite(),
                "YAML must actually decode a non-finite value"
            );
            assert!(
                config
                    .validate_fields()
                    .iter()
                    .any(|error| error.contains(field)),
                "accepted non-finite {field}: {yaml}"
            );
        }
    }

    #[test]
    fn non_finite_correlation_standalone_load() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("correlation.yaml");
        for (field, yaml) in non_finite_yaml_cases() {
            std::fs::write(&path, yaml).unwrap();
            let Err(error) = CorrelationConfig::load(&path) else {
                panic!("standalone load accepted non-finite {field}");
            };
            assert!(error.to_string().contains(field));
        }
    }

    #[test]
    fn non_finite_correlation_settings_load() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("prefixd.yaml");
        for (field, yaml) in non_finite_yaml_cases() {
            let mut settings: crate::config::Settings =
                crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
            settings.correlation = crate::config::parse_yaml(&yaml).unwrap();
            std::fs::write(&path, serde_saphyr::to_string(&settings).unwrap()).unwrap();
            let Err(error) = crate::config::Settings::load(&path) else {
                panic!("settings load accepted non-finite {field}");
            };
            assert!(error.to_string().contains(field));
        }
    }

    #[test]
    fn non_finite_correlation_confidence_mapping_control() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("correlation.yaml");
        for value in [".nan", ".inf", "-.inf"] {
            let yaml =
                format!("sources:\n  detector:\n    confidence_mapping:\n      ban: {value}\n");
            let config: CorrelationConfig = crate::config::parse_yaml(&yaml).unwrap();
            assert!(
                config
                    .validate_fields()
                    .iter()
                    .any(|error| error.contains("confidence_mapping"))
            );
            std::fs::write(&path, yaml).unwrap();
            assert!(CorrelationConfig::load(&path).is_err());
        }
    }

    #[test]
    fn finite_correlation_threshold_and_weight_boundaries() {
        for threshold in [0.0, 1.0] {
            for weight in [0.0, -0.0, 2.0, f32::MAX] {
                let mut config = CorrelationConfig {
                    confidence_threshold: threshold,
                    default_weight: weight,
                    ..Default::default()
                };
                config.sources.insert(
                    "detector".into(),
                    SourceConfig {
                        weight,
                        confidence_mapping: HashMap::from([("ban".into(), threshold)]),
                        ..Default::default()
                    },
                );
                assert!(
                    config.validate_fields().is_empty(),
                    "rejected finite threshold={threshold}, weight={weight}"
                );
            }
        }
        for threshold in [-f32::EPSILON, 1.0 + f32::EPSILON] {
            let config = CorrelationConfig {
                confidence_threshold: threshold,
                ..Default::default()
            };
            assert!(
                config
                    .validate_fields()
                    .iter()
                    .any(|error| error.contains("confidence_threshold"))
            );
        }
    }

    #[test]
    fn test_validate_invalid_config() {
        let config = CorrelationConfig {
            window_seconds: 0,
            min_sources: 0,
            confidence_threshold: 2.0,
            default_weight: -1.0,
            ..Default::default()
        };
        let errors = config.validate_fields();
        assert!(
            errors.len() >= 4,
            "should have at least 4 errors: {:?}",
            errors
        );
    }

    #[test]
    fn test_validate_invalid_source_weight() {
        let mut config = CorrelationConfig::default();
        config.sources.insert(
            "bad_source".to_string(),
            SourceConfig {
                weight: -0.5,
                r#type: "detector".to_string(),
                confidence_mapping: HashMap::new(),
                ..Default::default()
            },
        );
        let errors = config.validate_fields();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("bad_source"));
    }

    #[test]
    fn test_validate_invalid_confidence_mapping() {
        let mut config = CorrelationConfig::default();
        let mut mapping = HashMap::new();
        mapping.insert("ban".to_string(), 1.5);
        config.sources.insert(
            "fnm".to_string(),
            SourceConfig {
                weight: 1.0,
                r#type: "detector".to_string(),
                confidence_mapping: mapping,
                ..Default::default()
            },
        );
        let errors = config.validate_fields();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("confidence_mapping"));
    }

    #[test]
    fn test_redacted_includes_safe_fields() {
        let mut config = CorrelationConfig {
            enabled: true,
            ..Default::default()
        };
        config.sources.insert(
            "fastnetmon".to_string(),
            SourceConfig {
                weight: 2.0,
                r#type: "detector".to_string(),
                confidence_mapping: HashMap::new(),
                ..Default::default()
            },
        );
        let redacted = config.redacted();
        assert_eq!(redacted["enabled"], true);
        assert_eq!(redacted["window_seconds"], 300);
        assert_eq!(redacted["min_sources"], 1);
        assert_eq!(redacted["confidence_threshold"], 0.5);
        assert_eq!(redacted["default_weight"], 1.0);
        assert_eq!(redacted["sources"]["fastnetmon"]["weight"], 2.0);
        assert_eq!(redacted["sources"]["fastnetmon"]["type"], "detector");
    }

    #[test]
    fn test_decay_default_is_disabled() {
        let cfg = CorrelationConfig::default();
        assert_eq!(cfg.confidence_decay_half_life_seconds, 0);
        assert_eq!(cfg.effective_decay_half_life(None), 0);
    }

    #[test]
    fn test_decay_global_used_when_no_override() {
        let cfg = CorrelationConfig {
            confidence_decay_half_life_seconds: 90,
            ..Default::default()
        };
        assert_eq!(cfg.effective_decay_half_life(None), 90);
    }

    #[test]
    fn test_decay_playbook_override_takes_precedence() {
        let cfg = CorrelationConfig {
            confidence_decay_half_life_seconds: 90,
            ..Default::default()
        };
        let override_ = PlaybookCorrelationOverride {
            confidence_decay_half_life_seconds: Some(15),
            ..Default::default()
        };
        assert_eq!(cfg.effective_decay_half_life(Some(&override_)), 15);
    }

    #[test]
    fn test_decay_playbook_override_can_disable() {
        // Some(0) explicitly disables even when global is non-zero.
        let cfg = CorrelationConfig {
            confidence_decay_half_life_seconds: 90,
            ..Default::default()
        };
        let override_ = PlaybookCorrelationOverride {
            confidence_decay_half_life_seconds: Some(0),
            ..Default::default()
        };
        assert_eq!(cfg.effective_decay_half_life(Some(&override_)), 0);
    }

    #[test]
    fn test_decay_validation_rejects_excessive_half_life() {
        // half_life > 10 * window is flagged as a likely misconfiguration.
        let cfg = CorrelationConfig {
            window_seconds: 60,
            confidence_decay_half_life_seconds: 700,
            ..Default::default()
        };
        let errs = cfg.validate_fields();
        assert!(
            errs.iter()
                .any(|e| e.contains("confidence_decay_half_life_seconds")),
            "expected decay validation error, got: {:?}",
            errs
        );
    }

    #[test]
    fn test_decay_validation_accepts_within_bound() {
        let cfg = CorrelationConfig {
            window_seconds: 60,
            confidence_decay_half_life_seconds: 600,
            ..Default::default()
        };
        let errs = cfg.validate_fields();
        assert!(
            errs.is_empty(),
            "expected no errors at exact 10x bound, got: {:?}",
            errs
        );
    }

    #[test]
    fn test_decay_appears_in_redacted_view() {
        let cfg = CorrelationConfig {
            confidence_decay_half_life_seconds: 120,
            ..Default::default()
        };
        let r = cfg.redacted();
        assert_eq!(r["confidence_decay_half_life_seconds"], 120);
    }

    #[test]
    fn test_save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("correlation.yaml");

        let mut config = CorrelationConfig {
            enabled: true,
            min_sources: 3,
            ..Default::default()
        };
        config.sources.insert(
            "test".to_string(),
            SourceConfig {
                weight: 1.5,
                r#type: "detector".to_string(),
                confidence_mapping: HashMap::new(),
                ..Default::default()
            },
        );

        config.save(&path).unwrap();
        assert!(path.exists());

        let loaded = CorrelationConfig::load(&path).unwrap();
        assert!(loaded.enabled);
        assert_eq!(loaded.min_sources, 3);
        assert_eq!(loaded.sources["test"].weight, 1.5);
    }

    fn webhook_adapter_for_tests() -> super::super::webhook::WebhookAdapter {
        super::super::webhook::WebhookAdapter {
            name: "radware".into(),
            description: String::new(),
            enabled: true,
            auth: super::super::webhook::WebhookAuth::Hmac {
                secret_env: "PREFIXD_WEBHOOK_RADWARE".into(),
                header: "X-Signature-SHA256".into(),
                algorithm: "sha256".into(),
            },
            root_path: None,
            fields: super::super::webhook::WebhookFieldMap {
                victim_ip: "$.target.ip".into(),
                vector: None,
                timestamp: None,
                bps: None,
                pps: None,
                confidence: None,
                source_id: None,
                top_dst_ports: None,
                top_src_ports: None,
                action: None,
            },
            vector_map: HashMap::new(),
            default_vector: None,
            confidence_scale: None,
            source_id_prefix: None,
            transforms: HashMap::new(),
        }
    }

    #[test]
    fn redacted_names_only_namespaced_secret_variables() {
        let mut config = CorrelationConfig::default();
        let mut adapter = webhook_adapter_for_tests();
        for (secret_env, shown) in [
            ("PREFIXD_WEBHOOK_RADWARE_2", true),
            ("pasted-secret", false),
            ("PREFIXD_WEBHOOK_RADWARE=pasted-secret", false),
            ("PREFIXD_WEBHOOK_pasted", false),
            ("PREFIXD_WEBHOOK_RADWARE\n", false),
            ("PREFIXD_WEBHOOK_", false),
        ] {
            if let super::super::webhook::WebhookAuth::Hmac {
                secret_env: env, ..
            } = &mut adapter.auth
            {
                *env = secret_env.into();
            }
            config.webhook_adapters = vec![adapter.clone()];
            let view = config.redacted();
            assert_eq!(
                view["webhook_adapters"][0]["auth"].get("secret_env"),
                shown.then(|| secret_env.into()).as_ref()
            );

            // The editor sends the view back unchanged.
            let edited: CorrelationConfig = serde_json::from_value(view).unwrap();
            let errors = edited.validate_fields();
            if shown {
                assert!(errors.is_empty(), "{errors:?}");
                assert_eq!(
                    serde_json::to_value(&edited).unwrap(),
                    serde_json::to_value(&config).unwrap()
                );
            } else {
                assert_eq!(errors.len(), 1, "{errors:?}");
                assert!(errors[0].contains("'radware'") && errors[0].contains("auth.secret_env"));
                assert!(!errors[0].contains("pasted"));
                for enabled in [true, false] {
                    config.webhook_adapters[0].enabled = enabled;
                    let ingest = IngestAuthorization {
                        auth_mode: crate::config::AuthMode::Credentials,
                        detector_sources: &[],
                        prefix_sources: &[],
                    };
                    assert_eq!(config.validate(&ingest), errors, "enabled: {enabled}");
                }
            }
        }
    }

    #[test]
    fn validate_rejects_nonpositive_confidence_scale() {
        let mut config = CorrelationConfig::default();
        let mut adapter = webhook_adapter_for_tests();
        adapter.confidence_scale = Some(0.0);
        config.webhook_adapters.push(adapter);
        let errors = config.validate_fields();
        assert!(
            errors.iter().any(|e| e.contains("confidence_scale")),
            "expected confidence_scale error, got {errors:?}"
        );
    }

    #[test]
    fn validate_rejects_non_finite_confidence_scale() {
        let mut config = CorrelationConfig::default();
        let mut adapter = webhook_adapter_for_tests();
        adapter.confidence_scale = Some(f32::INFINITY);
        config.webhook_adapters.push(adapter);
        let errors = config.validate_fields();
        assert!(
            errors.iter().any(|e| e.contains("confidence_scale")),
            "expected confidence_scale error, got {errors:?}"
        );
    }

    #[test]
    fn validate_rejects_empty_hmac_secret_env() {
        let mut config = CorrelationConfig::default();
        let mut adapter = webhook_adapter_for_tests();
        adapter.auth = super::super::webhook::WebhookAuth::Hmac {
            secret_env: "   ".into(),
            header: "X-Signature-SHA256".into(),
            algorithm: "sha256".into(),
        };
        config.webhook_adapters.push(adapter);
        let errors = config.validate_fields();
        assert!(
            errors.iter().any(|e| e.contains("secret_env")),
            "expected secret_env error, got {errors:?}"
        );
    }

    #[test]
    fn validate_rejects_empty_hmac_header() {
        let mut config = CorrelationConfig::default();
        let mut adapter = webhook_adapter_for_tests();
        adapter.auth = super::super::webhook::WebhookAuth::Hmac {
            secret_env: "SECRET".into(),
            header: String::new(),
            algorithm: "sha256".into(),
        };
        config.webhook_adapters.push(adapter);
        let errors = config.validate_fields();
        assert!(
            errors.iter().any(|e| e.contains("auth.header")),
            "expected auth.header error, got {errors:?}"
        );
    }

    #[test]
    fn validate_rejects_unknown_hmac_algorithm() {
        let mut config = CorrelationConfig::default();
        let mut adapter = webhook_adapter_for_tests();
        adapter.auth = super::super::webhook::WebhookAuth::Hmac {
            secret_env: "SECRET".into(),
            header: "X-Signature-SHA256".into(),
            algorithm: "sha512".into(),
        };
        config.webhook_adapters.push(adapter);
        let errors = config.validate_fields();
        assert!(
            errors.iter().any(|e| e.contains("auth.algorithm")),
            "expected auth.algorithm error, got {errors:?}"
        );
    }

    #[test]
    fn validate_accepts_valid_webhook_adapter() {
        let mut config = CorrelationConfig::default();
        let mut adapter = webhook_adapter_for_tests();
        adapter.confidence_scale = Some(100.0);
        config.webhook_adapters.push(adapter);
        let errors = config.validate_fields();
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    // ── Corroborating source mode + match_dimensions ──────────────────

    #[test]
    fn default_source_mode_is_primary() {
        let src: SourceConfig = crate::config::parse_yaml("weight: 1.0\ntype: detector").unwrap();
        assert_eq!(src.mode, SourceMode::Primary);
        assert!(src.match_dimensions.is_empty());
    }

    #[test]
    fn source_mode_corroborating_deserializes() {
        let yaml = r#"
weight: 0.5
type: telemetry
mode: corroborating
match_dimensions: [customer_id, pop]
"#;
        let src: SourceConfig = crate::config::parse_yaml(yaml).unwrap();
        assert_eq!(src.mode, SourceMode::Corroborating);
        assert_eq!(
            src.match_dimensions,
            vec![MatchDimension::CustomerId, MatchDimension::Pop]
        );
    }

    #[test]
    fn validate_rejects_corroborating_without_match_dimensions() {
        let mut config = CorrelationConfig::default();
        config.sources.insert(
            "router-cpu".into(),
            SourceConfig {
                weight: 0.5,
                r#type: "telemetry".into(),
                confidence_mapping: HashMap::new(),
                mode: SourceMode::Corroborating,
                match_dimensions: vec![],
                reports_end: None,
                heartbeat_interval_seconds: None,
                heartbeat_traffic: None,
            },
        );
        let errors = config.validate_fields();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("match_dimensions must be non-empty")),
            "expected match_dimensions error, got {errors:?}"
        );
    }

    #[test]
    fn validate_rejects_match_dimensions_on_primary() {
        let mut config = CorrelationConfig::default();
        config.sources.insert(
            "fastnetmon".into(),
            SourceConfig {
                weight: 1.0,
                r#type: "detector".into(),
                confidence_mapping: HashMap::new(),
                mode: SourceMode::Primary,
                match_dimensions: vec![MatchDimension::Pop],
                reports_end: None,
                heartbeat_interval_seconds: None,
                heartbeat_traffic: None,
            },
        );
        let errors = config.validate_fields();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("only valid for mode=corroborating")),
            "expected primary-mode error, got {errors:?}"
        );
    }

    #[test]
    fn validate_accepts_valid_corroborating_source() {
        let mut config = CorrelationConfig::default();
        config.sources.insert(
            "router-cpu".into(),
            SourceConfig {
                weight: 0.5,
                r#type: "telemetry".into(),
                confidence_mapping: HashMap::new(),
                mode: SourceMode::Corroborating,
                match_dimensions: vec![MatchDimension::Pop, MatchDimension::CustomerId],
                reports_end: None,
                heartbeat_interval_seconds: None,
                heartbeat_traffic: None,
            },
        );
        let errors = config.validate_fields();
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn source_mode_unknown_source_defaults_primary() {
        let config = CorrelationConfig::default();
        assert_eq!(config.source_mode("never-heard-of-it"), SourceMode::Primary);
        assert!(config.match_dimensions("never-heard-of-it").is_empty());
    }

    #[test]
    fn redacted_includes_mode_and_match_dimensions() {
        let mut config = CorrelationConfig::default();
        config.sources.insert(
            "router-cpu".into(),
            SourceConfig {
                weight: 0.5,
                r#type: "telemetry".into(),
                confidence_mapping: HashMap::new(),
                mode: SourceMode::Corroborating,
                match_dimensions: vec![MatchDimension::Pop],
                reports_end: None,
                heartbeat_interval_seconds: None,
                heartbeat_traffic: None,
            },
        );
        let redacted = config.redacted();
        assert_eq!(redacted["sources"]["router-cpu"]["mode"], "corroborating");
        let dims = &redacted["sources"]["router-cpu"]["match_dimensions"];
        assert_eq!(dims[0], "pop");
    }

    #[test]
    fn invalid_match_dimension_value_fails_deserialize() {
        let yaml = r#"
weight: 0.5
mode: corroborating
match_dimensions: [customer_id, bogus_dimension]
"#;
        let res: Result<SourceConfig, _> = crate::config::parse_yaml(yaml);
        assert!(res.is_err(), "expected deserialize error");
    }

    #[test]
    fn validate_rejects_nul_in_source_id_prefix_without_echo() {
        let marker = "seed-nul-prefix";
        let mut config = CorrelationConfig::default();
        let mut adapter = webhook_adapter_for_tests();
        adapter.source_id_prefix = Some(format!("prefix\0{marker}"));
        config.webhook_adapters.push(adapter);
        let errors = config.validate_fields();
        assert!(
            errors.iter().any(|error| error
                == "webhook_adapter[0]: source_id_prefix must not contain a NUL character"),
            "{errors:?}"
        );
        assert!(!errors.join("\n").contains(marker), "{errors:?}");
    }
}
