//! Generic webhook adapter.
//!
//! Accepts arbitrary JSON payloads from any detector or telemetry source and
//! maps them to [`AttackEventInput`] via operator-defined JSONPath expressions.
//!
//! Adapters are configured per-name in `correlation.yaml` and reachable at
//! `POST /v1/signals/webhook/{name}`. Each adapter specifies:
//!
//! - `fields`: JSONPath -> event field mapping
//! - `auth`: HMAC, bearer, or none
//! - `root_path`: optional iterator for batched payloads
//! - `vector_map`: optional detector-vector string normalization
//! - `confidence_scale`: optional divisor for extracted confidence
//!
//! See `docs/reference/configuration.md` for the full schema and examples.

use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json_path::JsonPath;
use sha2::Sha256;
use std::collections::HashMap;
use subtle::ConstantTimeEq;

use crate::domain::{AttackEventInput, AttackVector};

type HmacSha256 = Hmac<Sha256>;

/// Webhook adapter spec loaded from correlation.yaml.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct WebhookAdapter {
    /// URL-path segment: lowercase alphanumerics and hyphens.
    pub name: String,

    /// Human-readable description.
    #[serde(default)]
    pub description: String,

    /// Whether the adapter is active. Disabled adapters return 404.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Authentication scheme for this adapter.
    pub auth: WebhookAuth,

    /// Optional JSONPath to extract an array of alert nodes from the payload.
    /// If absent, the whole payload is treated as a single event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_path: Option<String>,

    /// JSONPath mapping for event fields. `victim_ip` is required.
    pub fields: WebhookFieldMap,

    /// Optional normalization map for the `vector` string extracted from payload.
    /// Keys are the raw detector strings, values are prefixd vector names
    /// (udp_flood, udp_amplification, syn_flood, ack_flood, icmp_flood, unknown).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub vector_map: HashMap<String, String>,

    /// Fallback vector when `fields.vector` is missing or not in `vector_map`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_vector: Option<String>,

    /// If set, the extracted confidence value is divided by this. Useful when
    /// a detector reports confidence on a 0-100 scale (set `confidence_scale: 100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_scale: Option<f32>,

    /// Optional prefix prepended to extracted `source_id` values (for dedup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id_prefix: Option<String>,

    /// Optional per-field transforms applied after JSONPath extraction.
    /// The key is the event field name (`bps`, `pps`, `confidence`, `vector`).
    /// Transforms run after `vector_map` and before `confidence_scale`. See
    /// [`WebhookTransform`].
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub transforms: HashMap<String, WebhookTransform>,
}

impl WebhookAdapter {
    /// The root selects the node for both extraction and computed transforms.
    /// Keep admission's comparison and the pass fingerprint on the same inputs.
    pub(crate) fn confidence_inputs(&self) -> impl Serialize + PartialEq + '_ {
        (
            &self.root_path,
            &self.fields.confidence,
            self.transforms.get("confidence"),
            self.confidence_scale,
        )
    }
}

/// Operator-defined transform applied to an extracted field value.
///
/// Three variants cover the common shapes that map cleanly to detector
/// payloads in the wild:
///
/// - `unit_conversion` — multiply a numeric value by a constant (Mbps→bps,
///   kpps→pps, percentage→ratio, etc.).
/// - `regex_extract` — pull a capture group out of a string (extract a vector
///   name from a free-form alert description).
/// - `computed` — replace the extracted value with the product of one or more
///   JSONPath extractions, scaled by a constant (derive `bps` from packets ×
///   packet_size × 8).
///
/// Each field can have at most one transform; transforms are applied
/// post-JSONPath but pre-validation. For `computed`, the field's primary
/// JSONPath is bypassed in favor of the transform's `paths`. Numeric
/// transforms on null/missing values are a no-op (the field stays `None`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WebhookTransform {
    /// Multiply the extracted numeric value by `multiplier`. Useful for unit
    /// conversion: `Mbps → bps` is `multiplier: 1_000_000`. NaN/infinite
    /// multipliers are rejected at compile time.
    UnitConversion { multiplier: f64 },

    /// Apply `pattern` to the extracted string value and replace it with the
    /// capture group identified by `group` (defaults to 0 = whole match). If
    /// the pattern does not match or the group index is out of range, the
    /// field is set to `None` (treated as "missing"). The regex is compiled
    /// once at adapter registration.
    RegexExtract {
        pattern: String,
        #[serde(default)]
        group: usize,
    },

    /// Bypass the primary JSONPath for this field and instead compute its
    /// value as `scale * Π(extract(path_i))` where each path resolves to a
    /// numeric node. Any path that resolves to null or a non-number causes
    /// the field to be `None`. Useful for fields not directly present in the
    /// payload: e.g. derive `bps = packets * avg_size_bytes * 8` from a
    /// payload that only carries `packets` and `avg_size_bytes`.
    Computed {
        paths: Vec<String>,
        #[serde(default = "default_scale")]
        scale: f64,
    },
}

fn default_scale() -> f64 {
    1.0
}

/// JSONPath expressions for each mapped event field.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct WebhookFieldMap {
    /// Required: JSONPath that extracts the victim IP string.
    pub victim_ip: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bps: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pps: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_dst_ports: Option<String>,
    /// JSONPath to an array of UDP source ports, ranked by the detector.
    /// Read on bans only; a non-port entry is a per-event error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_src_ports: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

/// Authentication scheme for a webhook adapter.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum WebhookAuth {
    /// HMAC-SHA256 signature verification. Secret loaded from `secret_env`.
    Hmac {
        /// Name of the `PREFIXD_WEBHOOK_` environment variable holding the HMAC
        /// secret. Required in the file and in a `PUT`; a response leaves out a
        /// name outside that namespace. Missing reads as empty, so validation
        /// can name the adapter.
        #[serde(default)]
        secret_env: String,
        /// Request header carrying the hex-encoded HMAC digest.
        #[serde(default = "default_hmac_header")]
        header: String,
        /// Hash algorithm. Only `sha256` supported in v1.
        #[serde(default = "default_hmac_algorithm")]
        algorithm: String,
    },
    /// Authenticated session (reuses the global auth backend).
    Bearer,
    /// No authentication. Insecure; use only in trusted networks.
    None,
}

/// Keys each [`WebhookAuth`] variant declares; see
/// [`crate::config::unknown_tagged_keys`].
const AUTH_KEYS: [(&str, &[&str]); 3] = [
    ("hmac", &["secret_env", "header", "algorithm"]),
    ("bearer", &[]),
    ("none", &[]),
];

/// Keys each [`WebhookTransform`] variant declares.
const TRANSFORM_KEYS: [(&str, &[&str]); 3] = [
    ("unit_conversion", &["multiplier"]),
    ("regex_extract", &["pattern", "group"]),
    ("computed", &["paths", "scale"]),
];

/// The keys of each adapter's internally tagged `auth` and `transforms`
/// entries, read without values. Keys this release ignores there, such as
/// `webhook_adapters[0].auth.heder`, are reported by path; the rest of an
/// adapter is reported by the loader itself.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct AdapterKeys {
    #[serde(default)]
    webhook_adapters: Vec<AdapterProbe>,
}

#[derive(Debug, Default, Deserialize)]
struct AdapterProbe {
    #[serde(default)]
    auth: Option<crate::config::TaggedKeys>,
    #[serde(default)]
    transforms: std::collections::BTreeMap<String, crate::config::TaggedKeys>,
}

impl AdapterKeys {
    pub(crate) fn unknown(&self) -> Vec<String> {
        let mut unknown = Vec::new();
        for (index, adapter) in self.webhook_adapters.iter().enumerate() {
            let path = format!("webhook_adapters[{index}]");
            if let Some(auth) = &adapter.auth {
                unknown.extend(crate::config::unknown_tagged_keys(
                    auth,
                    &format!("{path}.auth"),
                    &AUTH_KEYS,
                ));
            }
            for (field, transform) in &adapter.transforms {
                unknown.extend(crate::config::unknown_tagged_keys(
                    transform,
                    &format!("{path}.transforms.{}", crate::config::redacted_key(field)),
                    &TRANSFORM_KEYS,
                ));
            }
        }
        unknown
    }
}

fn default_true() -> bool {
    true
}

fn default_hmac_header() -> String {
    "X-Signature-SHA256".to_string()
}

fn default_hmac_algorithm() -> String {
    "sha256".to_string()
}

/// Error produced when mapping a single payload node to an `AttackEventInput`.
#[derive(Debug, thiserror::Error)]
pub enum MapError {
    #[error("invalid JSONPath expression '{path}' for field '{field}': {source}")]
    InvalidPath {
        field: String,
        path: String,
        source: serde_json_path::ParseError,
    },
    #[error("required field '{0}' missing from payload")]
    MissingRequired(&'static str),
    #[error("field '{field}' has wrong type in payload (expected {expected})")]
    WrongType {
        field: &'static str,
        expected: &'static str,
    },
    #[error("invalid IP address '{0}' in payload")]
    InvalidIp(String),
    #[error("invalid timestamp '{0}' in payload")]
    InvalidTimestamp(String),
    #[error("invalid value for field '{field}' (expected {expected})")]
    InvalidValue {
        field: &'static str,
        expected: &'static str,
    },
    #[error("invalid regex '{pattern}' in transform for field '{field}': {source}")]
    InvalidRegex {
        field: String,
        pattern: String,
        source: regex::Error,
    },
    #[error("invalid transform multiplier '{value}' for field '{field}' (must be finite)")]
    InvalidMultiplier { field: String, value: f64 },
    #[error(
        "transform for field '{0}' is not allowed (only bps, pps, confidence, vector supported)"
    )]
    UnsupportedTransformField(String),
    #[error(
        "transform variant '{variant}' is not allowed on field '{field}' (expected a {expected} field)"
    )]
    TransformTypeMismatch {
        field: String,
        variant: &'static str,
        expected: &'static str,
    },
}

/// Validate that a webhook adapter name is safe for use as a URL path segment.
///
/// Allowed: `[a-z0-9-]{1,64}` (lowercase alphanumerics + hyphens).
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Compiled JSONPath expressions for a single adapter.
///
/// Caching these lets the hot path (event ingestion) skip re-parsing on every
/// request. Build once at adapter registration or per-request if the config
/// changes often.
pub struct CompiledAdapter {
    pub root: Option<JsonPath>,
    pub victim_ip: JsonPath,
    pub vector: Option<JsonPath>,
    pub timestamp: Option<JsonPath>,
    pub bps: Option<JsonPath>,
    pub pps: Option<JsonPath>,
    pub confidence: Option<JsonPath>,
    pub source_id: Option<JsonPath>,
    pub top_dst_ports: Option<JsonPath>,
    pub top_src_ports: Option<JsonPath>,
    pub action: Option<JsonPath>,
    pub transforms: HashMap<String, CompiledTransform>,
}

/// Pre-validated transform, with regex/JSONPath pre-parsed.
pub enum CompiledTransform {
    UnitConversion { multiplier: f64 },
    RegexExtract { regex: Regex, group: usize },
    Computed { paths: Vec<JsonPath>, scale: f64 },
}

const NUMERIC_FIELDS: &[&str] = &["bps", "pps", "confidence"];
const STRING_FIELDS: &[&str] = &["vector"];
const ALLOWED_TRANSFORM_FIELDS: &[&str] = &["bps", "pps", "confidence", "vector"];

impl CompiledAdapter {
    pub(crate) fn confidence_value<'a>(
        &self,
        node: &'a Value,
    ) -> Result<Option<&'a Value>, MapError> {
        match self.confidence.as_ref() {
            Some(path) => one_value("confidence", path, node),
            None => Ok(None),
        }
    }

    pub fn compile(adapter: &WebhookAdapter) -> Result<Self, MapError> {
        let compile_opt =
            |field: &'static str, path: &Option<String>| -> Result<Option<JsonPath>, MapError> {
                match path.as_ref() {
                    Some(p) => match JsonPath::parse(p) {
                        Ok(j) => Ok(Some(j)),
                        Err(source) => Err(MapError::InvalidPath {
                            field: field.to_string(),
                            path: p.clone(),
                            source,
                        }),
                    },
                    None => Ok(None),
                }
            };

        Ok(Self {
            root: compile_opt("root_path", &adapter.root_path)?,
            victim_ip: JsonPath::parse(&adapter.fields.victim_ip).map_err(|source| {
                MapError::InvalidPath {
                    field: "victim_ip".to_string(),
                    path: adapter.fields.victim_ip.clone(),
                    source,
                }
            })?,
            vector: compile_opt("vector", &adapter.fields.vector)?,
            timestamp: compile_opt("timestamp", &adapter.fields.timestamp)?,
            bps: compile_opt("bps", &adapter.fields.bps)?,
            pps: compile_opt("pps", &adapter.fields.pps)?,
            confidence: compile_opt("confidence", &adapter.fields.confidence)?,
            source_id: compile_opt("source_id", &adapter.fields.source_id)?,
            top_dst_ports: compile_opt("top_dst_ports", &adapter.fields.top_dst_ports)?,
            top_src_ports: compile_opt("top_src_ports", &adapter.fields.top_src_ports)?,
            action: compile_opt("action", &adapter.fields.action)?,
            transforms: compile_transforms(&adapter.transforms)?,
        })
    }
}

fn compile_transforms(
    raw: &HashMap<String, WebhookTransform>,
) -> Result<HashMap<String, CompiledTransform>, MapError> {
    let mut out = HashMap::with_capacity(raw.len());
    for (field, transform) in raw {
        if !ALLOWED_TRANSFORM_FIELDS.contains(&field.as_str()) {
            return Err(MapError::UnsupportedTransformField(field.clone()));
        }
        let compiled = match transform {
            WebhookTransform::UnitConversion { multiplier } => {
                if !NUMERIC_FIELDS.contains(&field.as_str()) {
                    return Err(MapError::TransformTypeMismatch {
                        field: field.clone(),
                        variant: "unit_conversion",
                        expected: "numeric (bps, pps, or confidence)",
                    });
                }
                if !multiplier.is_finite() {
                    return Err(MapError::InvalidMultiplier {
                        field: field.clone(),
                        value: *multiplier,
                    });
                }
                CompiledTransform::UnitConversion {
                    multiplier: *multiplier,
                }
            }
            WebhookTransform::RegexExtract { pattern, group } => {
                if !STRING_FIELDS.contains(&field.as_str()) {
                    return Err(MapError::TransformTypeMismatch {
                        field: field.clone(),
                        variant: "regex_extract",
                        expected: "string (vector)",
                    });
                }
                let regex = Regex::new(pattern).map_err(|source| MapError::InvalidRegex {
                    field: field.clone(),
                    pattern: pattern.clone(),
                    source,
                })?;
                CompiledTransform::RegexExtract {
                    regex,
                    group: *group,
                }
            }
            WebhookTransform::Computed { paths, scale } => {
                if !NUMERIC_FIELDS.contains(&field.as_str()) {
                    return Err(MapError::TransformTypeMismatch {
                        field: field.clone(),
                        variant: "computed",
                        expected: "numeric (bps, pps, or confidence)",
                    });
                }
                if !scale.is_finite() {
                    return Err(MapError::InvalidMultiplier {
                        field: field.clone(),
                        value: *scale,
                    });
                }
                let compiled_paths: Vec<JsonPath> = paths
                    .iter()
                    .map(|p| {
                        JsonPath::parse(p).map_err(|source| MapError::InvalidPath {
                            field: field.clone(),
                            path: p.clone(),
                            source,
                        })
                    })
                    .collect::<Result<_, _>>()?;
                CompiledTransform::Computed {
                    paths: compiled_paths,
                    scale: *scale,
                }
            }
        };
        out.insert(field.clone(), compiled);
    }
    Ok(out)
}

/// Extract zero or more `AttackEventInput`s from a payload using adapter rules.
///
/// If the adapter has a `root_path`, each matching JSON node produces one event.
/// Otherwise the whole body is mapped once.
pub fn map_payload(
    adapter: &WebhookAdapter,
    compiled: &CompiledAdapter,
    body: &Value,
) -> Vec<Result<AttackEventInput, MapError>> {
    let nodes: Vec<&Value> = match &compiled.root {
        Some(root) => root.query(body).all().into_iter().collect(),
        None => vec![body],
    };

    nodes
        .into_iter()
        .map(|n| map_one(adapter, compiled, n))
        .collect()
}

fn map_one(
    adapter: &WebhookAdapter,
    compiled: &CompiledAdapter,
    node: &Value,
) -> Result<AttackEventInput, MapError> {
    let victim_ip_val = one_value("victim_ip", &compiled.victim_ip, node)?
        .ok_or(MapError::MissingRequired("victim_ip"))?;
    let victim_ip = victim_ip_val
        .as_str()
        .ok_or(MapError::WrongType {
            field: "victim_ip",
            expected: "string",
        })?
        .to_string();
    if victim_ip.parse::<std::net::IpAddr>().is_err() {
        return Err(MapError::InvalidIp(victim_ip));
    }

    let vector = {
        let raw = match compiled.vector.as_ref() {
            Some(path) => {
                one_value("vector", path, node)?.and_then(|v| v.as_str().map(str::to_string))
            }
            None => None,
        };
        let transformed = apply_string_transform(raw, compiled.transforms.get("vector"));
        resolve_vector(adapter, transformed.as_deref())
    };

    let action_val = match compiled.action.as_ref() {
        Some(path) => one_value("action", path, node)?,
        None => None,
    };
    let action = match action_val {
        None | Some(Value::Null) => "ban".to_string(),
        Some(Value::String(s)) if s == "ban" || s == "unban" => s.clone(),
        Some(_) => {
            return Err(MapError::InvalidValue {
                field: "action",
                expected: "\"ban\" or \"unban\"",
            });
        }
    };

    let confidence_transform = compiled.transforms.get("confidence");
    let confidence_raw = if matches!(
        confidence_transform,
        Some(CompiledTransform::Computed { .. })
    ) {
        None
    } else {
        match compiled.confidence_value(node) {
            Ok(value) => value.and_then(Value::as_f64),
            Err(_) if action == "unban" => None,
            Err(error) => return Err(error),
        }
    };
    let confidence_after_transform =
        match apply_numeric_transform("confidence", confidence_raw, node, confidence_transform) {
            Err(_) if action == "unban" => None,
            result => result?,
        };
    let confidence = confidence_after_transform.map(|c| {
        let scaled = adapter.confidence_scale.map(|s| c / s as f64).unwrap_or(c);
        (scaled as f32).clamp(0.0, 1.0)
    });

    let source_id_val = match compiled.source_id.as_ref() {
        Some(path) => one_value("source_id", path, node)?,
        None => None,
    };
    let event_id = source_id_val
        .and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.trim().is_empty())
        .map(|s| match &adapter.source_id_prefix {
            Some(pfx) => format!("{pfx}{s}"),
            None => s,
        });

    // An unban must still reach the original rules even with a bad or
    // several-match time, size, confidence or port. Its time is only recorded,
    // so a bad one becomes the receipt time.
    let timestamp = || -> Result<Timestamp, MapError> {
        match compiled.timestamp.as_ref() {
            Some(path) => match one_value("timestamp", path, node)? {
                Some(v) => {
                    let s = v.as_str().ok_or(MapError::WrongType {
                        field: "timestamp",
                        expected: "string",
                    })?;
                    crate::time::parse_report(s)
                        .map_err(|_| MapError::InvalidTimestamp(s.to_string()))
                }
                None => Ok(Timestamp::now()),
            },
            None => Ok(Timestamp::now()),
        }
    };
    let timestamp = match timestamp() {
        Err(_) if action == "unban" => Timestamp::now(),
        timestamp => timestamp?,
    };
    let size = |field, path, transform| match extract_numeric(field, path, node, transform) {
        Err(_) if action == "unban" => Ok(None),
        size => size,
    };
    let bps = size("bps", &compiled.bps, compiled.transforms.get("bps"))?;
    let pps = size("pps", &compiled.pps, compiled.transforms.get("pps"))?;
    let (top_dst_ports, top_src_ports) = if action == "ban" {
        (
            extract_ports("top_dst_ports", compiled.top_dst_ports.as_ref(), node)?,
            extract_ports("top_src_ports", compiled.top_src_ports.as_ref(), node)?,
        )
    } else {
        (None, None)
    };

    Ok(AttackEventInput {
        event_id,
        timestamp,
        source: adapter.name.clone(),
        victim_ip,
        vector,
        bps,
        pps,
        direction: None,
        outgoing_bps: None,
        outgoing_pps: None,
        top_dst_ports,
        top_src_ports,
        confidence,
        action,
        raw_details: Some(node.clone()),
    })
}

/// A field path selects at most one value. Several matches are not a missing
/// field: dropping them would change the mapped action or widen a rule.
fn one_value<'a>(
    field: &'static str,
    path: &JsonPath,
    node: &'a Value,
) -> Result<Option<&'a Value>, MapError> {
    path.query(node)
        .at_most_one()
        .map_err(|_| MapError::WrongType {
            field,
            expected: "one value",
        })
}

fn extract_ports(
    field: &'static str,
    path: Option<&JsonPath>,
    node: &Value,
) -> Result<Option<Vec<u16>>, MapError> {
    let Some(path) = path else { return Ok(None) };
    let wrong_type = || MapError::WrongType {
        field,
        expected: "array of ports 0-65535",
    };
    // Several matches are not a missing field. Dropping them would widen the rule.
    let value = path.query(node).at_most_one().map_err(|_| wrong_type())?;
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_array()
        .ok_or_else(wrong_type)?
        .iter()
        .map(|port| {
            port.as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(wrong_type)
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn extract_numeric(
    field: &'static str,
    path: &Option<JsonPath>,
    node: &Value,
    transform: Option<&CompiledTransform>,
) -> Result<Option<i64>, MapError> {
    // Computed transforms bypass the primary JSONPath entirely.
    let after = if let Some(CompiledTransform::Computed { paths, scale }) = transform {
        compute_product(field, paths, *scale, node)?
    } else {
        let raw = match path.as_ref() {
            Some(path) => one_value(field, path, node)?.and_then(Value::as_number),
            None => None,
        };
        if transform.is_none() {
            if let Some(integer) = raw.and_then(serde_json::Number::as_i64) {
                return Ok(Some(integer));
            }
        }
        apply_numeric_transform(
            field,
            raw.and_then(serde_json::Number::as_f64),
            node,
            transform,
        )?
    };

    after
        .map(|value| {
            // JSON integer underflow can round to MIN; MAX rounds up to 2^63.
            // Only the exact integer fast path can safely accept the endpoints.
            if value.is_finite() && value > i64::MIN as f64 && value < i64::MAX as f64 {
                // Not toward zero, so a size just below it stays negative.
                Ok(value.floor() as i64)
            } else {
                Err(MapError::InvalidValue {
                    field,
                    expected: "a finite number strictly between -2^63 and 2^63",
                })
            }
        })
        .transpose()
}

fn apply_numeric_transform(
    field: &'static str,
    raw: Option<f64>,
    node: &Value,
    transform: Option<&CompiledTransform>,
) -> Result<Option<f64>, MapError> {
    match transform {
        None => Ok(raw),
        Some(CompiledTransform::UnitConversion { multiplier }) => Ok(raw.map(|v| v * multiplier)),
        Some(CompiledTransform::Computed { paths, scale }) => {
            Ok(compute_product(field, paths, *scale, node)?.filter(|value| value.is_finite()))
        }
        // RegexExtract is rejected at compile time for numeric fields.
        Some(CompiledTransform::RegexExtract { .. }) => Ok(raw),
    }
}

fn apply_string_transform(
    raw: Option<String>,
    transform: Option<&CompiledTransform>,
) -> Option<String> {
    match (raw, transform) {
        (raw, None) => raw,
        (Some(s), Some(CompiledTransform::RegexExtract { regex, group })) => regex
            .captures(&s)
            .and_then(|caps| caps.get(*group))
            .map(|m| m.as_str().to_string()),
        (None, _) => None,
        // UnitConversion / Computed are rejected at compile time for string fields.
        (raw, Some(_)) => raw,
    }
}

fn compute_product(
    field: &'static str,
    paths: &[JsonPath],
    scale: f64,
    node: &Value,
) -> Result<Option<f64>, MapError> {
    let mut product = scale;
    let mut complete = true;
    for p in paths {
        // Check every path for several matches before returning None for a
        // missing or non-numeric value.
        let Some(v) = one_value(field, p, node)? else {
            complete = false;
            continue;
        };
        let Some(n) = (match v {
            Value::Number(n) => n.as_f64(),
            _ => None,
        }) else {
            complete = false;
            continue;
        };
        if complete {
            product *= n;
        }
    }
    Ok(complete.then_some(product))
}

fn resolve_vector(adapter: &WebhookAdapter, raw: Option<&str>) -> AttackVector {
    let normalized: Option<String> = raw.and_then(|r| {
        adapter
            .vector_map
            .get(r)
            .cloned()
            .or_else(|| Some(r.to_string()))
    });
    match normalized {
        Some(s) => s
            .parse::<AttackVector>()
            .unwrap_or_else(|_| fallback_vector(adapter)),
        None => fallback_vector(adapter),
    }
}

fn fallback_vector(adapter: &WebhookAdapter) -> AttackVector {
    adapter
        .default_vector
        .as_ref()
        .and_then(|s| s.parse::<AttackVector>().ok())
        .unwrap_or(AttackVector::Unknown)
}

/// Verify an HMAC-SHA256 signature header against a request body.
///
/// The header value is expected to be a hex-encoded digest, optionally
/// prefixed with `sha256=` (GitHub-style). Comparison is constant-time.
pub fn verify_hmac_sha256(secret: &[u8], body: &[u8], header_value: &str) -> bool {
    let expected_hex = header_value.strip_prefix("sha256=").unwrap_or(header_value);
    let Ok(expected) = hex::decode(expected_hex.trim()) else {
        return false;
    };

    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    let computed = mac.finalize().into_bytes();

    computed.as_slice().ct_eq(&expected).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn basic_adapter() -> WebhookAdapter {
        WebhookAdapter {
            name: "test".into(),
            description: String::new(),
            enabled: true,
            auth: WebhookAuth::None,
            root_path: None,
            fields: WebhookFieldMap {
                victim_ip: "$.target.ip".into(),
                vector: Some("$.alert_type".into()),
                timestamp: Some("$.time".into()),
                bps: Some("$.metrics.bps".into()),
                pps: Some("$.metrics.pps".into()),
                confidence: Some("$.score".into()),
                source_id: Some("$.id".into()),
                top_dst_ports: Some("$.ports".into()),
                top_src_ports: Some("$.src_ports".into()),
                action: Some("$.action".into()),
            },
            vector_map: HashMap::new(),
            default_vector: None,
            confidence_scale: None,
            source_id_prefix: None,
            transforms: HashMap::new(),
        }
    }

    #[test]
    fn valid_name_rules() {
        assert!(is_valid_name("radware"));
        assert!(is_valid_name("fastnetmon-v2"));
        assert!(is_valid_name("detector-99"));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name("Upper"));
        assert!(!is_valid_name("has space"));
        assert!(!is_valid_name("has/slash"));
        assert!(!is_valid_name(&"a".repeat(65)));
    }

    #[test]
    fn maps_top_src_ports_and_amplification_vector() {
        let mut adapter = basic_adapter();
        adapter
            .vector_map
            .insert("NTP_AMP".into(), "udp_amplification".into());
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = |src_ports: Value, action: &str| {
            json!({
                "target": { "ip": "203.0.113.5" },
                "alert_type": "NTP_AMP",
                "src_ports": src_ports,
                "action": action,
            })
        };
        let map = |body: Value| map_payload(&adapter, &compiled, &body).remove(0);

        let event = map(body(json!([123, 11211]), "ban")).unwrap();
        assert_eq!(event.vector, AttackVector::UdpAmplification);
        assert_eq!(event.top_src_ports, Some(vec![123, 11211]));
        // Absent or null stays absent; an empty list stays empty.
        let event = map(json!({ "target": { "ip": "203.0.113.5" } })).unwrap();
        assert_eq!(event.top_src_ports, None);
        assert_eq!(map(body(json!(null), "ban")).unwrap().top_src_ports, None);
        assert_eq!(
            map(body(json!([]), "ban")).unwrap().top_src_ports,
            Some(vec![])
        );
        // A malformed list fails the event rather than shrinking.
        for bad in [
            json!([123, 70000]),
            json!(["123"]),
            json!([-1]),
            json!("123"),
        ] {
            let error = map(body(bad.clone(), "ban")).unwrap_err();
            assert!(
                matches!(
                    error,
                    MapError::WrongType {
                        field: "top_src_ports",
                        ..
                    }
                ),
                "{bad}"
            );
            // An unban never fails on it.
            let event = map(body(bad, "unban")).unwrap();
            assert_eq!(event.top_src_ports, None);
        }
    }

    #[test]
    fn maps_all_fields_happy_path() {
        let adapter = basic_adapter();
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "id": "alert-42",
            "target": { "ip": "203.0.113.5" },
            "alert_type": "udp_flood",
            "time": "2026-01-01T00:00:00Z",
            "metrics": { "bps": 100000, "pps": 200 },
            "score": 0.85,
            "ports": [53, 123],
            "action": "ban",
        });

        let results = map_payload(&adapter, &compiled, &body);
        assert_eq!(results.len(), 1);
        let event = results.into_iter().next().unwrap().unwrap();
        assert_eq!(event.event_id.as_deref(), Some("alert-42"));
        assert_eq!(event.victim_ip, "203.0.113.5");
        assert_eq!(event.vector, AttackVector::UdpFlood);
        assert_eq!(event.bps, Some(100000));
        assert_eq!(event.pps, Some(200));
        assert_eq!(event.confidence, Some(0.85));
        assert_eq!(event.top_dst_ports, Some(vec![53, 123]));
        assert_eq!(event.action, "ban");
        assert_eq!(event.source, "test");
    }

    #[test]
    fn several_action_matches_are_refused_instead_of_defaulting_to_ban() {
        let mut adapter = basic_adapter();
        adapter.fields.action = Some("$.actions[*]".into());
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "actions": ["unban", "unban"],
        });
        let error = map_payload(&adapter, &compiled, &body)
            .remove(0)
            .unwrap_err();
        assert!(
            matches!(
                error,
                MapError::WrongType {
                    field: "action",
                    ..
                }
            ),
            "{error}"
        );
    }

    #[test]
    fn every_mapped_field_refuses_several_matches_and_keeps_missing_and_null() {
        #[derive(Clone, Copy, Debug)]
        enum Case {
            Missing,
            Null,
            One,
            Wrong,
            Several,
        }
        #[derive(Clone, Copy)]
        enum Expect {
            Event(fn(&AttackEventInput) -> bool),
            FreshTimestamp,
            MissingRequired,
            WrongType,
            InvalidIp,
            InvalidValue,
            InvalidTimestamp,
        }

        fn adapter_for(field: &str) -> WebhookAdapter {
            let mut adapter = basic_adapter();
            let path = Some("$.values[*]".to_string());
            match field {
                "victim_ip" => adapter.fields.victim_ip = "$.values[*]".into(),
                "vector" => adapter.fields.vector = path,
                "timestamp" => adapter.fields.timestamp = path,
                "bps" => adapter.fields.bps = path,
                "pps" => adapter.fields.pps = path,
                "confidence" => adapter.fields.confidence = path,
                "source_id" => adapter.fields.source_id = path,
                "top_dst_ports" => adapter.fields.top_dst_ports = path,
                "top_src_ports" => adapter.fields.top_src_ports = path,
                "action" => adapter.fields.action = path,
                other => panic!("unmapped field {other}"),
            }
            adapter
        }

        fn good(field: &str) -> Value {
            match field {
                "victim_ip" => json!("203.0.113.6"),
                "vector" => json!("syn_flood"),
                "timestamp" => json!("2026-01-02T03:04:05Z"),
                "bps" => json!(123),
                "pps" => json!(456),
                "confidence" => json!(0.75),
                "source_id" => json!("id-1"),
                "top_dst_ports" => json!([53, 123]),
                "top_src_ports" => json!([123]),
                "action" => json!("unban"),
                other => panic!("unmapped field {other}"),
            }
        }

        fn wrong(field: &str) -> Value {
            match field {
                "victim_ip" => json!("not-an-ip"),
                "vector" => json!(42),
                "timestamp" => json!("not-a-time"),
                "bps" | "pps" | "confidence" => json!("high"),
                "source_id" => json!(true),
                "top_dst_ports" => json!("53"),
                "top_src_ports" => json!(["123"]),
                "action" => json!("resolved"),
                other => panic!("unmapped field {other}"),
            }
        }

        let base = |case: Case, field: &str| {
            let mut body = json!({
                "target": { "ip": "203.0.113.5" },
                "alert_type": "udp_flood",
                "time": "2026-01-01T00:00:00Z",
                "metrics": { "bps": 100, "pps": 200 },
                "score": 0.5,
                "id": "base-id",
                "ports": [53],
                "src_ports": [123],
                "action": "ban",
            });
            match case {
                Case::Missing => {}
                Case::Null => body["values"] = json!([null]),
                Case::One => body["values"] = json!([good(field)]),
                Case::Wrong => body["values"] = json!([wrong(field)]),
                Case::Several => body["values"] = json!([good(field), good(field)]),
            }
            body
        };

        let is_ban = |event: &AttackEventInput| event.action == "ban";
        let is_unban = |event: &AttackEventInput| event.action == "unban";
        let no_dst_ports = |event: &AttackEventInput| event.top_dst_ports.is_none();
        let no_src_ports = |event: &AttackEventInput| event.top_src_ports.is_none();
        let table: Vec<(&str, Case, Expect)> = vec![
            ("victim_ip", Case::Missing, Expect::MissingRequired),
            ("victim_ip", Case::Null, Expect::WrongType),
            (
                "victim_ip",
                Case::One,
                Expect::Event(|e| e.victim_ip == "203.0.113.6"),
            ),
            ("victim_ip", Case::Wrong, Expect::InvalidIp),
            ("victim_ip", Case::Several, Expect::WrongType),
            (
                "vector",
                Case::Missing,
                Expect::Event(|e| e.vector == AttackVector::Unknown),
            ),
            (
                "vector",
                Case::Null,
                Expect::Event(|e| e.vector == AttackVector::Unknown),
            ),
            (
                "vector",
                Case::One,
                Expect::Event(|e| e.vector == AttackVector::SynFlood),
            ),
            (
                "vector",
                Case::Wrong,
                Expect::Event(|e| e.vector == AttackVector::Unknown),
            ),
            ("vector", Case::Several, Expect::WrongType),
            ("timestamp", Case::Missing, Expect::FreshTimestamp),
            ("timestamp", Case::Null, Expect::WrongType),
            (
                "timestamp",
                Case::One,
                Expect::Event(|e| {
                    e.timestamp == crate::time::parse_report("2026-01-02T03:04:05Z").unwrap()
                }),
            ),
            ("timestamp", Case::Wrong, Expect::InvalidTimestamp),
            ("timestamp", Case::Several, Expect::WrongType),
            ("bps", Case::Missing, Expect::Event(|e| e.bps.is_none())),
            ("bps", Case::Null, Expect::Event(|e| e.bps.is_none())),
            ("bps", Case::One, Expect::Event(|e| e.bps == Some(123))),
            ("bps", Case::Wrong, Expect::Event(|e| e.bps.is_none())),
            ("bps", Case::Several, Expect::WrongType),
            ("pps", Case::Missing, Expect::Event(|e| e.pps.is_none())),
            ("pps", Case::Null, Expect::Event(|e| e.pps.is_none())),
            ("pps", Case::One, Expect::Event(|e| e.pps == Some(456))),
            ("pps", Case::Wrong, Expect::Event(|e| e.pps.is_none())),
            ("pps", Case::Several, Expect::WrongType),
            (
                "confidence",
                Case::Missing,
                Expect::Event(|e| e.confidence.is_none()),
            ),
            (
                "confidence",
                Case::Null,
                Expect::Event(|e| e.confidence.is_none()),
            ),
            (
                "confidence",
                Case::One,
                Expect::Event(|e| e.confidence == Some(0.75)),
            ),
            (
                "confidence",
                Case::Wrong,
                Expect::Event(|e| e.confidence.is_none()),
            ),
            ("confidence", Case::Several, Expect::WrongType),
            (
                "source_id",
                Case::Missing,
                Expect::Event(|e| e.event_id.is_none()),
            ),
            (
                "source_id",
                Case::Null,
                Expect::Event(|e| e.event_id.is_none()),
            ),
            (
                "source_id",
                Case::One,
                Expect::Event(|e| e.event_id.as_deref() == Some("id-1")),
            ),
            (
                "source_id",
                Case::Wrong,
                Expect::Event(|e| e.event_id.is_none()),
            ),
            ("source_id", Case::Several, Expect::WrongType),
            ("top_dst_ports", Case::Missing, Expect::Event(no_dst_ports)),
            ("top_dst_ports", Case::Null, Expect::Event(no_dst_ports)),
            (
                "top_dst_ports",
                Case::One,
                Expect::Event(|e| e.top_dst_ports.as_deref() == Some(&[53, 123])),
            ),
            ("top_dst_ports", Case::Wrong, Expect::WrongType),
            ("top_dst_ports", Case::Several, Expect::WrongType),
            ("top_src_ports", Case::Missing, Expect::Event(no_src_ports)),
            ("top_src_ports", Case::Null, Expect::Event(no_src_ports)),
            (
                "top_src_ports",
                Case::One,
                Expect::Event(|e| e.top_src_ports.as_deref() == Some(&[123])),
            ),
            ("top_src_ports", Case::Wrong, Expect::WrongType),
            ("top_src_ports", Case::Several, Expect::WrongType),
            ("action", Case::Missing, Expect::Event(is_ban)),
            ("action", Case::Null, Expect::Event(is_ban)),
            ("action", Case::One, Expect::Event(is_unban)),
            ("action", Case::Wrong, Expect::InvalidValue),
            ("action", Case::Several, Expect::WrongType),
        ];

        let mut seen = std::collections::HashSet::new();
        for (field, case, expected) in table {
            assert!(
                seen.insert((field, std::mem::discriminant(&case))),
                "{field} {case:?}"
            );
            let adapter = adapter_for(field);
            let compiled = CompiledAdapter::compile(&adapter).unwrap();
            let body = base(case, field);
            let before = jiff::Timestamp::now();
            let result = map_payload(&adapter, &compiled, &body).remove(0);
            let after = jiff::Timestamp::now();
            match expected {
                Expect::Event(check) => {
                    let event = result.unwrap_or_else(|error| panic!("{field} {case:?}: {error}"));
                    assert!(check(&event), "{field} {case:?}: {event:?}");
                }
                Expect::FreshTimestamp => {
                    let event = result.unwrap_or_else(|error| panic!("{field} {case:?}: {error}"));
                    assert!(
                        event.timestamp >= before && event.timestamp <= after,
                        "{field} {case:?}: {}",
                        event.timestamp
                    );
                }
                Expect::MissingRequired => assert!(
                    matches!(result, Err(MapError::MissingRequired("victim_ip"))),
                    "{field} {case:?}: {result:?}"
                ),
                Expect::WrongType => assert!(
                    matches!(&result, Err(MapError::WrongType { field: got, .. }) if *got == field),
                    "{field} {case:?}: {result:?}"
                ),
                Expect::InvalidIp => assert!(
                    matches!(result, Err(MapError::InvalidIp(_))),
                    "{field} {case:?}: {result:?}"
                ),
                Expect::InvalidValue => assert!(
                    matches!(&result, Err(MapError::InvalidValue { field: got, .. }) if *got == field),
                    "{field} {case:?}: {result:?}"
                ),
                Expect::InvalidTimestamp => assert!(
                    matches!(result, Err(MapError::InvalidTimestamp(_))),
                    "{field} {case:?}: {result:?}"
                ),
            }
        }
    }

    #[test]
    fn unban_drops_several_timestamp_size_or_port_matches() {
        let fields = [
            "timestamp",
            "bps",
            "pps",
            "confidence",
            "top_dst_ports",
            "top_src_ports",
        ];
        for field in fields {
            let mut adapter = basic_adapter();
            let path = Some("$.values[*]".to_string());
            match field {
                "timestamp" => adapter.fields.timestamp = path,
                "bps" => adapter.fields.bps = path,
                "pps" => adapter.fields.pps = path,
                "confidence" => adapter.fields.confidence = path,
                "top_dst_ports" => adapter.fields.top_dst_ports = path,
                "top_src_ports" => adapter.fields.top_src_ports = path,
                _ => unreachable!(),
            }
            let good = match field {
                "timestamp" => json!("2026-01-02T03:04:05Z"),
                "bps" => json!(123),
                "pps" => json!(456),
                "confidence" => json!(0.75),
                "top_dst_ports" => json!([53]),
                "top_src_ports" => json!([123]),
                _ => unreachable!(),
            };
            let compiled = CompiledAdapter::compile(&adapter).unwrap();
            let body = json!({
                "target": { "ip": "203.0.113.5" },
                "alert_type": "udp_flood",
                "time": "2026-01-01T00:00:00Z",
                "metrics": { "bps": 100, "pps": 200 },
                "score": 0.5,
                "id": "base-id",
                "ports": [53],
                "src_ports": [123],
                "action": "unban",
                "values": [good.clone(), good],
            });
            let before = jiff::Timestamp::now();
            let event = map_payload(&adapter, &compiled, &body)
                .remove(0)
                .unwrap_or_else(|error| panic!("{field}: {error}"));
            let after = jiff::Timestamp::now();
            assert_eq!(event.action, "unban", "{field}");
            match field {
                "timestamp" => assert!(
                    event.timestamp >= before && event.timestamp <= after,
                    "{field}: {}",
                    event.timestamp
                ),
                "bps" => assert_eq!(event.bps, None, "{field}"),
                "pps" => assert_eq!(event.pps, None, "{field}"),
                "confidence" => assert_eq!(event.confidence, None, "{field}"),
                "top_dst_ports" | "top_src_ports" => {
                    assert_eq!(event.top_dst_ports, None, "{field}");
                    assert_eq!(event.top_src_ports, None, "{field}");
                }
                _ => unreachable!(),
            }
        }

        let mut adapter = basic_adapter();
        adapter.transforms.insert(
            "confidence".into(),
            WebhookTransform::Computed {
                paths: vec!["$.values[*]".into()],
                scale: 2.0,
            },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "alert_type": "udp_flood",
            "time": "2026-01-01T00:00:00Z",
            "metrics": { "bps": 100, "pps": 200 },
            "score": 0.5,
            "id": "base-id",
            "ports": [53],
            "src_ports": [123],
            "action": "unban",
            "values": [10, 20],
        });
        let event = map_payload(&adapter, &compiled, &body)
            .remove(0)
            .expect("an unban drops several computed confidence matches");
        assert_eq!(event.action, "unban");
        assert_eq!(event.confidence, None);
    }

    #[test]
    fn several_matches_in_computed_transform_paths_are_refused() {
        for field in ["bps", "pps", "confidence"] {
            let mut adapter = basic_adapter();
            adapter.transforms.insert(
                field.into(),
                WebhookTransform::Computed {
                    paths: vec!["$.values[*]".into()],
                    scale: 2.0,
                },
            );
            let compiled = CompiledAdapter::compile(&adapter).unwrap();
            let body = json!({
                "target": { "ip": "203.0.113.5" },
                "alert_type": "udp_flood",
                "time": "2026-01-01T00:00:00Z",
                "metrics": { "bps": 100, "pps": 200 },
                "score": 0.5,
                "id": "base-id",
                "ports": [53],
                "src_ports": [123],
                "action": "ban",
                "values": [10, 20],
            });
            assert!(
                matches!(
                    map_payload(&adapter, &compiled, &body).remove(0),
                    Err(MapError::WrongType { field: got, .. }) if got == field
                ),
                "{field}"
            );
            if field != "confidence" {
                let mut unban = body;
                unban["action"] = json!("unban");
                let event = map_payload(&adapter, &compiled, &unban)
                    .remove(0)
                    .unwrap_or_else(|error| panic!("{field}: {error}"));
                assert_eq!(if field == "bps" { event.bps } else { event.pps }, None);
            }
        }
    }

    #[test]
    fn computed_confidence_bypasses_primary_jsonpath() {
        let mut adapter = basic_adapter();
        adapter.fields.confidence = Some("$.scores[*]".into());
        adapter.transforms.insert(
            "confidence".into(),
            WebhookTransform::Computed {
                paths: vec!["$.a".into(), "$.b".into()],
                scale: 0.01,
            },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "alert_type": "udp_flood",
            "time": "2026-01-01T00:00:00Z",
            "metrics": { "bps": 100, "pps": 200 },
            "scores": [0.4, 0.8],
            "a": 50,
            "b": 1,
            "id": "base-id",
            "ports": [53],
            "src_ports": [123],
            "action": "ban",
        });
        let event = map_payload(&adapter, &compiled, &body)
            .remove(0)
            .expect("computed confidence bypasses the primary path");
        assert_eq!(event.confidence, Some(0.5));
    }

    #[test]
    fn computed_transform_checks_every_path_for_several_matches() {
        for field in ["bps", "pps", "confidence"] {
            for (first_path, first_value) in [
                ("$.missing", None),
                ("$.first", Some(json!(null))),
                ("$.first", Some(json!("text"))),
            ] {
                let mut adapter = basic_adapter();
                adapter.transforms.insert(
                    field.into(),
                    WebhookTransform::Computed {
                        paths: vec![first_path.into(), "$.values[*]".into()],
                        scale: 2.0,
                    },
                );
                let compiled = CompiledAdapter::compile(&adapter).unwrap();
                let mut body = json!({
                    "target": { "ip": "203.0.113.5" },
                    "alert_type": "udp_flood",
                    "time": "2026-01-01T00:00:00Z",
                    "metrics": { "bps": 100, "pps": 200 },
                    "score": 0.5,
                    "id": "base-id",
                    "ports": [53],
                    "src_ports": [123],
                    "action": "ban",
                    "values": [10, 20],
                });
                if let Some(value) = &first_value {
                    body["first"] = value.clone();
                }
                let result = map_payload(&adapter, &compiled, &body).remove(0);
                assert!(
                    matches!(
                        result,
                        Err(MapError::WrongType { field: got, .. }) if got == field
                    ),
                    "{field} {first_path} {first_value:?}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn numeric_rates_preserve_exact_untransformed_integers() {
        let adapter = basic_adapter();
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        for value in [
            i64::MIN,
            -9_007_199_254_740_993,
            -9_007_199_254_740_992,
            -9_007_199_254_740_991,
            0,
            9_007_199_254_740_991,
            9_007_199_254_740_992,
            9_007_199_254_740_993,
            i64::MAX,
        ] {
            let body: Value = serde_json::from_str(&format!(
                r#"{{"target":{{"ip":"203.0.113.5"}},"metrics":{{"bps":{value},"pps":{value}}}}}"#
            ))
            .unwrap();
            let event = map_payload(&adapter, &compiled, &body)
                .into_iter()
                .next()
                .unwrap()
                .unwrap();
            assert_eq!(event.bps, Some(value));
            assert_eq!(event.pps, Some(value));
        }
    }

    #[test]
    fn numeric_rates_round_down_and_accept_interior_float_bounds() {
        let adapter = basic_adapter();
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        for (value, expected) in [
            (12.75, 12),
            (-12.75, -13),
            (0.99, 0),
            (-0.99, -1),
            (-0.0, 0),
            (9_223_372_036_854_774_784.0, 9_223_372_036_854_774_784),
            (-9_223_372_036_854_774_784.0, -9_223_372_036_854_774_784),
        ] {
            let body = json!({
                "target": { "ip": "203.0.113.5" },
                "metrics": { "bps": value, "pps": value },
            });
            let event = map_payload(&adapter, &compiled, &body)
                .into_iter()
                .next()
                .unwrap()
                .unwrap();
            assert_eq!(event.bps, Some(expected));
            assert_eq!(event.pps, Some(expected));
        }
    }

    #[test]
    fn numeric_rates_reject_out_of_range_json_and_ambiguous_float_endpoints() {
        let adapter = basic_adapter();
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        for field in ["bps", "pps"] {
            for literal in [
                "9223372036854775808",
                "18446744073709551615",
                "18446744073709551616",
                "-9223372036854775809",
                "-18446744073709551615",
                "9223372036854775807.0",
                "-9223372036854775808.0",
                "1e100",
                "-1e100",
            ] {
                let body: Value = serde_json::from_str(&format!(
                    r#"{{"target":{{"ip":"203.0.113.5"}},"metrics":{{"{field}":{literal}}}}}"#
                ))
                .unwrap();
                assert!(
                    matches!(
                        map_payload(&adapter, &compiled, &body).pop().unwrap(),
                        Err(MapError::InvalidValue { field: invalid, .. }) if invalid == field
                    ),
                    "field={field}, literal={literal}"
                );
            }
        }
    }

    #[test]
    fn numeric_rates_reject_invalid_unit_conversion_results() {
        for field in ["bps", "pps"] {
            for (value, multiplier) in [
                (f64::MAX, 2.0),
                (-f64::MAX, 2.0),
                (4_611_686_018_427_387_904.0, 2.0),
                (-4_611_686_018_427_387_904.0, 2.0),
                (1e100, 1.0),
            ] {
                let mut adapter = basic_adapter();
                adapter.transforms.insert(
                    field.into(),
                    WebhookTransform::UnitConversion { multiplier },
                );
                let compiled = CompiledAdapter::compile(&adapter).unwrap();
                let mut body = json!({ "target": { "ip": "203.0.113.5" }, "metrics": {} });
                body["metrics"][field] = json!(value);
                assert!(
                    matches!(
                        map_payload(&adapter, &compiled, &body).pop().unwrap(),
                        Err(MapError::InvalidValue { field: invalid, .. }) if invalid == field
                    ),
                    "field={field}, value={value}, multiplier={multiplier}"
                );
            }
        }
    }

    #[test]
    fn numeric_rates_reject_invalid_computed_results() {
        for field in ["bps", "pps"] {
            let mut adapter = basic_adapter();
            adapter.transforms.insert(
                field.into(),
                WebhookTransform::Computed {
                    paths: vec!["$.first".into(), "$.second".into(), "$.third".into()],
                    scale: 1.0,
                },
            );
            let compiled = CompiledAdapter::compile(&adapter).unwrap();
            for (first, second, third) in [
                (f64::MAX, 2.0, 1.0),
                (-f64::MAX, 2.0, 1.0),
                (f64::MAX, 2.0, 0.0),
                (4_611_686_018_427_387_904.0, 2.0, 1.0),
                (-4_611_686_018_427_387_904.0, 2.0, 1.0),
                (1e100, 1.0, 1.0),
            ] {
                let body = json!({
                    "target": { "ip": "203.0.113.5" },
                    "first": first, "second": second, "third": third,
                });
                assert!(
                    matches!(
                        map_payload(&adapter, &compiled, &body).pop().unwrap(),
                        Err(MapError::InvalidValue { field: invalid, .. }) if invalid == field
                    ),
                    "field={field}, factors={first}, {second}, {third}"
                );
            }
        }
    }

    #[test]
    fn numeric_rate_transforms_round_down_and_keep_missing_values() {
        for field in ["bps", "pps"] {
            for transform in [
                WebhookTransform::UnitConversion { multiplier: 2.0 },
                WebhookTransform::Computed {
                    paths: vec![format!("$.metrics.{field}")],
                    scale: 2.0,
                },
            ] {
                let mut adapter = basic_adapter();
                adapter.transforms.insert(field.into(), transform);
                let compiled = CompiledAdapter::compile(&adapter).unwrap();
                for (value, expected) in [
                    (json!(12.875), Some(25)),
                    (json!(-12.875), Some(-26)),
                    (Value::Null, None),
                    (json!("12.875"), None),
                    (json!(true), None),
                ] {
                    let mut body = json!({ "target": { "ip": "203.0.113.5" }, "metrics": {} });
                    body["metrics"][field] = value;
                    let event = map_payload(&adapter, &compiled, &body)
                        .pop()
                        .unwrap()
                        .unwrap();
                    assert_eq!(if field == "bps" { event.bps } else { event.pps }, expected);
                }
            }
        }
    }

    #[test]
    fn numeric_rate_transforms_can_reduce_out_of_i64_input_into_range() {
        for field in ["bps", "pps"] {
            for transform in [
                WebhookTransform::UnitConversion { multiplier: 0.5 },
                WebhookTransform::Computed {
                    paths: vec![format!("$.metrics.{field}")],
                    scale: 0.5,
                },
            ] {
                let mut adapter = basic_adapter();
                adapter.transforms.insert(field.into(), transform);
                let compiled = CompiledAdapter::compile(&adapter).unwrap();
                let mut body = json!({ "target": { "ip": "203.0.113.5" }, "metrics": {} });
                body["metrics"][field] = json!(9_223_372_036_854_775_808_u64);
                let event = map_payload(&adapter, &compiled, &body)
                    .pop()
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    if field == "bps" { event.bps } else { event.pps },
                    Some(4_611_686_018_427_387_904)
                );
            }
        }
    }

    #[test]
    fn confidence_transform_overflow_keeps_existing_normalization() {
        for (transform, expected) in [
            (
                WebhookTransform::UnitConversion { multiplier: 2.0 },
                Some(1.0),
            ),
            (
                WebhookTransform::Computed {
                    paths: vec!["$.score".into()],
                    scale: 2.0,
                },
                None,
            ),
        ] {
            let mut adapter = basic_adapter();
            adapter.transforms.insert("confidence".into(), transform);
            let compiled = CompiledAdapter::compile(&adapter).unwrap();
            let body = json!({ "target": { "ip": "203.0.113.5" }, "score": f64::MAX });
            let event = map_payload(&adapter, &compiled, &body)
                .pop()
                .unwrap()
                .unwrap();
            assert_eq!(event.confidence, expected);
        }
    }

    #[test]
    fn missing_victim_ip_errors() {
        let adapter = basic_adapter();
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({ "alert_type": "udp_flood" });
        let results = map_payload(&adapter, &compiled, &body);
        assert!(matches!(
            results.into_iter().next().unwrap(),
            Err(MapError::MissingRequired("victim_ip"))
        ));
    }

    #[test]
    fn invalid_action_value_is_rejected() {
        let mut adapter = basic_adapter();
        adapter.fields.action = Some("$.action".into());
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "alert_type": "udp_flood",
            "action": "resolved"
        });
        let results = map_payload(&adapter, &compiled, &body);
        assert!(matches!(
            results.into_iter().next().unwrap(),
            Err(MapError::InvalidValue {
                field: "action",
                ..
            })
        ));
    }

    #[test]
    fn missing_action_defaults_to_ban() {
        let mut adapter = basic_adapter();
        adapter.fields.action = Some("$.action".into());
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "alert_type": "udp_flood"
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.action, "ban");
    }

    #[test]
    fn invalid_ip_errors() {
        let adapter = basic_adapter();
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({ "target": { "ip": "not-an-ip" } });
        let results = map_payload(&adapter, &compiled, &body);
        assert!(matches!(
            results.into_iter().next().unwrap(),
            Err(MapError::InvalidIp(_))
        ));
    }

    #[test]
    fn root_path_produces_multiple_events() {
        let mut adapter = basic_adapter();
        adapter.root_path = Some("$.alerts[*]".into());
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "alerts": [
                { "target": { "ip": "203.0.113.1" }, "alert_type": "udp_flood" },
                { "target": { "ip": "203.0.113.2" }, "alert_type": "syn_flood" },
                { "target": { "ip": "203.0.113.3" }, "alert_type": "icmp_flood" },
            ]
        });
        let results = map_payload(&adapter, &compiled, &body);
        assert_eq!(results.len(), 3);
        let ips: Vec<_> = results.into_iter().map(|r| r.unwrap().victim_ip).collect();
        assert_eq!(ips, vec!["203.0.113.1", "203.0.113.2", "203.0.113.3"]);
    }

    #[test]
    fn vector_map_normalizes_values() {
        let mut adapter = basic_adapter();
        adapter
            .vector_map
            .insert("UDP_FLOOD".into(), "udp_flood".into());
        adapter
            .vector_map
            .insert("TCP_SYN".into(), "syn_flood".into());
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        for (input, expected) in [
            ("UDP_FLOOD", AttackVector::UdpFlood),
            ("TCP_SYN", AttackVector::SynFlood),
        ] {
            let body = json!({ "target": { "ip": "203.0.113.9" }, "alert_type": input });
            let results = map_payload(&adapter, &compiled, &body);
            let event = results.into_iter().next().unwrap().unwrap();
            assert_eq!(event.vector, expected, "input={input}");
        }
    }

    #[test]
    fn default_vector_fallback_when_not_mapped() {
        let mut adapter = basic_adapter();
        adapter.default_vector = Some("unknown".into());
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({ "target": { "ip": "203.0.113.9" }, "alert_type": "GARBAGE" });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.vector, AttackVector::Unknown);
    }

    #[test]
    fn confidence_scaling_and_clamping() {
        let mut adapter = basic_adapter();
        adapter.confidence_scale = Some(100.0);
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.9" },
            "score": 75,
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.confidence, Some(0.75));

        // Over-range value clamps to 1.0
        let body = json!({ "target": { "ip": "203.0.113.9" }, "score": 500 });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.confidence, Some(1.0));
    }

    #[test]
    fn source_id_prefix_applied() {
        let mut adapter = basic_adapter();
        adapter.source_id_prefix = Some("radware-".into());
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "id": "alert-7",
            "target": { "ip": "203.0.113.9" },
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.event_id.as_deref(), Some("radware-alert-7"));
    }

    #[test]
    fn source_id_prefix_is_not_added_to_empty_or_blank_ids() {
        let mut adapter = basic_adapter();
        adapter.source_id_prefix = Some("radware-".into());
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        for id in ["", "   "] {
            let body = json!({
                "id": id,
                "target": { "ip": "203.0.113.9" },
            });
            let event = map_payload(&adapter, &compiled, &body)
                .into_iter()
                .next()
                .unwrap()
                .unwrap();
            assert_eq!(event.event_id, None, "{id:?}");
        }
        let body = json!({
            "id": " alert-7 ",
            "target": { "ip": "203.0.113.9" },
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.event_id.as_deref(), Some("radware- alert-7 "));
    }

    #[test]
    fn invalid_jsonpath_fails_compile() {
        let mut adapter = basic_adapter();
        adapter.fields.victim_ip = "not a path".into();
        assert!(matches!(
            CompiledAdapter::compile(&adapter),
            Err(MapError::InvalidPath { .. })
        ));
    }

    #[test]
    fn hmac_verify_accepts_correct_signature() {
        let secret = b"s3cret-key";
        let body = br#"{"alerts":[{"id":1}]}"#;
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(body);
        let sig = hex::encode(mac.finalize().into_bytes());
        assert!(verify_hmac_sha256(secret, body, &sig));
        assert!(verify_hmac_sha256(secret, body, &format!("sha256={sig}")));
    }

    #[test]
    fn hmac_verify_rejects_wrong_signature() {
        let secret = b"s3cret-key";
        let body = br#"{"x":1}"#;
        // Valid-length but wrong digest
        let wrong = "0".repeat(64);
        assert!(!verify_hmac_sha256(secret, body, &wrong));
        // Mangled body
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(body);
        let sig = hex::encode(mac.finalize().into_bytes());
        assert!(!verify_hmac_sha256(secret, br#"{"x":2}"#, &sig));
    }

    #[test]
    fn hmac_verify_rejects_malformed_hex() {
        assert!(!verify_hmac_sha256(b"key", b"body", "not-hex!!"));
        assert!(!verify_hmac_sha256(b"key", b"body", ""));
    }

    #[test]
    fn unit_conversion_scales_bps() {
        let mut adapter = basic_adapter();
        adapter.transforms.insert(
            "bps".into(),
            WebhookTransform::UnitConversion {
                multiplier: 1_000_000.0,
            },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "metrics": { "bps": 250, "pps": 50 },
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.bps, Some(250_000_000));
        assert_eq!(event.pps, Some(50)); // untransformed
    }

    #[test]
    fn unit_conversion_scales_pps_and_confidence() {
        let mut adapter = basic_adapter();
        adapter.transforms.insert(
            "pps".into(),
            WebhookTransform::UnitConversion { multiplier: 1000.0 },
        );
        adapter.transforms.insert(
            "confidence".into(),
            WebhookTransform::UnitConversion { multiplier: 0.01 },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "metrics": { "bps": 1, "pps": 7 },
            "score": 42,
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.pps, Some(7_000));
        assert_eq!(event.confidence, Some(0.42));
    }

    #[test]
    fn unit_conversion_passes_through_missing_values() {
        let mut adapter = basic_adapter();
        adapter.transforms.insert(
            "bps".into(),
            WebhookTransform::UnitConversion {
                multiplier: 1_000_000.0,
            },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({ "target": { "ip": "203.0.113.5" } });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.bps, None);
    }

    #[test]
    fn regex_extract_pulls_vector_from_description() {
        let mut adapter = basic_adapter();
        adapter.fields.vector = Some("$.description".into());
        adapter.transforms.insert(
            "vector".into(),
            WebhookTransform::RegexExtract {
                pattern: r"(\w+)_flood".into(),
                group: 0,
            },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "description": "Detected: udp_flood at 250Gbps targeting customer-42",
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.vector, AttackVector::UdpFlood);
    }

    #[test]
    fn regex_extract_uses_named_group() {
        let mut adapter = basic_adapter();
        adapter.fields.vector = Some("$.description".into());
        adapter.transforms.insert(
            "vector".into(),
            WebhookTransform::RegexExtract {
                pattern: r"type=(?P<v>\w+_flood)".into(),
                group: 1,
            },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "description": "alert id=42 type=syn_flood severity=high",
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.vector, AttackVector::SynFlood);
    }

    #[test]
    fn regex_extract_no_match_falls_back_to_default() {
        let mut adapter = basic_adapter();
        adapter.fields.vector = Some("$.description".into());
        adapter.default_vector = Some("unknown".into());
        adapter.transforms.insert(
            "vector".into(),
            WebhookTransform::RegexExtract {
                pattern: r"(\w+)_flood".into(),
                group: 0,
            },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "description": "benign traffic spike on customer-7",
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.vector, AttackVector::Unknown);
    }

    #[test]
    fn computed_derives_bps_from_packets_and_size() {
        let mut adapter = basic_adapter();
        adapter.fields.bps = None;
        adapter.transforms.insert(
            "bps".into(),
            WebhookTransform::Computed {
                paths: vec!["$.packets".into(), "$.avg_size".into()],
                scale: 8.0,
            },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "packets": 1_000_000,
            "avg_size": 512,
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.bps, Some(4_096_000_000));
    }

    #[test]
    fn computed_missing_path_yields_none() {
        let mut adapter = basic_adapter();
        adapter.fields.bps = None;
        adapter.transforms.insert(
            "bps".into(),
            WebhookTransform::Computed {
                paths: vec!["$.packets".into(), "$.missing".into()],
                scale: 8.0,
            },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "packets": 100,
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(event.bps, None);
    }

    #[test]
    fn invalid_regex_rejected_at_compile_time() {
        let mut adapter = basic_adapter();
        adapter.transforms.insert(
            "vector".into(),
            WebhookTransform::RegexExtract {
                pattern: "[".into(),
                group: 0,
            },
        );
        assert!(matches!(
            CompiledAdapter::compile(&adapter),
            Err(MapError::InvalidRegex { .. })
        ));
    }

    #[test]
    fn non_finite_multiplier_rejected_at_compile_time() {
        let mut adapter = basic_adapter();
        adapter.transforms.insert(
            "bps".into(),
            WebhookTransform::UnitConversion {
                multiplier: f64::NAN,
            },
        );
        assert!(matches!(
            CompiledAdapter::compile(&adapter),
            Err(MapError::InvalidMultiplier { .. })
        ));
    }

    #[test]
    fn unsupported_transform_field_rejected() {
        let mut adapter = basic_adapter();
        adapter.transforms.insert(
            "victim_ip".into(),
            WebhookTransform::UnitConversion { multiplier: 1.0 },
        );
        assert!(matches!(
            CompiledAdapter::compile(&adapter),
            Err(MapError::UnsupportedTransformField(_))
        ));
    }

    #[test]
    fn transform_type_mismatch_rejected() {
        // unit_conversion on string field
        let mut adapter = basic_adapter();
        adapter.transforms.insert(
            "vector".into(),
            WebhookTransform::UnitConversion { multiplier: 1.0 },
        );
        assert!(matches!(
            CompiledAdapter::compile(&adapter),
            Err(MapError::TransformTypeMismatch { .. })
        ));

        // regex_extract on numeric field
        let mut adapter = basic_adapter();
        adapter.transforms.insert(
            "bps".into(),
            WebhookTransform::RegexExtract {
                pattern: r"\d+".into(),
                group: 0,
            },
        );
        assert!(matches!(
            CompiledAdapter::compile(&adapter),
            Err(MapError::TransformTypeMismatch { .. })
        ));
    }

    #[test]
    fn unit_conversion_after_confidence_scale_clamps() {
        // Operator sets confidence_scale=100 (percentage -> ratio) AND a
        // unit_conversion multiplier that would push the value past 1.0.
        // Clamping happens after both, so the final value is 1.0.
        let mut adapter = basic_adapter();
        adapter.confidence_scale = Some(100.0);
        adapter.transforms.insert(
            "confidence".into(),
            WebhookTransform::UnitConversion { multiplier: 10.0 },
        );
        let compiled = CompiledAdapter::compile(&adapter).unwrap();
        let body = json!({
            "target": { "ip": "203.0.113.5" },
            "score": 50,
        });
        let event = map_payload(&adapter, &compiled, &body)
            .into_iter()
            .next()
            .unwrap()
            .unwrap();
        // raw=50, transform: *10 = 500, scale: /100 = 5.0, clamp: 1.0
        assert_eq!(event.confidence, Some(1.0));
    }

    #[test]
    fn transforms_round_trip_through_yaml() {
        let mut adapter = basic_adapter();
        adapter.transforms.insert(
            "bps".into(),
            WebhookTransform::UnitConversion {
                multiplier: 1_000_000.0,
            },
        );
        adapter.transforms.insert(
            "vector".into(),
            WebhookTransform::RegexExtract {
                pattern: r"(\w+)_flood".into(),
                group: 0,
            },
        );
        adapter.transforms.insert(
            "pps".into(),
            WebhookTransform::Computed {
                paths: vec!["$.x".into(), "$.y".into()],
                scale: 2.0,
            },
        );
        let yaml = serde_saphyr::to_string(&adapter).unwrap();
        assert!(yaml.contains("unit_conversion"));
        assert!(yaml.contains("regex_extract"));
        assert!(yaml.contains("computed"));
        let parsed: WebhookAdapter = crate::config::parse_yaml(&yaml).unwrap();
        assert_eq!(parsed.transforms.len(), 3);
        // Sanity-check one round-tripped value.
        match parsed.transforms.get("bps").unwrap() {
            WebhookTransform::UnitConversion { multiplier } => assert_eq!(*multiplier, 1e6),
            _ => panic!("expected UnitConversion"),
        }
    }

    /// `samples` covers every variant serde knows, and `table` lists exactly
    /// the keys each serializes.
    fn assert_tagged_table<T: Serialize + serde::de::DeserializeOwned>(
        samples: &[T],
        tag: impl Fn(&T) -> &'static str,
        table: &[(&str, &[&str])],
    ) {
        let error = serde_json::from_value::<T>(serde_json::json!({"type": "-"}))
            .err()
            .unwrap()
            .to_string();
        let mut variants: Vec<&str> = error
            .split("expected one of ")
            .nth(1)
            .unwrap_or_else(|| panic!("{error}"))
            .split(", ")
            .map(|variant| variant.trim_matches('`'))
            .collect();
        variants.sort_unstable();
        let mut sampled: Vec<&str> = samples.iter().map(&tag).collect();
        sampled.sort_unstable();
        let mut tabled: Vec<&str> = table.iter().map(|(name, _)| *name).collect();
        tabled.sort_unstable();
        assert_eq!(sampled, variants);
        assert_eq!(tabled, variants);
        for sample in samples {
            let value = serde_json::to_value(sample).unwrap();
            let mut serialized: Vec<&str> = value
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .filter(|key| *key != "type")
                .collect();
            serialized.sort_unstable();
            let (_, known) = table.iter().find(|(name, _)| *name == tag(sample)).unwrap();
            let mut known = known.to_vec();
            known.sort_unstable();
            assert_eq!(serialized, known, "{}", tag(sample));
        }
    }

    /// The adapter key tables track the tagged enums. Each `match` is
    /// exhaustive, so a new variant fails to compile until it has a tag, and
    /// the table checks fail until it has a sample and an entry.
    #[test]
    fn adapter_key_tables_track_the_variants() {
        assert_tagged_table(
            &[
                WebhookAuth::Hmac {
                    secret_env: "HMAC_SECRET".into(),
                    header: "X-Signature".into(),
                    algorithm: "sha256".into(),
                },
                WebhookAuth::Bearer,
                WebhookAuth::None,
            ],
            |auth| match auth {
                WebhookAuth::Hmac { .. } => "hmac",
                WebhookAuth::Bearer => "bearer",
                WebhookAuth::None => "none",
            },
            &AUTH_KEYS,
        );
        assert_tagged_table(
            &[
                WebhookTransform::UnitConversion { multiplier: 8.0 },
                WebhookTransform::RegexExtract {
                    pattern: "x".into(),
                    group: 0,
                },
                WebhookTransform::Computed {
                    paths: vec!["$.a".into()],
                    scale: 1.0,
                },
            ],
            |transform| match transform {
                WebhookTransform::UnitConversion { .. } => "unit_conversion",
                WebhookTransform::RegexExtract { .. } => "regex_extract",
                WebhookTransform::Computed { .. } => "computed",
            },
            &TRANSFORM_KEYS,
        );
    }

    /// Typos inside tagged adapter fields are reported in `correlation.yaml`
    /// and inline in `prefixd.yaml`, by path and never by value.
    #[test]
    fn adapter_tagged_typos_are_reported_with_their_path() {
        const CANARY: &str = "hunter2-canary";
        let adapter = format!(
            "webhook_adapters:\n  - name: a\n    auth: {{type: hmac, secret_env: S, heder: {CANARY}}}\n    \
             fields: {{victim_ip: $.ip}}\n    transforms:\n      bps: {{type: computed, paths: [$.a], sclae: 8}}\n"
        );
        let (_, keys) = crate::correlation::CorrelationConfig::from_yaml(&adapter).unwrap();
        assert_eq!(
            keys,
            vec![
                "webhook_adapters[0].auth.heder",
                "webhook_adapters[0].transforms.bps.sclae"
            ]
        );
        assert!(!keys.join(" ").contains(CANARY));
        let inline = format!(
            "pop: iad1\nhttp: {{listen: '127.0.0.1:8080', auth: {{mode: none}}}}\n\
             bgp: {{local_asn: 65010, router_id: 192.0.2.1}}\nguardrails: {{require_ttl: true}}\n\
             quotas: {{max_active_per_customer: 20}}\ntimers: {{default_ttl_seconds: 120}}\n\
             observability: {{log_level: info}}\ncorrelation:\n{}",
            adapter
                .lines()
                .map(|line| format!("  {line}\n"))
                .collect::<String>()
        );
        let (_, keys) = crate::config::Settings::from_yaml(&inline).unwrap();
        assert_eq!(
            keys,
            vec![
                "correlation.webhook_adapters[0].auth.heder",
                "correlation.webhook_adapters[0].transforms.bps.sclae"
            ]
        );
    }
}
