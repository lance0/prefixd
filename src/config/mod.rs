mod inventory;
mod observe;
mod playbooks;
pub mod protection;
mod revision;
mod settings;
mod vpn_scope;

pub use inventory::*;
pub use observe::*;
pub(crate) use playbooks::PlaybookRuleAction;
pub use playbooks::*;
pub(crate) use revision::{
    ConfigReadFailure, ConfigRevisionKey, ConfigSourceKind, open_config_file, read_config_bytes,
    read_optional_config_bytes,
};
pub use settings::*;
pub use vpn_scope::*;

/// Error from [`parse_safelist_prefix`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SafelistPrefixError {
    #[error("invalid prefix")]
    Invalid,
    #[error("IPv6 prefix length must not have a leading zero")]
    LeadingZero,
}

fn parse_safelist_network(prefix: &str) -> Option<ipnet::IpNet> {
    prefix
        .parse::<ipnet::IpNet>()
        .ok()
        .or_else(|| prefix.parse::<std::net::IpAddr>().ok().map(Into::into))
}

/// PostgreSQL's `inet` parser rejects a multi-digit IPv6 prefix length that
/// starts with zero while `ipnet` accepts it. The safelist stores text and
/// casts it in every overlap query, so one such row breaks every check.
fn ipv6_length_has_leading_zero(prefix: &str, network: &ipnet::IpNet) -> bool {
    matches!(network, ipnet::IpNet::V6(_))
        && prefix
            .rsplit_once('/')
            .is_some_and(|(_, length)| length.len() > 1 && length.starts_with('0'))
}

pub(crate) fn safelist_network(prefix: &str) -> Option<ipnet::IpNet> {
    let network = parse_safelist_network(prefix)?;
    (!ipv6_length_has_leading_zero(prefix, &network)).then_some(network)
}

/// One parser for every accepted `safelist.prefixes` entry and safelist API
/// prefix. Callers still apply [`crate::domain::refuse_ipv4_mapped`] where a
/// mapped entry must be refused; stored rows are read through
/// [`safelist_network`] so an older mapped row keeps working and a stale row
/// stays listable and deletable.
pub fn parse_safelist_prefix(prefix: &str) -> Result<ipnet::IpNet, SafelistPrefixError> {
    let network = parse_safelist_network(prefix).ok_or(SafelistPrefixError::Invalid)?;
    if ipv6_length_has_leading_zero(prefix, &network) {
        return Err(SafelistPrefixError::LeadingZero);
    }
    Ok(network)
}

pub(crate) fn protection_warnings(coverage: &protection::Coverage) -> Vec<String> {
    let mut warnings = Vec::new();
    if coverage.empty() {
        warnings.push("inventory is empty: no customer addresses are eligible for new bans".into());
    }
    let count = coverage.fully_exempt();
    if count > 0 {
        warnings.push(format!(
            "safelist covers all addresses of {count} customer(s) in at least one address family"
        ));
    }
    warnings
}

use anyhow::Result;
use std::fmt;
use std::fs::{File, Metadata, Permissions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Startup, check and reload all require these files. Only the two standalone
/// overrides may fall back to inline settings.
pub(crate) const REQUIRED_FILES: [&str; 3] = ["prefixd.yaml", "inventory.yaml", "playbooks.yaml"];

pub(crate) fn read_required(path: &Path) -> std::io::Result<String> {
    read_optional(path)?.ok_or_else(|| std::io::ErrorKind::NotFound.into())
}

/// Read once, following configured symlinks. An inaccessible target is not absent,
/// and a FIFO or device is refused rather than waited on: reload reads under the
/// lifecycle lock.
pub(crate) fn read_optional(path: &Path) -> std::io::Result<Option<String>> {
    match open_config_file(path).and_then(std::io::read_to_string) {
        Ok(content) => Ok(Some(content)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // A dangling symlink still selects this file, not the inline settings.
            match std::fs::symlink_metadata(path) {
                Ok(_) => Err(error),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }
        Err(error) => Err(error),
    }
}

/// A configuration write that was refused before changing the configuration.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigWriteError {
    #[error("the serialized configuration exceeds the 4 MiB limit; nothing was saved")]
    TooLarge,
    #[error("{0:#}")]
    Failed(anyhow::Error),
}

impl From<anyhow::Error> for ConfigWriteError {
    fn from(error: anyhow::Error) -> Self {
        Self::Failed(error)
    }
}

/// Remove a temporary file unless its rename succeeded.
struct TempPath {
    path: PathBuf,
    armed: bool,
}

impl TempPath {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn mode_bits(metadata: &Metadata) -> u32 {
    metadata.permissions().mode() & 0o7777
}

#[cfg(unix)]
fn permissions_from_mode(mode: u32) -> Permissions {
    Permissions::from_mode(mode)
}

fn existing_regular(path: &Path, action: &str) -> Result<Option<Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            anyhow::bail!("refusing to {action} {} through symlink", path.display())
        }
        Ok(metadata) if !metadata.file_type().is_file() => {
            anyhow::bail!(
                "refusing to {action} {}: not a regular file",
                path.display()
            )
        }
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => anyhow::bail!("cannot inspect {}: {error}", path.display()),
    }
}

fn create_private_temp(path: &Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    file.set_permissions(permissions_from_mode(0o600))?;
    Ok(file)
}

fn set_mode(file: &File, metadata: &Metadata) -> std::io::Result<()> {
    #[cfg(unix)]
    return file.set_permissions(permissions_from_mode(mode_bits(metadata)));
    #[cfg(not(unix))]
    return file.set_permissions(metadata.permissions().clone());
}

fn temp_path(parent: &Path, name: &str, suffix: &str) -> PathBuf {
    parent.join(format!(".{name}.{suffix}-{}", uuid::Uuid::new_v4()))
}

fn file_name(path: &Path) -> &str {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config.yaml")
}

/// Write the `.yaml.bak` copy through a private temporary file and an atomic
/// rename, so it is never more readable than the source file and an existing
/// backup owned by another user is replaced rather than modified.
fn write_backup(path: &Path, original: &Metadata) -> Result<()> {
    let backup = path.with_extension("yaml.bak");
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid configuration path"))?;
    let backup_name = file_name(&backup);

    // Refuse to write through a symlink or non-regular backup target.
    let _ = existing_regular(&backup, "back up")?;

    let tmp = temp_path(parent, backup_name, "bak-tmp");
    let mut cleanup = TempPath::new(tmp.clone());
    let mut input = open_config_file(path)?;
    let mut output = create_private_temp(&tmp)?;
    std::io::copy(&mut input, &mut output)?;
    output.sync_all()?;
    set_mode(&output, original)?;
    drop(output);
    std::fs::rename(&tmp, &backup)?;
    cleanup.disarm();
    Ok(())
}

fn write_config_file_inner(path: &Path, yaml: &str) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid configuration path"))?;
    let existing = existing_regular(path, "write")?;
    let desired_mode = existing.as_ref().map_or(0o600, |metadata| {
        #[cfg(unix)]
        {
            mode_bits(metadata)
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            0o600
        }
    });
    if let Some(metadata) = &existing {
        write_backup(path, metadata)?;
    }

    let name = file_name(path);
    let tmp = temp_path(parent, name, "tmp");
    let mut cleanup = TempPath::new(tmp.clone());
    let mut tmp_file = create_private_temp(&tmp)?;
    tmp_file.write_all(yaml.as_bytes())?;
    tmp_file.sync_all()?;
    #[cfg(unix)]
    if desired_mode != 0o600 {
        tmp_file.set_permissions(permissions_from_mode(desired_mode))?;
    }
    #[cfg(not(unix))]
    if let Some(metadata) = &existing {
        set_mode(&tmp_file, metadata)?;
    }
    drop(tmp_file);
    std::fs::rename(&tmp, path)?;
    cleanup.disarm();
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Write one config file with a backup and atomic replacement. Every config
/// editor uses this helper so backups, symlink checks, permissions and
/// durability stay one contract.
pub(crate) fn write_config_file(
    path: &Path,
    yaml: &str,
) -> std::result::Result<(), ConfigWriteError> {
    check_config_size(yaml)?;
    write_config_file_inner(path, yaml).map_err(ConfigWriteError::Failed)
}

pub(crate) fn check_config_size(yaml: &str) -> std::result::Result<(), ConfigWriteError> {
    if yaml.len() as u64 > revision::MAX_CONFIG_CHECK_BYTES {
        return Err(ConfigWriteError::TooLarge);
    }
    Ok(())
}

/// Fixed parsing policy for operator-owned configuration. No includes or interpolation.
fn yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        strict_booleans: true,
        merge_keys: serde_saphyr::MergeKeyPolicy::AsOrdinary,
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        with_snippet: false,
    }
}

pub(crate) fn parse_yaml<'de, T: serde::Deserialize<'de>>(
    content: &'de str,
) -> Result<T, serde_saphyr::Error> {
    serde_saphyr::from_str_with_options(content, yaml_options())
}

/// [`parse_yaml`] for files that hold operator data or secrets: `prefixd.yaml`,
/// `correlation.yaml`, `alerting.yaml` and `inventory.yaml`. Serde errors can
/// quote the offending value, so the error keeps only the key path, line,
/// column and what was expected. Keys the type does not know are returned
/// instead of being dropped silently; only their paths are read, never their
/// values.
pub(crate) fn parse_secret_yaml<T: serde::de::DeserializeOwned>(
    content: &str,
) -> Result<(T, Vec<String>)> {
    let mut path = None;
    let mut unknown_keys = Vec::new();
    let value =
        serde_saphyr::with_deserializer_from_str_with_options(content, yaml_options(), |de| {
            let mut record = |ignored: serde_ignored::Path<'_>| {
                unknown_keys.push(unknown_key_path(&ignored));
            };
            let de = serde_ignored::Deserializer::new(de, &mut record);
            serde_path_to_error::deserialize::<_, T>(de).map_err(|error| {
                path = Some(error.path().to_string());
                error.into_inner()
            })
        })
        .map_err(|error| anyhow::anyhow!(redacted_yaml_error(path.as_deref(), &error)))?;
    Ok((value, unknown_keys))
}

/// Report `destinations[0].chanel`, matching the key paths parse errors use.
/// The path is walked as serde_ignored built it, so a dot inside a key is not
/// mistaken for a separator. Each map key is redacted, and a redacted key ends
/// the path, since what follows belongs to it.
fn unknown_key_path(path: &serde_ignored::Path<'_>) -> String {
    use serde_ignored::Path;
    let mut segments = Vec::new();
    let mut current = path;
    loop {
        current = match current {
            Path::Root => break,
            Path::Seq { parent, index } => {
                segments.push(Err(*index));
                parent
            }
            Path::Map { parent, key } => {
                segments.push(Ok(key.as_str()));
                parent
            }
            Path::Some { parent }
            | Path::NewtypeStruct { parent }
            | Path::NewtypeVariant { parent } => parent,
        };
    }
    let mut key = String::new();
    for segment in segments.into_iter().rev() {
        match segment {
            Err(index) => key.push_str(&format!("[{index}]")),
            Ok(segment) => {
                if !key.is_empty() {
                    key.push('.');
                }
                let safe = redacted_key(segment);
                key.push_str(safe);
                if safe.len() != segment.len() {
                    break;
                }
            }
        }
    }
    if key.is_empty() {
        redacted_key("").to_string()
    } else {
        key
    }
}

/// The leading identifier characters of an unknown key. A flow-style typo
/// such as `{token_env:SECRET}` or `{token SECRET}` parses as one key, so key
/// text stops at the first character no configuration key uses.
pub(crate) fn redacted_key(key: &str) -> &str {
    let end = key
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or(key.len());
    if end == 0 { "<redacted>" } else { &key[..end] }
}

/// The keys of one mapping and its `type` tag, read without their values,
/// for internally tagged sections serde_ignored cannot see inside. Values are
/// skipped unread and non-scalar keys are dropped, so any document the typed
/// loader accepted can be read this way.
#[derive(Debug, Default)]
pub(crate) struct TaggedKeys {
    kind: Option<String>,
    keys: Vec<String>,
}

impl TaggedKeys {
    pub(crate) fn has_key(&self, name: &str) -> bool {
        self.keys.iter().any(|key| key == name)
    }
}

impl<'de> serde::Deserialize<'de> for TaggedKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = TaggedKeys;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a mapping")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<TaggedKeys, A::Error> {
                let mut tagged = TaggedKeys::default();
                while let Some(ScalarKey(key)) = map.next_key()? {
                    match key {
                        Some(key) if key == "type" => {
                            tagged.kind = map.next_value::<ScalarKey>()?.0
                        }
                        Some(key) => {
                            tagged.keys.push(key);
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                        None => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(tagged)
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

/// A scalar as text, or `None` for a sequence or mapping, which is skipped.
struct ScalarKey(Option<String>);

impl<'de> serde::Deserialize<'de> for ScalarKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ScalarKey;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any value")
            }
            fn visit_str<E>(self, value: &str) -> Result<ScalarKey, E> {
                Ok(ScalarKey(Some(value.to_string())))
            }
            fn visit_bool<E>(self, value: bool) -> Result<ScalarKey, E> {
                Ok(ScalarKey(Some(value.to_string())))
            }
            fn visit_i64<E>(self, value: i64) -> Result<ScalarKey, E> {
                Ok(ScalarKey(Some(value.to_string())))
            }
            fn visit_u64<E>(self, value: u64) -> Result<ScalarKey, E> {
                Ok(ScalarKey(Some(value.to_string())))
            }
            fn visit_f64<E>(self, value: f64) -> Result<ScalarKey, E> {
                Ok(ScalarKey(Some(value.to_string())))
            }
            fn visit_unit<E>(self) -> Result<ScalarKey, E> {
                Ok(ScalarKey(None))
            }
            fn visit_none<E>(self) -> Result<ScalarKey, E> {
                Ok(ScalarKey(None))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<ScalarKey, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(ScalarKey(None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<ScalarKey, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(ScalarKey(None))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Keys of an internally tagged object that its variant does not declare, as
/// `{path}.{key}`. Each variant's keys come from a table that a drift test
/// holds equal to serde. An unknown `type` is left to parsing to refuse.
pub(crate) fn unknown_tagged_keys(
    tagged: &TaggedKeys,
    path: &str,
    variants: &[(&str, &[&str])],
) -> Vec<String> {
    let Some((_, known)) = tagged
        .kind
        .as_deref()
        .and_then(|kind| variants.iter().find(|(name, _)| *name == kind))
    else {
        return Vec::new();
    };
    tagged
        .keys
        .iter()
        .filter(|key| !known.contains(&key.as_str()))
        .map(|key| format!("{path}.{}", redacted_key(key)))
        .collect()
}

fn redacted_yaml_error(path: Option<&str>, error: &serde_saphyr::Error) -> String {
    use serde_saphyr::Error as E;
    // A flow-style typo such as `{token_env:SECRET}` parses as one key, so key
    // text stops at its first `:`.
    let key = |key: &str| key.split(':').next().unwrap_or_default().to_string();
    // Keys, types and expectations only; serde's own value-quoting text is
    // dropped. `Message` is a custom error, which prefixd's own validation
    // writes; secret fields are plain strings with no custom deserializer.
    let what = match error {
        E::Message { msg, .. } => msg.clone(),
        E::SerdeUnknownField { field, .. } => format!("unknown field `{}`", key(field)),
        E::SerdeMissingField { field, .. } => format!("missing field `{field}`"),
        E::DuplicateMappingKey { key: Some(k), .. } => format!("duplicate key `{}`", key(k)),
        E::SerdeInvalidType { expected, .. } => format!("invalid type, expected {expected}"),
        E::SerdeInvalidValue { expected, .. } => format!("invalid value, expected {expected}"),
        E::SerdeUnknownVariant { expected, .. } => {
            format!("unknown variant, expected one of {}", expected.join(", "))
        }
        E::InvalidScalar { ty, .. } => format!("invalid {ty}"),
        E::Unexpected { expected, .. } => format!("expected {expected}"),
        E::InvalidBooleanStrict { .. } => "expected true or false".to_string(),
        E::NullIntoString { .. } => "expected a string, found null".to_string(),
        E::ExternallyTaggedEnumExpectedScalarOrMapping { .. } => {
            "expected a scalar or mapping".to_string()
        }
        E::ExternalMessage { .. } | E::IndentationError { .. } | E::Eof { .. } => {
            "YAML syntax error".to_string()
        }
        _ => "invalid value".to_string(),
    };
    let mut message = match path.filter(|path| *path != ".") {
        Some(path) => format!("{}: {what}", key(path)),
        None => what,
    };
    if let Some(location) = error.location() {
        message.push_str(&format!(
            " at line {} column {}",
            location.line(),
            location.column()
        ));
    }
    message
}

/// Key paths of string values written as `${VAR}`. The loader never expands
/// them, so each would be used literally; values are not echoed.
pub(crate) fn env_placeholder_errors(value: &serde_json::Value) -> Vec<String> {
    fn walk(path: &str, value: &serde_json::Value, errors: &mut Vec<String>) {
        match value {
            serde_json::Value::String(s) if s.starts_with("${") && s.ends_with('}') => {
                errors.push(format!(
                    "{path} looks like ${{VAR}} substitution, which prefixd does not perform; \
                     set the value, or use the matching *_env key where one exists"
                ))
            }
            serde_json::Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    walk(&format!("{path}[{i}]"), item, errors);
                }
            }
            serde_json::Value::Object(map) => {
                for (key, item) in map {
                    let path = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    walk(&path, item, errors);
                }
            }
            _ => {}
        }
    }
    let mut errors = Vec::new();
    walk("", value, &mut errors);
    errors
}

/// A configuration key the loader does not know: either a typo or a key from
/// another release. Only the path is collected; values are never read, so
/// nothing secret can reach a warning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownKey {
    /// The full path of the file it appeared in.
    pub file: String,
    /// The full key path, such as `guardrails.max_port`.
    pub key: String,
}

impl std::fmt::Display for UnknownKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: unknown key `{}`; ignored",
            self.file, self.key
        )
    }
}

/// Startup checks `prefixd --check` cannot run because each needs a live
/// speaker, database or listener. Printed on every check so a clean exit is
/// not read as coverage of them.
pub const CHECK_SKIPPED: &[&str] = &[
    "speaker connection, daemon version and rustbgpd Unix socket ownership",
    "playbook checks against the speaker's live FlowSpec match and blackhole-lease \
     capabilities (checked against the configured backend's static capabilities)",
    "blackhole, VPN scope and injection-lease support checks against the speaker",
    "scrubber readiness probes and outstanding-diversion checks",
    "database connection, registration, fencing and migrations",
    "blackhole.upstreams markers against live blackholes and pending withdrawals",
    "binding the HTTP listen address",
];

/// Validation of a configuration directory without PostgreSQL or a speaker.
#[derive(Debug, Default)]
pub struct ConfigCheck {
    /// Every error, each naming its file by full path, in startup's redacted text.
    pub errors: Vec<String>,
    /// Keys the loader ignores, which startup warns about.
    pub unknown_keys: Vec<UnknownKey>,
    /// Other configuration-only warnings, such as unreachable prefix playbooks.
    pub warnings: Vec<String>,
    /// Files parsed and checked.
    pub validated: Vec<&'static str>,
    /// The effective open-attack setting of each source (ADR 045).
    pub open_attacks: Vec<String>,
}

impl ConfigCheck {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// The one-line success summary; `prefixd --check` prints it and exits 0.
    pub fn summary(&self) -> String {
        format!(
            "configuration OK: {} validated, {} unknown key(s) ignored",
            self.validated.join(", "),
            self.unknown_keys.len()
        )
    }

    /// Record a load error once, in startup's `failed to load <path>` form.
    fn fail(&mut self, path: &Path, error: impl std::fmt::Display) {
        let line = format!("failed to load {}: {error}", path.display());
        if !self.errors.contains(&line) {
            self.errors.push(line);
        }
    }

    fn unknown(&mut self, path: &Path, keys: Vec<String>) {
        self.unknown_keys
            .extend(keys.into_iter().map(|key| UnknownKey {
                file: path.display().to_string(),
                key,
            }));
    }
}

/// Exact bytes read for one config section at startup, so revisions describe
/// the running copy rather than a later reread.
#[derive(Clone)]
pub struct StartupConfigSource {
    pub bytes: Vec<u8>,
    pub file: &'static str,
}

impl StartupConfigSource {
    pub(crate) fn kind(&self) -> ConfigSourceKind {
        if self.file == "prefixd.yaml" {
            ConfigSourceKind::Inline
        } else {
            ConfigSourceKind::Standalone
        }
    }
}

impl fmt::Debug for StartupConfigSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StartupConfigSource")
            .field("file", &self.file)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// The three editable sections' startup source bytes and file names.
#[derive(Debug, Clone)]
pub struct StartupConfigSources {
    pub playbooks: StartupConfigSource,
    pub correlation: StartupConfigSource,
    pub alerting: StartupConfigSource,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub settings: Settings,
    pub inventory: Inventory,
    pub playbooks: Playbooks,
    /// The file alerting came from: `alerting.yaml` or `prefixd.yaml`.
    pub alerting_source: &'static str,
    /// Keys the loader ignores and reports at startup.
    pub unknown_keys: Vec<UnknownKey>,
    /// File warnings collected before startup initializes tracing.
    pub warnings: Vec<String>,
    startup_sources: Option<StartupConfigSources>,
}

/// The capabilities of the configured speaker backend before connecting, for
/// `--check` and the next-start playbook check. Each matches what its
/// announcer reports through [`crate::bgp::FlowSpecAnnouncer::capabilities`].
pub(crate) fn configured_capabilities(settings: &Settings) -> crate::bgp::SpeakerCapabilities {
    use crate::bgp::{FlowSpecMatchSupport, SpeakerCapabilities};
    let speaker = |rule_reader,
                   peer_observer,
                   daemon_health,
                   blackhole,
                   blackhole_lease,
                   blackhole_export,
                   flowspec_export| {
        SpeakerCapabilities {
            rule_reader,
            peer_observer,
            daemon_health,
            blackhole,
            blackhole_lease,
            blackhole_export,
            flowspec_export,
            flowspec_match: FlowSpecMatchSupport::ALL,
        }
    };
    match settings.bgp.mode {
        BgpMode::Mock => speaker(true, true, false, true, true, true, true),
        BgpMode::Sidecar | BgpMode::Gobgp => speaker(true, true, false, false, false, false, false),
        BgpMode::Rustbgpd => speaker(true, true, true, true, true, true, true),
    }
}

impl AppConfig {
    /// Load and validate every file startup reads. Fails with every load
    /// error, one per line.
    pub fn load(config_dir: &Path) -> Result<Self> {
        let (loaded, check) = Self::load_all(config_dir);
        match loaded {
            Loaded {
                settings: Some(settings),
                inventory: Some(inventory),
                playbooks: Some(playbooks),
                alerting_source,
                playbooks_bytes,
                correlation_source,
                correlation_bytes,
                alerting_bytes,
            } if check.is_ok() => Ok(Self {
                settings,
                inventory,
                playbooks,
                alerting_source,
                unknown_keys: check.unknown_keys,
                warnings: check.warnings,
                startup_sources: Some(StartupConfigSources {
                    playbooks: StartupConfigSource {
                        bytes: playbooks_bytes.unwrap_or_default(),
                        file: "playbooks.yaml",
                    },
                    correlation: StartupConfigSource {
                        bytes: correlation_bytes.unwrap_or_default(),
                        file: correlation_source,
                    },
                    alerting: StartupConfigSource {
                        bytes: alerting_bytes.unwrap_or_default(),
                        file: alerting_source,
                    },
                }),
            }),
            _ => anyhow::bail!("{}", check.errors.join("\n")),
        }
    }

    /// Take the startup bytes so the caller can drop them once the revisions
    /// are made.
    pub fn take_startup_sources(&mut self) -> StartupConfigSources {
        self.startup_sources
            .take()
            .expect("startup sources were already taken")
    }

    /// Validate every file startup loads, then run [`AppConfig::preflight_errors`],
    /// reporting all errors without connecting to PostgreSQL or the speaker.
    /// Checks that need a live speaker or database are listed in
    /// [`CHECK_SKIPPED`] instead of being faked.
    pub fn check(config_dir: &Path) -> ConfigCheck {
        let (loaded, mut check) = Self::load_all(config_dir);
        // Settings checks run even when another file failed to load, so one
        // run reports every error it can.
        let Some(settings) = &loaded.settings else {
            return check;
        };
        check.errors.extend(Self::preflight(
            settings,
            loaded.playbooks.as_ref(),
            config_dir,
        ));
        check.open_attacks = Self::open_attack_lines(settings);
        if let Some(inventory) = &loaded.inventory {
            check
                .warnings
                .extend(settings.blackhole.inventory_warnings(inventory));
        }
        if let Some(inventory) = &loaded.inventory
            && let Some(networks) = settings
                .safelist
                .prefixes
                .iter()
                .map(|s| safelist_network(s))
                .collect::<Option<Vec<_>>>()
        {
            check
                .warnings
                .extend(protection_warnings(&protection::Coverage::new(
                    inventory, &networks,
                )));
        }
        if let Some(playbooks) = &loaded.playbooks {
            let path = config_dir.join("playbooks.yaml");
            let limits = playbooks.check_limits(settings, configured_capabilities(settings));
            check.errors.extend(
                limits
                    .ttl
                    .into_iter()
                    .map(|issue| format!("{}: {issue}", path.display())),
            );
            check.warnings.extend(
                limits
                    .warnings
                    .into_iter()
                    .chain(playbooks.prefix_scope_warnings(&settings.guardrails))
                    .chain(playbooks.unexecuted_steps_warnings())
                    .chain(playbooks.catch_all_warnings())
                    .chain(playbooks.unknown_drop_warnings())
                    .chain(playbooks.observe_warnings())
                    .chain(
                        loaded
                            .inventory
                            .iter()
                            .flat_map(|inventory| playbooks.inventory_warnings(inventory)),
                    )
                    .map(|warning| format!("{}: {warning}", path.display())),
            );
        }
        check
    }

    fn open_attack_lines(settings: &Settings) -> Vec<String> {
        let correlation = &settings.correlation;
        let age = &settings.timers.open_attack_max_age_seconds;
        correlation
            .reports_end_by_source()
            .into_iter()
            .map(|(name, on)| {
                let name = name.escape_debug();
                if on {
                    return format!(
                        "open attacks: {name}: on, maximum age {} s for police and {} s for discard",
                        age.police, age.discard
                    );
                }
                let unset = correlation
                    .sources
                    .get(name.to_string().as_str())
                    .is_none_or(|source| source.reports_end.is_none());
                let hint = if unset
                    && crate::correlation::REPORTS_END_SOURCES.contains(&name.to_string().as_str())
                {
                    "; it has no reports_end key, see the upgrade guide"
                } else {
                    ""
                };
                format!("open attacks: {name}: off{hint}")
            })
            .collect()
    }

    /// The configuration-only checks startup runs after loading and before it
    /// opens the database, each of which startup would otherwise reach only
    /// after connecting: the database URL, the HTTP TLS files,
    /// the OIDC client secret, the speaker endpoint, credentials and TLS files,
    /// scrubber readiness credentials, and the playbook checks against settings. The playbook
    /// checks use the configured backend's static speaker capabilities; startup
    /// repeats them against the real speaker.
    pub fn preflight_errors(&self, config_dir: &Path) -> Vec<String> {
        Self::preflight(&self.settings, Some(&self.playbooks), config_dir)
    }

    /// [`AppConfig::preflight_errors`] for whichever files loaded; the
    /// playbook checks need `playbooks.yaml`.
    fn preflight(
        settings: &Settings,
        playbooks: Option<&Playbooks>,
        config_dir: &Path,
    ) -> Vec<String> {
        let prefixd = config_dir.join("prefixd.yaml");
        let mut errors = Vec::new();
        let mut push = |error: String| errors.push(format!("{}: {error}", prefixd.display()));
        if let Err(error) = settings.storage.database_url() {
            push(error.to_string());
        }
        if let Some(tls) = &settings.http.tls
            && let Err(error) = tls.server_config(settings.http.auth.mode == AuthMode::Mtls)
        {
            push(format!("{error:#}"));
        }
        // Read here, not at the first sign-in. This never contacts the issuer.
        if let Some(oidc) = &settings.http.auth.oidc
            && let Err(error) = oidc.client_secret()
        {
            push(error.to_string());
        }
        if let Err(error) = crate::bgp::check_speaker_config(&settings.bgp) {
            push(format!("{error:#}"));
        }
        if let Err(error) = crate::scrubber::ScrubberController::new(settings) {
            push(error.to_string());
        }
        if let Some(playbooks) = playbooks {
            let path = config_dir.join("playbooks.yaml");
            errors.extend(
                playbooks
                    .check_limits(settings, configured_capabilities(settings))
                    .refused
                    .into_iter()
                    .chain(
                        playbooks
                            .attack_limits(&settings.correlation, settings)
                            .refused,
                    )
                    .map(|error| format!("{}: {error}", path.display())),
            );
        }
        errors
    }

    /// Parse and validate every file, collecting all errors and unknown keys.
    /// Each file that parsed is returned, even if a cross-check failed, so
    /// [`AppConfig::check`] can report later errors too.
    fn load_all(config_dir: &Path) -> (Loaded, ConfigCheck) {
        let path = |name: &str| config_dir.join(name);
        let mut check = ConfigCheck::default();
        let read = |check: &mut ConfigCheck, name: &str| {
            read_required(&path(name))
                .map_err(|error| check.fail(&path(name), error))
                .ok()
        };

        // Only absence selects inline settings, never a failed read or parse.
        let alerting_file = read_optional(&path("alerting.yaml"));
        let correlation_file = read_optional(&path("correlation.yaml"));
        let mut settings = None;
        let mut main_bytes = None;
        let [main_file, inventory_file, playbooks_file] = REQUIRED_FILES;
        if let Some(content) = read(&mut check, main_file) {
            main_bytes = Some(content.as_bytes().to_vec());
            match Settings::from_yaml(&content) {
                Ok((loaded, keys)) => {
                    check.validated.push("prefixd.yaml");
                    check.unknown(&path("prefixd.yaml"), keys);
                    for error in loaded.validate_for_load(
                        matches!(alerting_file, Ok(None)),
                        matches!(correlation_file, Ok(None)),
                    ) {
                        check.fail(&path("prefixd.yaml"), error);
                    }
                    if !loaded.blackhole.upstreams.is_empty()
                        && loaded.http.auth.mode == AuthMode::None
                    {
                        check.warnings.push(
                            "blackhole.upstreams with auth mode none: anyone who can reach the API can blackhole a customer address at the transit providers".into(),
                        );
                    }
                    settings = Some(loaded);
                }
                Err(error) => check.fail(&path("prefixd.yaml"), format!("{error:#}")),
            }
        }

        let mut correlation_source = "prefixd.yaml";
        let mut correlation_bytes = main_bytes.clone();
        match correlation_file {
            Err(error) => check.fail(&path("correlation.yaml"), error),
            Ok(None) => {}
            Ok(Some(content)) => {
                correlation_source = "correlation.yaml";
                correlation_bytes = Some(content.as_bytes().to_vec());
                match crate::correlation::CorrelationConfig::from_yaml(&content) {
                    Ok((correlation, keys)) => {
                        check.validated.push("correlation.yaml");
                        check.unknown(&path("correlation.yaml"), keys);
                        // Without settings only this file's own checks can run;
                        // settings that failed to load are reported above.
                        let errors = match settings.as_ref() {
                            Some(settings) => {
                                correlation.validate(&settings.ingest_authorization())
                            }
                            None => correlation.validate_fields(),
                        };
                        if !errors.is_empty() {
                            check.fail(
                                &path("correlation.yaml"),
                                format!("invalid correlation config: {}", errors.join("; ")),
                            );
                        }
                        if let Some(settings) = settings.as_mut() {
                            settings.correlation = correlation;
                        }
                    }
                    Err(error) => check.fail(&path("correlation.yaml"), format!("{error:#}")),
                }
            }
        }

        // A present alerting.yaml replaces inline alerting. Either one gets the
        // destination checks reload and the alerting editor apply.
        let mut alerting_source = "prefixd.yaml";
        let mut alerting_bytes = main_bytes.clone();
        match alerting_file {
            Err(error) => check.fail(&path("alerting.yaml"), error),
            Ok(None) => {
                if let Some(settings) = &settings {
                    for error in settings.alerting.validate() {
                        check.fail(&path("prefixd.yaml"), format!("alerting: {error}"));
                    }
                }
            }
            Ok(Some(content)) => {
                alerting_source = "alerting.yaml";
                alerting_bytes = Some(content.as_bytes().to_vec());
                match crate::alerting::AlertingConfig::from_yaml(&content) {
                    Ok((alerting, keys)) => {
                        check.validated.push("alerting.yaml");
                        check.unknown(&path("alerting.yaml"), keys);
                        for error in alerting.load_errors() {
                            check.fail(&path("alerting.yaml"), format!("alerting: {error}"));
                        }
                        for error in alerting.validate() {
                            check.fail(&path("alerting.yaml"), format!("alerting: {error}"));
                        }
                        if let Some(settings) = settings.as_mut() {
                            settings.alerting = alerting;
                        }
                    }
                    Err(error) => check.fail(&path("alerting.yaml"), format!("{error:#}")),
                }
            }
        }

        let inventory = read(&mut check, inventory_file).and_then(|content| {
            match Inventory::from_yaml(&content) {
                Ok((inventory, mut keys)) => {
                    check.validated.push("inventory.yaml");
                    check.warnings.extend(inventory.profile_warning(&mut keys));
                    check.unknown(&path("inventory.yaml"), keys);
                    Some(inventory)
                }
                Err(error) => {
                    check.fail(&path("inventory.yaml"), format!("{error:#}"));
                    None
                }
            }
        });
        let mut playbooks_bytes = None;
        let playbooks = read(&mut check, playbooks_file).and_then(|content| {
            playbooks_bytes = Some(content.as_bytes().to_vec());
            match Playbooks::from_yaml(&content) {
                Ok(playbooks) => {
                    check.validated.push("playbooks.yaml");
                    Some(playbooks)
                }
                Err(error) => {
                    check.fail(&path("playbooks.yaml"), format!("{error:#}"));
                    None
                }
            }
        });

        let loaded = Loaded {
            settings,
            inventory,
            playbooks,
            alerting_source,
            playbooks_bytes,
            correlation_source,
            correlation_bytes,
            alerting_bytes,
        };
        (loaded, check)
    }
}

/// The files [`AppConfig::load_all`] parsed.
struct Loaded {
    settings: Option<Settings>,
    inventory: Option<Inventory>,
    playbooks: Option<Playbooks>,
    alerting_source: &'static str,
    playbooks_bytes: Option<Vec<u8>>,
    correlation_source: &'static str,
    correlation_bytes: Option<Vec<u8>>,
    alerting_bytes: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shipped configuration this build can run: rustbgpd, or GoBGP when
    /// the rustbgpd backend is compiled out.
    const SHIPPED: &str = if cfg!(feature = "bgp-rustbgpd") {
        include_str!("../../configs/prefixd.yaml")
    } else {
        include_str!("../../configs/prefixd-gobgp.yaml")
    };

    /// Sections `Settings` requires, with values that pass every cross-check.
    const REQUIRED: &[(&str, &str)] = &[
        (
            "http",
            "http: {listen: '127.0.0.1:8080', auth: {mode: none}}",
        ),
        ("bgp", "bgp: {local_asn: 65010, router_id: 192.0.2.1}"),
        ("guardrails", "guardrails: {require_ttl: true}"),
        ("quotas", "quotas: {max_active_per_customer: 20}"),
        ("timers", "timers: {default_ttl_seconds: 120}"),
        ("observability", "observability: {log_level: info}"),
    ];

    /// A document with every required section: `overrides` replace the
    /// sections they name, and anything else is appended as a new section.
    fn settings_document(overrides: &[(&str, &str)]) -> String {
        let mut document = String::from("pop: iad1\n");
        for (name, default) in REQUIRED {
            let text = overrides
                .iter()
                .find(|(other, _)| other == name)
                .map_or(*default, |(_, text)| *text);
            document.push_str(text);
            document.push('\n');
        }
        for (name, text) in overrides {
            if !REQUIRED.iter().any(|(required, _)| required == name) {
                document.push_str(text);
                document.push('\n');
            }
        }
        document
    }

    fn settings_unknown_keys(document: &str) -> Vec<String> {
        Settings::from_yaml(document)
            .expect("document must parse")
            .1
    }

    /// A typo in every section that this release only warns about is reported
    /// with its full key path. Sections that already reject unknown keys have
    /// their own test below.
    #[test]
    fn unknown_keys_are_reported_with_their_section_path() {
        let cases = [
            (
                "settings",
                "root",
                "guardrailsx: {max_port: 1}",
                "guardrailsx",
            ),
            (
                "http",
                "http",
                "http: {listen: '127.0.0.1:8080', auth: {mode: none}, max_body: 1}",
                "http.max_body",
            ),
            (
                "auth",
                "http",
                "http: {listen: '127.0.0.1:8080', auth: {mode: none, token: x}}",
                "http.auth.token",
            ),
            (
                "guardrails",
                "guardrails",
                "guardrails: {max_port: 5}",
                "guardrails.max_port",
            ),
            (
                "quotas",
                "quotas",
                "quotas: {maxactive: 2}",
                "quotas.maxactive",
            ),
            ("timers", "timers", "timers: {ttl: 120}", "timers.ttl"),
            (
                "storage",
                "storage",
                "storage: {dsn: postgres://ignored}",
                "storage.dsn",
            ),
            (
                "safelist",
                "safelist",
                "safelist: {prefix: [10.0.0.0/8]}",
                "safelist.prefix",
            ),
            (
                "alerting",
                "alerting",
                "alerting: {event: [mitigation.created]}",
                "alerting.event",
            ),
            (
                "correlation",
                "correlation",
                "correlation: {windows: 30}",
                "correlation.windows",
            ),
            // A numeric map key is a key, not a sequence index.
            ("numeric key", "timers", "timers: {0: 1}", "timers.0"),
            // Non-strict sections nested in a strict one warn too.
            (
                "rustbgpd",
                "bgp",
                "bgp: {local_asn: 65010, router_id: 192.0.2.1, \
                 rustbgpd: {endpoint: 'unix:///run/rustbgpd/grpc.sock', leased_flowspc: true}}",
                "bgp.rustbgpd.leased_flowspc",
            ),
            (
                "neighbors",
                "bgp",
                "bgp: {local_asn: 65010, router_id: 192.0.2.1, \
                 neighbors: [{name: r1, address: 192.0.2.2, peer_asn: 65001, afi_safi: [], typo: 1}]}",
                "bgp.neighbors[0].typo",
            ),
        ];
        for (section, name, text, expected) in cases {
            let document = settings_document(&[(name, text)]);
            assert_eq!(
                settings_unknown_keys(&document),
                vec![expected.to_string()],
                "{section}"
            );
        }
    }

    /// `bgp`, `observability`, `blackhole`, `amplification` and `shutdown`
    /// refuse unknown keys rather than warning.
    #[test]
    fn strict_sections_still_refuse_unknown_keys_by_path() {
        let cases = [
            (
                "bgp",
                "bgp",
                "bgp: {local_asn: 65010, router_id: 192.0.2.1, asn: 65010}",
                "asn",
            ),
            (
                "observability",
                "observability",
                "observability: {log_levle: info}",
                "log_levle",
            ),
            (
                "blackhole",
                "blackhole",
                "blackhole: {lease_second: 60}",
                "lease_second",
            ),
            (
                "amplification",
                "amplification",
                "amplification: {port: 53}",
                "port",
            ),
            (
                "shutdown",
                "shutdown",
                "shutdown: {drain_timeout_second: 30}",
                "drain_timeout_second",
            ),
            ("scrubber", "scrubber", "scrubber: {profile: []}", "profile"),
        ];
        for (section, name, text, key) in cases {
            let document = settings_document(&[(name, text)]);
            let error = Settings::from_yaml(&document).unwrap_err();
            let error = format!("{error:#}");
            assert!(
                error.contains(&format!("unknown field `{key}`")),
                "{section}: {error}"
            );
        }
    }

    /// Destination variants are internally tagged, so the alerting module
    /// checks their keys: a `chanel:` typo is reported under its destination.
    #[test]
    fn alerting_destination_typos_are_reported_with_their_path() {
        let document = settings_document(&[(
            "alerting",
            "alerting:\n  destinations:\n    - type: slack\n      \
             webhook_url: https://example.invalid/hook\n      chanel: ops",
        )]);
        assert_eq!(
            settings_unknown_keys(&document),
            vec!["alerting.destinations[0].chanel"]
        );
        let (_, keys) = crate::alerting::AlertingConfig::from_yaml(
            "destinations:\n  - type: generic\n    url: https://example.invalid/hook\n    event: mitigation.created\n",
        )
        .unwrap();
        assert_eq!(keys, vec!["destinations[0].event"]);
    }

    /// Unknown-key reports carry the path only: a typo beside a secret never
    /// repeats the secret, inline or in `alerting.yaml`.
    #[test]
    fn unknown_keys_never_report_values() {
        const CANARY: &str = "hunter2-canary";
        let alerting = format!(
            "alerting:\n  destinations:\n    - type: generic\n      \
             url: https://example.invalid/hook?token={CANARY}\n      chanel: ops"
        );
        let inline = settings_document(&[("alerting", alerting.as_str())]);
        let keys = settings_unknown_keys(&inline);
        assert_eq!(keys, vec!["alerting.destinations[0].chanel"]);
        assert!(!keys.join(" ").contains(CANARY));
        let (_, keys) = crate::alerting::AlertingConfig::from_yaml(&format!(
            "destinations:\n  - type: generic\n    url: https://example.invalid/hook?token={CANARY}\n    chanel: ops\n"
        ))
        .unwrap();
        assert_eq!(keys, vec!["destinations[0].chanel"]);
        assert!(!keys.join(" ").contains(CANARY));
        // A flow-style typo with no space after the colon, or with a space
        // instead of a colon, parses as one key; the key stops before it.
        for typo in [format!("token_env:{CANARY}"), format!("token {CANARY}")] {
            let keys = settings_unknown_keys(&settings_document(&[(
                "http",
                &format!("http: {{listen: '127.0.0.1:8080', auth: {{mode: none, {typo}}}}}"),
            )]));
            let expected = if typo.contains(':') {
                "http.auth.token_env"
            } else {
                "http.auth.token"
            };
            assert_eq!(keys, vec![expected]);
            assert!(!keys.join(" ").contains(CANARY), "{keys:?}");
        }
        // A dot inside one key is not a path separator.
        let keys = settings_unknown_keys(&settings_document(&[(
            "http",
            &format!(
                "http: {{listen: '127.0.0.1:8080', auth: {{mode: none, token_env.{CANARY}: 1}}}}"
            ),
        )]));
        assert_eq!(keys, vec!["http.auth.token_env"]);
        assert!(!keys.join(" ").contains(CANARY), "{keys:?}");
        let (_, keys) = crate::alerting::AlertingConfig::from_yaml(&format!(
            "destinations:\n  - {{type: generic, url: https://example.invalid/hook, secret_x:{CANARY}}}\n"
        ))
        .unwrap();
        assert_eq!(keys, vec!["destinations[0].secret_x"]);
        assert!(!keys.join(" ").contains(CANARY));
        // The value of an unknown key is never read, so it cannot leak either.
        let keys = settings_unknown_keys(&settings_document(&[(
            "guardrails",
            &format!("guardrails: {{max_port: {CANARY}}}"),
        )]));
        assert_eq!(keys, vec!["guardrails.max_port"]);
        assert!(!keys.join(" ").contains(CANARY));
        let inventory = format!(
            "customers:\n  - customer_id: acme\n    name: ACME\n    prefixes: [203.0.113.0/24]\n    services:\n      - service_id: dns\n        name: DNS\n        allowed_port: {CANARY}\n"
        );
        let (_, keys) = Inventory::from_yaml(&inventory).unwrap();
        assert_eq!(keys, vec!["customers[0].services[0].allowed_port"]);
        assert!(!keys.join(" ").contains(CANARY));
    }

    /// The configuration the repository ships has no key this release would
    /// only warn about, so an upgrade from a shipped file is quiet.
    #[test]
    fn shipped_configurations_have_no_unknown_keys() {
        for (name, document) in [
            ("prefixd.yaml", include_str!("../../configs/prefixd.yaml")),
            (
                "prefixd-gobgp.yaml",
                include_str!("../../configs/prefixd-gobgp.yaml"),
            ),
        ] {
            let (_, keys) = Settings::from_yaml(document).expect(name);
            assert!(keys.is_empty(), "{name}: {keys:?}");
        }
        let (_, keys) = crate::correlation::CorrelationConfig::from_yaml(include_str!(
            "../../configs/correlation.yaml"
        ))
        .unwrap();
        assert!(keys.is_empty(), "correlation.yaml: {keys:?}");
        for (name, document) in [
            (
                "configs/inventory.yaml",
                include_str!("../../configs/inventory.yaml"),
            ),
            (
                "lab/interop/configs/inventory.yaml",
                include_str!("../../lab/interop/configs/inventory.yaml"),
            ),
        ] {
            let (_, keys) = Inventory::from_yaml(document).expect(name);
            assert!(keys.is_empty(), "{name}: {keys:?}");
        }
    }

    /// The check accepts a valid directory and names what it validated.
    #[test]
    fn check_accepts_a_valid_directory() {
        let directory = fixture();
        let check = AppConfig::check(directory.path());
        assert!(check.is_ok(), "{:?}", check.errors);
        assert!(check.unknown_keys.is_empty());
        assert_eq!(
            check.validated,
            vec!["prefixd.yaml", "inventory.yaml", "playbooks.yaml"]
        );
        let summary = check.summary();
        assert!(summary.contains("configuration OK"), "{summary}");
        assert!(summary.contains("prefixd.yaml"), "{summary}");
    }

    /// Every error is reported, not just the first, and unknown keys are
    /// reported beside them.
    #[test]
    fn check_reports_all_errors_and_unknown_keys() {
        let directory = fixture();
        let mut settings: Settings = parse_yaml(SHIPPED).unwrap();
        settings.correlation.confidence_threshold = 0.5;
        settings.quotas.max_active_prefix_per_customer = 0;
        settings.blackhole.lease_seconds = 2;
        let mut document = serde_saphyr::to_string(&settings).unwrap();
        document.push_str("guardrailsx: {max_port: 1}\n");
        std::fs::write(directory.path().join("prefixd.yaml"), document).unwrap();
        std::fs::write(
            directory.path().join("correlation.yaml"),
            "close_after: 5\n",
        )
        .unwrap();
        std::fs::write(
            directory.path().join("inventory.yaml"),
            "customers:\n  - customer_id: acme\n    name: ACME\n    prefixes: [203.0.113.0/24]\n    allowed_port: 53\n",
        )
        .unwrap();

        let check = AppConfig::check(directory.path());
        assert!(!check.is_ok());
        let keys: Vec<_> = check
            .unknown_keys
            .iter()
            .map(|key| key.to_string())
            .collect();
        assert_eq!(
            keys,
            vec![
                format!(
                    "{}: unknown key `guardrailsx`; ignored",
                    directory.path().join("prefixd.yaml").display()
                ),
                format!(
                    "{}: unknown key `close_after`; ignored",
                    directory.path().join("correlation.yaml").display()
                ),
                format!(
                    "{}: unknown key `customers[0].allowed_port`; ignored",
                    directory.path().join("inventory.yaml").display()
                ),
            ]
        );
        assert_eq!(check.errors.len(), 2, "{:?}", check.errors);
        let errors = check.errors.join("\n");
        assert!(
            errors.contains("quotas.max_active_prefix_per_customer must be nonzero"),
            "{errors}"
        );
        assert!(
            errors.contains("blackhole.lease_seconds must be 5..=3600, got 2"),
            "{errors}"
        );
        for error in &check.errors {
            assert!(
                error.starts_with(&format!(
                    "failed to load {}",
                    directory.path().join("prefixd.yaml").display()
                )),
                "{error}"
            );
        }
    }

    /// `alerting.yaml` replaces inline alerting, exactly as startup resolves it,
    /// and its unknown keys are reported under that file.
    #[test]
    fn check_reports_standalone_alerting_unknown_keys_and_errors() {
        let directory = fixture();
        std::fs::write(
            directory.path().join("alerting.yaml"),
            "destinations:\n  - type: generic\n    url: http://example.invalid/hook\n    chanel: ops\n",
        )
        .unwrap();
        let check = AppConfig::check(directory.path());
        assert!(!check.is_ok());
        assert_eq!(
            check
                .unknown_keys
                .iter()
                .map(|key| key.to_string())
                .collect::<Vec<_>>(),
            vec![format!(
                "{}: unknown key `destinations[0].chanel`; ignored",
                directory.path().join("alerting.yaml").display()
            )]
        );
        assert_eq!(check.errors.len(), 1, "{:?}", check.errors);
        assert!(
            check.errors[0].contains("alerting.yaml"),
            "{:?}",
            check.errors
        );
        assert!(
            check.errors[0].contains("url must use https"),
            "{:?}",
            check.errors
        );
    }

    /// The removed escalation event is refused in `alerting.yaml` and in the
    /// inline `alerting` section, globally and per destination, at startup and
    /// by `prefixd --check`. The refusal names the key path and never a
    /// neighboring secret.
    #[test]
    fn removed_escalated_event_is_rejected_by_check_and_startup() {
        const CANARY: &str = "hunter2-canary";
        let directory = fixture();
        let alerting_path = directory.path().join("alerting.yaml");
        let prefixd_path = directory.path().join("prefixd.yaml");

        let assert_refusal = |check: &ConfigCheck, error: String, expected: &str| {
            let joined = check.errors.join("\n");
            assert!(joined.contains(expected), "{expected}: {joined}");
            assert!(
                joined.contains("`mitigation.escalated` was removed"),
                "{joined}"
            );
            assert!(
                joined.contains("empty global list matches all events"),
                "{joined}"
            );
            assert!(!joined.contains(CANARY), "{joined}");
            assert!(error.contains(expected), "{error}");
            assert!(
                error.contains("`mitigation.escalated` was removed"),
                "{error}"
            );
            assert!(
                error.contains("empty global list matches all events"),
                "{error}"
            );
            assert!(!error.contains(CANARY), "{error}");
        };

        for (yaml, expected) in [
            (
                "events:\n  - mitigation.escalated\n".to_string(),
                "alerting.yaml: events[0]:",
            ),
            (
                format!(
                    "destinations:\n  - type: generic\n    url: https://example.invalid/hook\n    \
                     secret: {CANARY}\n    events:\n      - mitigation.created\n      \
                     - mitigation.escalated\n"
                ),
                "alerting.yaml: destinations[0].events[1]:",
            ),
        ] {
            std::fs::write(&alerting_path, &yaml).unwrap();
            let check = AppConfig::check(directory.path());
            assert!(!check.is_ok());
            let error = format!("{:#}", AppConfig::load(directory.path()).unwrap_err());
            assert_refusal(&check, error, expected);
        }
        std::fs::remove_file(&alerting_path).unwrap();

        let base: serde_json::Value =
            parse_yaml(&std::fs::read_to_string(&prefixd_path).unwrap()).unwrap();
        for (alerting, expected) in [
            (
                serde_json::json!({"events": ["mitigation.escalated"]}),
                "prefixd.yaml: alerting.events[0]:",
            ),
            (
                serde_json::json!({
                    "destinations": [{
                        "type": "generic",
                        "url": "https://example.invalid/hook",
                        "secret": CANARY,
                        "events": ["mitigation.created", "mitigation.escalated"],
                    }],
                }),
                "prefixd.yaml: alerting.destinations[0].events[1]:",
            ),
        ] {
            let mut document = base.clone();
            document["alerting"] = alerting;
            std::fs::write(&prefixd_path, serde_saphyr::to_string(&document).unwrap()).unwrap();
            let check = AppConfig::check(directory.path());
            assert!(!check.is_ok());
            let error = format!("{:#}", AppConfig::load(directory.path()).unwrap_err());
            assert_refusal(&check, error, expected);
        }
    }

    /// The operational event names are refused in `events`, in
    /// `alerting.yaml` and inline, by `prefixd --check` and startup, with the
    /// opt-in to use instead; `operations: true` passes.
    #[test]
    fn operations_events_are_refused_in_filters_by_check_and_startup() {
        let directory = fixture();
        let alerting_path = directory.path().join("alerting.yaml");
        std::fs::write(
            &alerting_path,
            "destinations:\n  - type: generic\n    url: https://example.invalid/hook\n    \
             events:\n      - operations.recovered\n",
        )
        .unwrap();
        let check = AppConfig::check(directory.path());
        let joined = check.errors.join("\n");
        assert!(
            joined.contains("alerting.yaml: destinations[0].events[0]:"),
            "{joined}"
        );
        assert!(joined.contains("set `operations: true`"), "{joined}");
        let error = format!("{:#}", AppConfig::load(directory.path()).unwrap_err());
        assert!(error.contains("set `operations: true`"), "{error}");

        std::fs::write(
            &alerting_path,
            "destinations:\n  - type: generic\n    url: https://example.invalid/hook\n    \
             operations: true\n",
        )
        .unwrap();
        let check = AppConfig::check(directory.path());
        assert!(check.is_ok(), "{:?}", check.errors);
        std::fs::remove_file(&alerting_path).unwrap();

        let prefixd_path = directory.path().join("prefixd.yaml");
        let mut document: serde_json::Value =
            parse_yaml(&std::fs::read_to_string(&prefixd_path).unwrap()).unwrap();
        document["alerting"] = serde_json::json!({"events": ["operations.degraded"]});
        std::fs::write(&prefixd_path, serde_saphyr::to_string(&document).unwrap()).unwrap();
        let check = AppConfig::check(directory.path());
        let joined = check.errors.join("\n");
        assert!(
            joined.contains("prefixd.yaml: alerting.events[0]:"),
            "{joined}"
        );
        assert!(joined.contains("set `operations: true`"), "{joined}");
    }

    /// A file that fails to load does not hide the settings checks: an
    /// invalid inventory and the removed `bearer` mode are both reported.
    #[test]
    fn check_runs_settings_checks_when_another_file_fails() {
        let directory = fixture();
        std::fs::write(
            directory.path().join("prefixd.yaml"),
            SHIPPED.replacen("mode: credentials", "mode: bearer", 1),
        )
        .unwrap();
        std::fs::write(
            directory.path().join("inventory.yaml"),
            "customers: [{customer_id: a, name: A, prefixes: [198.51.100.0/33]}]\n",
        )
        .unwrap();
        let errors = AppConfig::check(directory.path()).errors.join("\n");
        assert!(errors.contains("inventory.yaml"), "{errors}");
        assert!(
            errors.contains("`http.auth.mode: bearer` was removed"),
            "{errors}"
        );
    }

    #[test]
    fn check_and_load_refuse_duplicate_inventory_owners() {
        let directory = fixture();
        for (document, expected) in [
            (
                "customers:\n  - {customer_id: a, name: A, prefixes: [203.0.113.0/24]}\n  - {customer_id: b, name: B, prefixes: [203.0.113.1/24]}\n",
                "203.0.113.0/24",
            ),
            (
                "customers:\n  - {customer_id: a, name: A, prefixes: [], services: [{service_id: s, name: S, assets: [{ip: 203.0.113.10}]}]}\n  - {customer_id: b, name: B, prefixes: [], services: [{service_id: s, name: S, assets: [{ip: 203.0.113.10}]}]}\n",
                "203.0.113.10",
            ),
        ] {
            std::fs::write(directory.path().join("inventory.yaml"), document).unwrap();
            let errors = AppConfig::check(directory.path()).errors.join("\n");
            assert!(errors.contains("inventory.yaml"), "{errors}");
            assert!(errors.contains(expected), "{errors}");
            assert!(errors.contains('a') && errors.contains('b'), "{errors}");
            let error = AppConfig::load(directory.path())
                .expect_err("startup must refuse duplicate owners")
                .to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    /// Tagged-key inspection does not depend on the whole document converting
    /// to JSON: a complex key elsewhere does not hide a destination typo.
    #[test]
    fn tagged_typos_survive_complex_keys_elsewhere() {
        let document = settings_document(&[(
            "alerting",
            "alerting:\n  destinations:\n    - type: slack\n      \
             webhook_url: https://example.invalid/hook\n      chanel: ops\nextra: {[a, b]: 1}",
        )]);
        let keys = settings_unknown_keys(&document);
        assert!(
            keys.contains(&"alerting.destinations[0].chanel".to_string()),
            "{keys:?}"
        );
    }

    /// The check prints the playbook warnings startup logs, under the
    /// playbooks file. The shipped set has one: its ICMP discard has no floor.
    #[test]
    fn check_reports_unexecuted_playbook_steps() {
        let directory = fixture();
        let shipped = AppConfig::check(directory.path()).warnings;
        assert_eq!(shipped.len(), 1, "{shipped:?}");
        assert!(
            shipped[0].contains(
                "discard playbook \"icmp_flood_discard\" matches icmp_flood events of any size"
            ),
            "{shipped:?}"
        );
        std::fs::write(
            directory.path().join("playbooks.yaml"),
            "playbooks:\n  - name: two_steps\n    match: {vector: udp_flood}\n    steps:\n      \
             - {action: police, rate_bps: 5000000, ttl_seconds: 120}\n      \
             - {action: discard, ttl_seconds: 300}\n",
        )
        .unwrap();
        let check = AppConfig::check(directory.path());
        assert!(check.is_ok(), "{:?}", check.errors);
        assert_eq!(check.warnings.len(), 1, "{:?}", check.warnings);
        assert!(
            check.warnings[0].starts_with(&format!(
                "{}: playbook \"two_steps\" has 2 steps; only the first step runs",
                directory.path().join("playbooks.yaml").display()
            )),
            "{:?}",
            check.warnings
        );
        // A customer the inventory lacks is a warning too, not an error.
        std::fs::write(
            directory.path().join("playbooks.yaml"),
            "playbooks:\n  - name: typo\n    match: {vector: udp_flood, customer_id: cust_exmaple}\n    steps:\n      \
             - {action: police, rate_bps: 5000000, ttl_seconds: 120}\n",
        )
        .unwrap();
        let check = AppConfig::check(directory.path());
        assert!(check.is_ok(), "{:?}", check.errors);
        assert_eq!(check.warnings.len(), 1, "{:?}", check.warnings);
        assert!(
            check.warnings[0].contains("playbook \"typo\" matches customer_id \"cust_exmaple\""),
            "{:?}",
            check.warnings
        );
    }

    /// Inline and standalone alerting are checked by the loader and again as
    /// the effective destinations; a placeholder error is reported once.
    #[test]
    fn check_reports_each_alerting_error_once() {
        let directory = fixture();
        std::fs::write(
            directory.path().join("alerting.yaml"),
            "destinations:\n  - type: generic\n    url: \"${HOOK_URL}\"\n",
        )
        .unwrap();
        let check = AppConfig::check(directory.path());
        let placeholder: Vec<_> = check
            .errors
            .iter()
            .filter(|error| error.contains("${VAR} substitution"))
            .collect();
        assert_eq!(placeholder.len(), 1, "{:?}", check.errors);
        assert!(
            placeholder[0].starts_with(&format!(
                "failed to load {}: alerting: ",
                directory.path().join("alerting.yaml").display()
            )),
            "{placeholder:?}"
        );
    }

    /// The scrubber's readiness credential is read before the database opens,
    /// so the check refuses a missing one as startup does.
    #[test]
    #[cfg(feature = "bgp-rustbgpd")]
    fn preflight_refuses_a_missing_scrubber_readiness_credential() {
        let directory = fixture();
        let mut config = AppConfig::load(directory.path()).unwrap();
        assert!(
            config.preflight_errors(directory.path()).is_empty(),
            "the shipped configuration passes"
        );
        let profile = |token_env: &str| crate::scrubber::ScrubberProfile {
            id: "a".into(),
            revision: "fixture-v1".into(),
            scope: "global".into(),
            ipv4_target: Some("192.0.2.99".parse().unwrap()),
            ipv6_target: None,
            redirect_route_target: None,
            destinations: vec!["203.0.113.0/24".parse().unwrap()],
            router_peers: vec!["192.0.2.2".into()],
            policy_binding: "fixture-policy-v1".into(),
            qualification_receipt: "isolated fixture".into(),
            readiness_url: "https://127.0.0.1:1/readiness".into(),
            readiness_token_env: token_env.into(),
            max_ttl_seconds: 3600,
            max_active: 10,
            max_new_per_minute: 20,
            reserved_targets: vec![],
            return_leg: None,
        };
        config.settings.mode = OperationMode::Enforced;
        config.settings.scrubber = crate::scrubber::ScrubberConfig {
            enabled: true,
            profiles: vec![profile("PREFIXD_TEST_UNSET_SCRUBBER_TOKEN")],
            readiness_ca_cert: None,
        };
        let errors = config.preflight_errors(directory.path());
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].contains("scrubber readiness credential is missing or invalid"),
            "{errors:?}"
        );
        // Control: a set variable passes.
        config.settings.scrubber.profiles = vec![profile("PATH")];
        assert!(config.preflight_errors(directory.path()).is_empty());
    }

    fn fixture() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        let mut settings: Settings = crate::config::parse_yaml(SHIPPED).unwrap();
        settings.correlation.confidence_threshold = 0.5;
        std::fs::write(
            directory.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&settings).unwrap(),
        )
        .unwrap();
        std::fs::write(
            directory.path().join("inventory.yaml"),
            include_str!("../../configs/inventory.yaml"),
        )
        .unwrap();
        std::fs::write(
            directory.path().join("playbooks.yaml"),
            include_str!("../../configs/playbooks.yaml"),
        )
        .unwrap();
        directory
    }

    #[tokio::test]
    async fn configured_backend_capabilities_match_each_announcer() {
        use crate::bgp::{FlowSpecAnnouncer, GoBgpAnnouncer, MockAnnouncer};
        let mut settings: Settings = crate::config::parse_yaml(SHIPPED).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        let mock = MockAnnouncer::new();
        let speaker: &dyn FlowSpecAnnouncer = &mock;
        assert_eq!(configured_capabilities(&settings), speaker.capabilities());

        let gobgp = GoBgpAnnouncer::new("http://127.0.0.1:1".into());
        let speaker: &dyn FlowSpecAnnouncer = &gobgp;
        for mode in [BgpMode::Gobgp, BgpMode::Sidecar] {
            settings.bgp.mode = mode;
            assert_eq!(
                configured_capabilities(&settings),
                speaker.capabilities(),
                "{mode:?}"
            );
        }

        #[cfg(feature = "bgp-rustbgpd")]
        {
            settings.bgp.mode = BgpMode::Rustbgpd;
            let rustbgpd = crate::bgp::RustBgpdAnnouncer::test_announcer();
            let speaker: &dyn FlowSpecAnnouncer = &rustbgpd;
            assert_eq!(configured_capabilities(&settings), speaker.capabilities());
        }
    }

    #[test]
    fn check_uses_the_configured_backend_capabilities() {
        let directory = fixture();
        let mut settings: Settings = crate::config::parse_yaml(SHIPPED).unwrap();
        settings.mode = OperationMode::Enforced;
        settings.blackhole.enabled = true;
        settings.blackhole.leased = true;
        settings.blackhole.next_hop_ipv4 = Some("192.0.2.1".parse().unwrap());
        settings.bgp.gobgp_grpc = "127.0.0.1:50051".into();
        std::fs::write(
            directory.path().join("playbooks.yaml"),
            "playbooks:\n  - name: rtbh\n    match: {vector: udp_flood}\n    steps:\n      - {action: blackhole, ttl_seconds: 120}\n",
        )
        .unwrap();
        settings.bgp.mode = BgpMode::Mock;
        std::fs::write(
            directory.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&settings).unwrap(),
        )
        .unwrap();
        let check = AppConfig::check(directory.path());
        assert!(check.is_ok(), "{:?}", check.errors);

        settings.bgp.mode = BgpMode::Gobgp;
        std::fs::write(
            directory.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&settings).unwrap(),
        )
        .unwrap();
        let errors = AppConfig::check(directory.path()).errors.join(" ");
        assert!(
            errors.contains("blackhole") && errors.contains("injection lease"),
            "{errors}"
        );
    }

    /// Startup and `--check` refuse a backend without the lease, and only warn
    /// about a provider prefix that overlaps nothing in the inventory.
    #[test]
    fn upstreams_need_a_backend_with_the_lease_and_warn_outside_the_inventory() {
        let directory = fixture();
        let mut settings: Settings = crate::config::parse_yaml(SHIPPED).unwrap();
        settings.blackhole = crate::config::parse_yaml(
            "{enabled: true, leased: true, next_hop_ipv4: 192.0.2.1, upstreams: [\
               {name: transit-a, marker: '64500:900:1', edge_routers: [198.51.100.9],\
                prefixes: [203.0.113.0/24, 203.0.113.128/25, 198.51.100.77/32]}]}",
        )
        .unwrap();
        settings.bgp.gobgp_grpc = "127.0.0.1:50051".into();
        std::fs::write(
            directory.path().join("inventory.yaml"),
            "customers:\n  - customer_id: a\n    name: A\n    prefixes: [203.0.113.0/24]\n    services:\n      - service_id: s\n        name: S\n        assets: [{ip: 198.51.100.77}]\n  - customer_id: b\n    name: B\n    prefixes: [203.0.113.128/25]\n",
        )
        .unwrap();
        let errors = |settings: &Settings| {
            std::fs::write(
                directory.path().join("prefixd.yaml"),
                serde_saphyr::to_string(settings).unwrap(),
            )
            .unwrap();
            let checked = AppConfig::check(directory.path()).errors;
            let started = match AppConfig::load(directory.path()) {
                Ok(config) => config.preflight_errors(directory.path()).join("\n"),
                Err(error) => error.to_string(),
            };
            assert_eq!(checked.join("\n"), started);
            started
        };
        settings.bgp.mode = BgpMode::Mock;
        assert_eq!(errors(&settings), "");

        settings.bgp.mode = BgpMode::Gobgp;
        let error = errors(&settings);
        assert!(
            error.contains("blackhole.upstreams requires the rustbgpd injection lease"),
            "{error}"
        );

        settings.bgp.mode = BgpMode::Mock;
        let warnings = |settings: &Settings| {
            assert_eq!(errors(settings), "");
            let mut warnings = AppConfig::check(directory.path()).warnings;
            warnings.retain(|warning| warning.contains("upstreams"));
            warnings
        };
        // An aggregate of two customers, a part of one, and an asset pass.
        for (prefix, outside) in [
            ("203.0.112.0/22", false),
            ("203.0.113.64/26", false),
            ("198.51.100.0/24", false),
            ("198.51.100.77/32", false),
            ("198.51.100.76/32", true),
            ("192.0.2.0/24", true),
            ("2001:db8::/48", true),
        ] {
            settings.blackhole.upstreams[0].prefixes = vec![prefix.parse().unwrap()];
            let expected = format!(
                "blackhole.upstreams: provider transit-a: prefix {prefix} overlaps no inventory prefix or asset"
            );
            assert_eq!(warnings(&settings), vec![expected; usize::from(outside)]);
        }
        // Without authentication, startup and the check tell what that allows.
        settings.blackhole.upstreams[0].prefixes = vec!["203.0.113.0/24".parse().unwrap()];
        assert_eq!(warnings(&settings), Vec::<String>::new());
        settings.http.auth.mode = AuthMode::None;
        let open = warnings(&settings);
        assert_eq!(open.len(), 1, "{open:?}");
        assert!(open[0].contains("auth mode none: anyone"), "{open:?}");
        assert!(!open[0].contains("64500"), "{open:?}");
        let started = AppConfig::load(directory.path()).unwrap().warnings;
        assert!(started.contains(&open[0]), "{started:?}");
        settings.blackhole.upstreams.clear();
        assert_eq!(warnings(&settings), Vec::<String>::new());
        assert!(
            CHECK_SKIPPED
                .iter()
                .any(|line| line.contains("upstreams markers against live blackholes"))
        );
    }

    #[test]
    fn heartbeat_check_and_startup_validate_effective_sources_even_when_disabled() {
        let directory = fixture();
        let path = directory.path();
        let mut settings: Settings = parse_yaml(SHIPPED).unwrap();
        settings.http.auth.mode = AuthMode::None;
        settings.correlation =
            parse_yaml("enabled: false\nsources: {watchdog: {heartbeat_interval_seconds: 60}}")
                .unwrap();
        std::fs::write(
            path.join("prefixd.yaml"),
            serde_saphyr::to_string(&settings).unwrap(),
        )
        .unwrap();
        assert!(!AppConfig::check(path).is_ok());
        assert!(AppConfig::load(path).is_err());
        let file = path.join("correlation.yaml");
        settings.http.auth.mode = AuthMode::Credentials;
        std::fs::write(
            path.join("prefixd.yaml"),
            serde_saphyr::to_string(&settings).unwrap(),
        )
        .unwrap();
        assert!(AppConfig::check(path).is_ok());
        assert!(AppConfig::load(path).is_ok());
        for interval in ["null", "1.5", "59", "86401"] {
            std::fs::write(
                &file,
                format!("sources: {{watchdog: {{heartbeat_interval_seconds: {interval}}}}}"),
            )
            .unwrap();
            assert!(!AppConfig::check(path).is_ok(), "{interval}");
            assert!(AppConfig::load(path).is_err(), "{interval}");
        }
    }

    #[test]
    fn startup_prefers_persisted_standalone_correlation() {
        let directory = fixture();
        std::fs::write(
            directory.path().join("correlation.yaml"),
            "confidence_threshold: 0.625\n",
        )
        .unwrap();
        let config = AppConfig::load(directory.path()).unwrap();
        assert_eq!(config.settings.correlation.confidence_threshold, 0.625);
    }

    #[test]
    fn startup_uses_inline_correlation_when_standalone_is_absent() {
        let directory = fixture();
        let config = AppConfig::load(directory.path()).unwrap();
        assert_eq!(config.settings.correlation.confidence_threshold, 0.5);
    }

    #[test]
    fn startup_rejects_malformed_standalone_correlation() {
        let directory = fixture();
        std::fs::write(
            directory.path().join("correlation.yaml"),
            "confidence_threshold: [",
        )
        .unwrap();
        assert!(AppConfig::load(directory.path()).is_err());
    }

    #[test]
    fn startup_rejects_unreadable_standalone_alerting() {
        let directory = fixture();
        assert_eq!(
            AppConfig::load(directory.path()).unwrap().alerting_source,
            "prefixd.yaml"
        );
        std::fs::create_dir(directory.path().join("alerting.yaml")).unwrap();
        let error = format!("{:#}", AppConfig::load(directory.path()).unwrap_err());
        assert!(error.contains("alerting.yaml"), "{error}");
    }

    #[test]
    fn startup_rejects_invalid_standalone_correlation() {
        let directory = fixture();
        std::fs::write(
            directory.path().join("correlation.yaml"),
            "window_seconds: 0\n",
        )
        .unwrap();
        let error = format!("{:#}", AppConfig::load(directory.path()).unwrap_err());
        assert!(error.contains("correlation.yaml"), "{error}");
        assert!(error.contains("window_seconds must be > 0"), "{error}");
    }

    #[test]
    fn load_and_check_refuse_nul_in_playbook_name_without_echo() {
        let marker = "seed-nul-config";
        let directory = fixture();
        let path = directory.path().join("playbooks.yaml");
        let mut books: Playbooks =
            crate::config::parse_yaml(include_str!("../../configs/playbooks.yaml")).unwrap();
        books.playbooks[0].name = format!("bad\0{marker}");
        std::fs::write(&path, serde_json::to_string(&books).unwrap()).unwrap();

        let check = AppConfig::check(directory.path());
        assert!(
            check.errors.iter().any(|error| {
                error.contains("playbook[0]: name must not contain a NUL character")
            }),
            "{:?}",
            check.errors
        );
        assert!(
            !check.errors.join("\n").contains(marker),
            "{:?}",
            check.errors
        );
        let error = format!("{:#}", AppConfig::load(directory.path()).unwrap_err());
        assert!(
            error.contains("playbook[0]: name must not contain a NUL character"),
            "{error}"
        );
        assert!(!error.contains(marker), "{error}");
    }

    #[test]
    fn load_and_check_refuse_names_that_an_index_cannot_hold() {
        for (file, field) in [
            ("inventory.yaml", "inventory customer[1].customer_id"),
            ("prefixd.yaml", "pop"),
        ] {
            // Bytes count, not characters.
            for (name, fits) in [("é".repeat(127) + "x", true), ("é".repeat(128), false)] {
                let directory = fixture();
                let path = directory.path().join(file);
                let text = if field == "pop" {
                    let text = std::fs::read_to_string(&path).unwrap();
                    let pop = text.lines().find(|line| line.starts_with("pop:")).unwrap();
                    text.replacen(pop, &format!("pop: {name}"), 1)
                } else {
                    format!(
                        "customers:\n  - {{customer_id: a, name: A, prefixes: []}}\n  - {{customer_id: {name}, name: B, prefixes: []}}\n"
                    )
                };
                std::fs::write(&path, text).unwrap();
                let check = AppConfig::check(directory.path()).errors;
                let load = AppConfig::load(directory.path());
                if fits {
                    assert!(check.is_empty(), "{check:?}");
                    load.unwrap();
                    continue;
                }
                let expected = format!("{field} exceeds maximum length of 255 bytes");
                for error in [check.join("\n"), format!("{:#}", load.unwrap_err())] {
                    assert!(error.contains(file), "{error}");
                    assert!(error.contains(&expected), "{error}");
                    assert!(!error.contains("éé"), "{error}");
                }
            }
        }
    }

    /// A startup error names the file and the unknown key.
    #[test]
    fn startup_error_names_file_and_unknown_key() {
        let directory = fixture();
        let path = directory.path().join("playbooks.yaml");
        let playbooks = std::fs::read_to_string(&path).unwrap().replacen(
            "    match:\n",
            "    match:\n      detector: fastnetmon\n",
            1,
        );
        std::fs::write(&path, playbooks).unwrap();
        let error = format!("{:#}", AppConfig::load(directory.path()).unwrap_err());
        assert!(error.contains("playbooks.yaml"), "{error}");
        assert!(error.contains("unknown field `detector`"), "{error}");
    }

    fn alerting(url: &str) -> String {
        format!("destinations:\n  - type: generic\n    url: \"{url}\"\n")
    }

    /// Startup applies reload's destination checks before contacting PostgreSQL
    /// or the speaker, and the error names the key, never the URL.
    #[test]
    fn startup_rejects_unsafe_standalone_alerting_destinations() {
        for (url, reason) in [
            (
                "http://example.com/hook?token=request-secret",
                "url must use https",
            ),
            (
                "https://10.0.0.1/hook?token=request-secret",
                "url host IP is not allowed",
            ),
        ] {
            let directory = fixture();
            let path = directory.path().join("alerting.yaml");
            std::fs::write(&path, alerting(url)).unwrap();
            // The low-level loader, the old startup path, accepts the URL.
            crate::alerting::AlertingConfig::load(&path).unwrap();
            let error = format!("{:#}", AppConfig::load(directory.path()).unwrap_err());
            assert!(error.contains("alerting.yaml"), "{error}");
            assert!(error.contains(reason), "{error}");
            assert!(!error.contains("request-secret"), "{error}");
        }
    }

    #[test]
    fn startup_rejects_unsafe_inline_alerting_destination() {
        let directory = fixture();
        let path = directory.path().join("prefixd.yaml");
        let mut settings: Settings =
            crate::config::parse_yaml(&std::fs::read_to_string(&path).unwrap()).unwrap();
        settings.alerting =
            crate::config::parse_yaml(&alerting("http://example.com/hook?token=request-secret"))
                .unwrap();
        std::fs::write(&path, serde_saphyr::to_string(&settings).unwrap()).unwrap();
        // The low-level settings loader accepts the URL.
        Settings::load(&path).unwrap();
        let error = format!("{:#}", AppConfig::load(directory.path()).unwrap_err());
        assert!(error.contains("prefixd.yaml: alerting:"), "{error}");
        assert!(error.contains("url must use https"), "{error}");
        assert!(!error.contains("request-secret"), "{error}");

        // A valid alerting.yaml replaces the inline section, so startup proceeds.
        std::fs::write(
            directory.path().join("alerting.yaml"),
            alerting("https://example.com/hook"),
        )
        .unwrap();
        let config = AppConfig::load(directory.path()).unwrap();
        assert_eq!(config.alerting_source, "alerting.yaml");
        assert_eq!(config.settings.alerting.destinations.len(), 1);
        assert!(config.settings.alerting.validate().is_empty());
    }

    #[test]
    fn startup_rejects_unreadable_standalone_correlation() {
        let directory = fixture();
        std::fs::create_dir(directory.path().join("correlation.yaml")).unwrap();
        assert!(AppConfig::load(directory.path()).is_err());
    }

    #[test]
    fn startup_still_validates_inline_settings_before_standalone_override() {
        let directory = fixture();
        let path = directory.path().join("prefixd.yaml");
        let mut settings: Settings =
            crate::config::parse_yaml(&std::fs::read_to_string(&path).unwrap()).unwrap();
        settings.correlation.window_seconds = 0;
        std::fs::write(path, serde_saphyr::to_string(&settings).unwrap()).unwrap();
        std::fs::write(
            directory.path().join("correlation.yaml"),
            "confidence_threshold: 0.625\n",
        )
        .unwrap();
        assert!(AppConfig::load(directory.path()).is_err());
    }
    fn assert_yaml_roundtrip<T>(input: &str)
    where
        T: serde::de::DeserializeOwned + serde::Serialize,
    {
        let original: T = parse_yaml(input).unwrap();
        let saved = serde_saphyr::to_string(&original).unwrap();
        let restored: T = parse_yaml(&saved).unwrap();
        assert_eq!(
            serde_json::to_value(original).unwrap(),
            serde_json::to_value(restored).unwrap()
        );
    }

    #[test]
    fn shipped_profiles_differ_only_in_speaker_settings() {
        let shared = |yaml: &str, backend_key: &str| {
            let mut config: serde_json::Value = parse_yaml(yaml).unwrap();
            let bgp = config["bgp"].as_object_mut().unwrap();
            bgp.remove("backend").unwrap();
            bgp.remove(backend_key).unwrap();
            config
        };
        assert_eq!(
            shared(include_str!("../../configs/prefixd.yaml"), "rustbgpd"),
            shared(
                include_str!("../../configs/prefixd-gobgp.yaml"),
                "gobgp_grpc"
            ),
        );
    }

    #[test]
    fn yaml_shipped_typed_configuration_roundtrips() {
        for input in [
            include_str!("../../configs/prefixd.yaml"),
            include_str!("../../configs/prefixd-gobgp.yaml"),
        ] {
            assert_yaml_roundtrip::<Settings>(input);
        }
        assert_yaml_roundtrip::<Inventory>(include_str!("../../configs/inventory.yaml"));
        assert_yaml_roundtrip::<Playbooks>(include_str!("../../configs/playbooks.yaml"));
        assert_yaml_roundtrip::<crate::correlation::CorrelationConfig>(include_str!(
            "../../configs/correlation.yaml"
        ));
        assert_yaml_roundtrip::<crate::alerting::AlertingConfig>(
            r#"
destinations:
  - type: slack
    webhook_url: https://example.invalid/secret
    channel: null
    events: [mitigation.created]
  - type: generic
    url: https://example.invalid/webhook
    secret: '00123'
    headers: {Authorization: 'Bearer secret'}
events: [config.reloaded]
"#,
        );
    }

    #[test]
    fn yaml_typed_tags_anchors_scalars_and_nulls() {
        let input = r#"
customers:
  - customer_id: !!str 00123
    name: 'off'
    prefixes: [!!str '2001:db8::/32']
    services:
      - service_id: web
        name: Web
        allowed_ports: {tcp: &ports [80, 443], udp: *ports}
        assets: [{ip: '2001:db8::1', role: null}]
"#;
        let inventory: Inventory = parse_yaml(input).unwrap();
        let customer = &inventory.customers[0];
        assert_eq!(customer.customer_id, "00123");
        assert_eq!(customer.name, "off");
        assert_eq!(customer.services[0].allowed_ports.tcp, vec![80, 443]);
        assert_eq!(customer.services[0].allowed_ports.udp, vec![80, 443]);
        assert_eq!(customer.services[0].assets[0].role, None);
        assert_yaml_roundtrip::<Inventory>(input);
        let action: PlaybookAction = parse_yaml("!discard").unwrap();
        assert_eq!(
            serde_json::to_value(action).unwrap(),
            serde_json::json!("discard")
        );
    }

    #[test]
    fn yaml_guardrails_do_not_accept_legacy_booleans_or_expand_merges() {
        assert!(parse_yaml::<GuardrailsConfig>("require_ttl: off").is_err());
        // Without merge expansion the typed guardrail default remains mandatory TTL.
        // Expanding the merge would instead disable it, so this detects policy drift.
        let parsed: GuardrailsConfig =
            parse_yaml("<<: &unsafe_defaults {require_ttl: false}\n").unwrap();
        assert!(parsed.require_ttl);
    }

    #[test]
    fn yaml_rejects_duplicates_malformed_and_multiple_documents() {
        for input in [
            "enabled: true\nenabled: false\n",
            "sources: {detector: {weight: 1}, detector: {weight: 2}}\n",
            "enabled: true\n---\nenabled: false\n",
            "enabled: [\n",
        ] {
            assert!(parse_yaml::<crate::correlation::CorrelationConfig>(input).is_err());
        }
    }

    #[test]
    fn yaml_parse_errors_omit_secret_neighbors() {
        for input in [
            "storage: {connection_string: 'SECRET_CANARY'}\nhttp: [\n",
            "storage: {connection_string: 'SECRET_CANARY'}\nmode: invalid-mode\n",
        ] {
            let error = parse_yaml::<Settings>(input).unwrap_err();
            assert!(!format!("{error}").contains("SECRET_CANARY"));
            assert!(!format!("{error:?}").contains("SECRET_CANARY"));
        }
    }
    #[test]
    fn secret_file_parse_errors_name_path_and_location_never_value() {
        const CANARY: &str = "hunter2-canary";
        let check = |error: anyhow::Error, raw: String, expected: &str| {
            // Negative control: the plain parser's error quotes the value.
            assert!(raw.contains(CANARY), "control lost its canary: {raw}");
            let error = format!("{error:#}");
            assert_eq!(error, expected);
            assert!(!error.contains(CANARY));
        };
        let yaml = format!("pop: iad1\nmode: {CANARY}\n");
        check(
            parse_secret_yaml::<Settings>(&yaml).unwrap_err(),
            parse_yaml::<Settings>(&yaml).unwrap_err().to_string(),
            "mode: unknown variant, expected one of dry-run, enforced at line 2 column 7",
        );
        let yaml = format!("destinations: [{{type: {CANARY}}}]\n");
        check(
            parse_secret_yaml::<crate::alerting::AlertingConfig>(&yaml).unwrap_err(),
            parse_yaml::<crate::alerting::AlertingConfig>(&yaml)
                .unwrap_err()
                .to_string(),
            "destinations[0].type: unknown variant, expected one of slack, discord, teams, \
             telegram, pagerduty, opsgenie, generic at line 1 column 17",
        );
        let yaml = format!("webhook_adapters: [{{name: a, auth: {{type: {CANARY}}}}}]\n");
        check(
            parse_secret_yaml::<crate::correlation::CorrelationConfig>(&yaml).unwrap_err(),
            parse_yaml::<crate::correlation::CorrelationConfig>(&yaml)
                .unwrap_err()
                .to_string(),
            "webhook_adapters[0].auth.type: unknown variant, expected one of hmac, bearer, none \
             at line 1 column 37",
        );
        // Syntax, boolean and null failures keep their location but no text.
        for (yaml, expected) in [
            (
                format!("pop: iad1\nhttp: {{listen: \"{CANARY}"),
                "http: YAML syntax error at line 2 column 16",
            ),
            (
                format!("pop: iad1\nguardrails: {{require_ttl: {CANARY}}}\n"),
                "guardrails.require_ttl: expected true or false at line 2 column 27",
            ),
            (
                "pop: ~\n".to_string(),
                "pop: expected a string, found null at line 1 column 6",
            ),
            (
                // A flow-style typo parses as one key; key text stops at `:`.
                format!("pop: iad1\nobservability: {{log_levle:{CANARY}}}\n"),
                "observability.log_levle: unknown field `log_levle` at line 2 column 17",
            ),
        ] {
            let error = format!("{:#}", parse_secret_yaml::<Settings>(&yaml).unwrap_err());
            assert_eq!(error, expected);
        }
        // prefixd's own `try_from` messages pass through unchanged, so a
        // custom deserializer that formats its input shows up in review.
        assert_eq!(
            format!(
                "{:#}",
                parse_secret_yaml::<Settings>(
                    "pop: iad1\nmode: dry-run\nhttp: {listen: x, auth: {mode: none}}\n\
                     bgp: {gobgp_grpc: x, local_asn: 1, router_id: 192.0.2.1}\n"
                )
                .unwrap_err()
            ),
            "bgp: bgp.backend is required when bgp.gobgp_grpc is set; add bgp.backend: gobgp \
             to keep the GoBGP speaker at line 4 column 6"
        );
        // Scalar failures name the type, as the plain parser does.
        assert_eq!(
            format!(
                "{:#}",
                parse_secret_yaml::<Settings>(&format!(
                    "pop: iad1\nstorage: {{connection_string: [\"postgres://a:{CANARY}@db\"]}}\n"
                ))
                .unwrap_err()
            ),
            "storage.connection_string: expected string scalar at line 2 column 30"
        );
        // Key names are not values, so unknown and missing keys stay named.
        assert_eq!(
            format!(
                "{:#}",
                parse_secret_yaml::<Settings>(&format!(
                    "pop: iad1\nobservability: {{log_levle: {CANARY}}}\n"
                ))
                .unwrap_err()
            ),
            "observability.log_levle: unknown field `log_levle` at line 2 column 17"
        );
    }

    #[cfg(unix)]
    fn assert_yaml_save_contract<T>(value: &T, save: impl Fn(&Path) -> anyhow::Result<()>)
    where
        T: serde::de::DeserializeOwned + serde::Serialize,
    {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        let backup = path.with_extension("yaml.bak");
        let original = "# exact original configuration bytes\n";
        std::fs::write(&path, original).unwrap();
        save(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), original);
        let restored: T = parse_yaml(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            serde_json::to_value(value).unwrap(),
            serde_json::to_value(restored).unwrap()
        );

        let protected = directory.path().join("protected");
        std::fs::write(&protected, "untouched").unwrap();
        std::fs::remove_file(&path).unwrap();
        symlink(&protected, &path).unwrap();
        assert!(save(&path).is_err());
        assert_eq!(std::fs::read_to_string(&protected).unwrap(), "untouched");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, original).unwrap();
        std::fs::remove_file(&backup).unwrap();
        symlink(&protected, &backup).unwrap();
        assert!(save(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(std::fs::read_to_string(&protected).unwrap(), "untouched");
    }

    #[test]
    #[cfg(unix)]
    fn yaml_three_save_paths_preserve_roundtrips_backups_and_symlink_rejection() {
        let playbooks: Playbooks =
            parse_yaml(include_str!("../../configs/playbooks.yaml")).unwrap();
        assert_yaml_save_contract(&playbooks, |path| playbooks.save(path));
        let correlation: crate::correlation::CorrelationConfig =
            parse_yaml(include_str!("../../configs/correlation.yaml")).unwrap();
        assert_yaml_save_contract(&correlation, |path| correlation.save(path));
        let alerting: crate::alerting::AlertingConfig = parse_yaml(
            "destinations: [{type: generic, url: 'https://example.invalid', secret: '00123'}]",
        )
        .unwrap();
        assert_yaml_save_contract(&alerting, |path| alerting.save(path));
    }

    #[cfg(unix)]
    #[test]
    fn config_write_keeps_private_or_existing_modes_and_never_widens_the_backup() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let mode = |path: &Path| {
            std::fs::symlink_metadata(path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        let temporary_entries = || {
            std::fs::read_dir(directory.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.contains(".tmp-"))
                .collect::<Vec<_>>()
        };

        let fresh = directory.path().join("fresh.yaml");
        write_config_file(&fresh, "fresh: true\n").unwrap();
        assert_eq!(mode(&fresh), 0o600);
        assert!(!fresh.with_extension("yaml.bak").exists());
        assert!(temporary_entries().is_empty());

        let restrictive = directory.path().join("restrictive.yaml");
        std::fs::write(&restrictive, "old: true\n").unwrap();
        std::fs::set_permissions(&restrictive, Permissions::from_mode(0o640)).unwrap();
        let backup = restrictive.with_extension("yaml.bak");
        std::fs::write(&backup, "older backup\n").unwrap();
        std::fs::set_permissions(&backup, Permissions::from_mode(0o644)).unwrap();
        write_config_file(&restrictive, "new: true\n").unwrap();
        assert_eq!(mode(&restrictive), 0o640);
        assert_eq!(mode(&backup), 0o640);
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "old: true\n");
        assert_eq!(
            std::fs::read_to_string(&restrictive).unwrap(),
            "new: true\n"
        );
        assert!(temporary_entries().is_empty());

        let private = directory.path().join("private.yaml");
        std::fs::write(&private, "old: true\n").unwrap();
        std::fs::set_permissions(&private, Permissions::from_mode(0o600)).unwrap();
        let private_backup = private.with_extension("yaml.bak");
        std::fs::write(&private_backup, "older backup\n").unwrap();
        std::fs::set_permissions(&private_backup, Permissions::from_mode(0o644)).unwrap();
        write_config_file(&private, "new: true\n").unwrap();
        assert_eq!(mode(&private), 0o600);
        assert_eq!(mode(&private_backup), 0o600);
        assert!(temporary_entries().is_empty());

        // A stricter old backup is replaced without chmodding it in place.
        let read_only_backup = directory.path().join("readonly-bak.yaml");
        std::fs::write(&read_only_backup, "old original\n").unwrap();
        std::fs::set_permissions(&read_only_backup, Permissions::from_mode(0o644)).unwrap();
        let read_only_backup_file = read_only_backup.with_extension("yaml.bak");
        std::fs::write(&read_only_backup_file, "strict old backup\n").unwrap();
        std::fs::set_permissions(&read_only_backup_file, Permissions::from_mode(0o400)).unwrap();
        write_config_file(&read_only_backup, "new original\n").unwrap();
        assert_eq!(mode(&read_only_backup), 0o644);
        assert_eq!(mode(&read_only_backup_file), 0o644);
        assert_eq!(
            std::fs::read_to_string(&read_only_backup_file).unwrap(),
            "old original\n"
        );

        // With no original, an old backup is left alone.
        let stale = directory.path().join("stale.yaml");
        let stale_backup = stale.with_extension("yaml.bak");
        std::fs::write(&stale_backup, "older backup\n").unwrap();
        std::fs::set_permissions(&stale_backup, Permissions::from_mode(0o644)).unwrap();
        write_config_file(&stale, "new: true\n").unwrap();
        assert_eq!(mode(&stale), 0o600);
        assert_eq!(mode(&stale_backup), 0o644);
        assert_eq!(
            std::fs::read_to_string(&stale_backup).unwrap(),
            "older backup\n"
        );
    }

    #[test]
    fn temp_path_cleanup_removes_the_file_unless_disarmed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("secret.tmp");
        std::fs::write(&path, "secret").unwrap();
        {
            let _cleanup = TempPath::new(path.clone());
        }
        assert!(!path.exists());

        std::fs::write(&path, "kept").unwrap();
        {
            let mut cleanup = TempPath::new(path.clone());
            cleanup.disarm();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "kept");
    }

    #[test]
    fn oversized_config_is_refused_before_backup_or_temp_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("alerting.yaml");
        let backup = path.with_extension("yaml.bak");
        std::fs::write(&path, "original: true\n").unwrap();
        std::fs::write(&backup, "older backup\n").unwrap();
        let oversized = "x".repeat((revision::MAX_CONFIG_CHECK_BYTES as usize) + 1);
        let error = write_config_file(&path, &oversized).unwrap_err();
        assert!(matches!(error, ConfigWriteError::TooLarge));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original: true\n");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "older backup\n");
        let left: Vec<_> = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(left.is_empty(), "left temporary files: {left:?}");
    }

    #[cfg(unix)]
    #[test]
    fn failed_config_write_removes_its_temporary_file() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("alerting.yaml");
        std::fs::write(&path, "original: true\n").unwrap();
        // A directory as the backup target fails after the writer has inspected
        // the original, before a temporary file can survive.
        let backup = path.with_extension("yaml.bak");
        std::fs::create_dir(&backup).unwrap();
        assert!(write_config_file(&path, "new: true\n").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original: true\n");

        let locked = tempfile::tempdir().unwrap();
        std::fs::set_permissions(locked.path(), Permissions::from_mode(0o500)).unwrap();
        let target = locked.path().join("config.yaml");
        let failed = write_config_file(&target, "new: true\n");
        std::fs::set_permissions(locked.path(), Permissions::from_mode(0o700)).unwrap();
        if failed.is_err() {
            let left: Vec<_> = std::fs::read_dir(locked.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert!(left.is_empty(), "left temporary files: {left:?}");
        }
    }
}

#[cfg(test)]
mod safelist_prefix_tests {
    use super::*;

    #[test]
    fn shared_safelist_parser_accepts_castable_spellings() {
        for accepted in [
            "203.0.113.0/08",
            "203.0.113.5/24",
            "203.0.113.10",
            "2001:DB8::/32",
            "2001:db8::/0",
            "2001:0db8::1/64",
            "::ffff:203.0.113.0/120",
            "10.0.0.0/8",
        ] {
            assert!(
                parse_safelist_prefix(accepted).is_ok(),
                "{accepted:?} must be accepted"
            );
        }
        for invalid in [
            "fe80::1%eth0/64",
            " 2001:db8::/32",
            "2001:db8::/32 ",
            "203.0.113.0/33",
            "2001:db8::/129",
            "not-a-prefix",
        ] {
            assert_eq!(
                parse_safelist_prefix(invalid),
                Err(SafelistPrefixError::Invalid),
                "{invalid:?}"
            );
        }
        for leading_zero in ["2001:db8::/032", "2001:db8::/03", "2001:db8::/00"] {
            assert_eq!(
                parse_safelist_prefix(leading_zero),
                Err(SafelistPrefixError::LeadingZero),
                "{leading_zero:?}"
            );
        }
    }
}
