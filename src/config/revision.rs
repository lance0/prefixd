use anyhow::Result;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

type HmacSha256 = Hmac<Sha256>;

/// The largest config file the revision check will read. A larger file is an
/// error, not an unchanged file, and is never read into memory.
pub(crate) const MAX_CONFIG_CHECK_BYTES: u64 = 4 * 1024 * 1024;

/// Where a section's running configuration came from. Inline sections use
/// `prefixd.yaml`; standalone sections use their own file. No source is the
/// test-only or pre-first-save state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigSourceKind {
    Inline,
    Standalone,
    #[cfg(any(test, feature = "test-utils"))]
    None,
}

impl ConfigSourceKind {
    fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Inline => b"inline",
            Self::Standalone => b"standalone",
            #[cfg(any(test, feature = "test-utils"))]
            Self::None => b"none",
        }
    }
}

/// Process-local key for opaque config revisions. It is created at startup and
/// never logged or serialized; a restart changes every revision.
pub(crate) struct ConfigRevisionKey([u8; 32]);

impl ConfigRevisionKey {
    pub(crate) fn random() -> Result<Self> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key)
            .map_err(|error| anyhow::anyhow!("could not create config revision key: {error}"))?;
        Ok(Self(key))
    }

    pub(crate) fn revision(&self, section: &str, source: ConfigSourceKind, bytes: &[u8]) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.0).expect("HMAC-SHA256 accepts a 32-byte key");
        feed(&mut mac, section.as_bytes());
        feed(&mut mac, source.as_bytes());
        feed(&mut mac, bytes);
        hex::encode(mac.finalize().into_bytes())
    }
}

fn feed(mac: &mut HmacSha256, value: &[u8]) {
    mac.update(&(value.len() as u64).to_be_bytes());
    mac.update(value);
}

impl fmt::Debug for ConfigRevisionKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConfigRevisionKey(redacted)")
    }
}

/// Why the disk source could not be checked. Messages never contain file
/// content or file paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigReadFailure {
    Missing,
    Unreadable,
    TooLarge,
}

impl fmt::Display for ConfigReadFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
            Self::TooLarge => "too large",
        })
    }
}

/// Open a path for reading without blocking on a FIFO or device and refuse
/// anything that is not a regular file. A dangling symlink is a read error,
/// not absence.
pub(crate) fn open_config_file(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(path)?
    };
    #[cfg(not(unix))]
    let file = File::open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Read a config file for the revision check. Absence is reported as
/// `Missing`; a non-UTF-8 or changed file still yields exact bytes here.
pub(crate) fn read_config_bytes(path: &Path) -> std::result::Result<Vec<u8>, ConfigReadFailure> {
    read_optional_config_bytes(path)?.ok_or(ConfigReadFailure::Missing)
}

/// Read a config file when present, with a bounded allocation. A dangling
/// symlink is unreadable, matching the config loader's absence rule.
pub(crate) fn read_optional_config_bytes(
    path: &Path,
) -> std::result::Result<Option<Vec<u8>>, ConfigReadFailure> {
    let file = match open_config_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return match std::fs::symlink_metadata(path) {
                Ok(_) => Err(ConfigReadFailure::Unreadable),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(ConfigReadFailure::Unreadable),
            };
        }
        Err(_) => return Err(ConfigReadFailure::Unreadable),
    };
    let metadata = file.metadata().map_err(|_| ConfigReadFailure::Unreadable)?;
    if metadata.len() > MAX_CONFIG_CHECK_BYTES {
        return Err(ConfigReadFailure::TooLarge);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    let mut limited = file.take(MAX_CONFIG_CHECK_BYTES + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|_| ConfigReadFailure::Unreadable)?;
    if bytes.len() as u64 > MAX_CONFIG_CHECK_BYTES {
        return Err(ConfigReadFailure::TooLarge);
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn revision_is_keyed_and_not_a_plain_hash() {
        let first = ConfigRevisionKey::random().unwrap();
        let second = ConfigRevisionKey::random().unwrap();
        let bytes = b"destinations:\n  - type: generic\n    secret: hunter2-seed\n";
        let revision = first.revision("alerting", ConfigSourceKind::Standalone, bytes);
        assert_eq!(
            revision,
            first.revision("alerting", ConfigSourceKind::Standalone, bytes)
        );
        assert_ne!(
            revision,
            second.revision("alerting", ConfigSourceKind::Standalone, bytes)
        );
        assert_eq!(revision.len(), 64);
        assert!(revision.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(revision, hex::encode(Sha256::digest(bytes)));
    }

    #[test]
    fn revision_inputs_separate_sections_and_source_kinds() {
        let key = ConfigRevisionKey::random().unwrap();
        let bytes = b"destinations: []\nevents: []\n";
        let inline_alerting = key.revision("alerting", ConfigSourceKind::Inline, bytes);
        let standalone_alerting = key.revision("alerting", ConfigSourceKind::Standalone, bytes);
        let inline_correlation = key.revision("correlation", ConfigSourceKind::Inline, bytes);

        assert_ne!(inline_alerting, standalone_alerting);
        assert_ne!(inline_correlation, standalone_alerting);
        assert_ne!(inline_alerting, inline_correlation);
    }

    #[test]
    fn config_read_separates_missing_unreadable_and_too_large() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.yaml");
        assert_eq!(read_config_bytes(&missing), Err(ConfigReadFailure::Missing));
        assert_eq!(read_optional_config_bytes(&missing), Ok(None));

        let unreadable = directory.path().join("directory.yaml");
        std::fs::create_dir(&unreadable).unwrap();
        assert_eq!(
            read_config_bytes(&unreadable),
            Err(ConfigReadFailure::Unreadable)
        );

        let large = directory.path().join("large.yaml");
        let file = std::fs::File::create(&large).unwrap();
        file.set_len(MAX_CONFIG_CHECK_BYTES + 1).unwrap();
        assert_eq!(read_config_bytes(&large), Err(ConfigReadFailure::TooLarge));

        let valid = directory.path().join("valid.yaml");
        std::fs::write(&valid, b"bytes that need not be utf8 \xff").unwrap();
        assert_eq!(
            read_config_bytes(&valid).unwrap(),
            b"bytes that need not be utf8 \xff"
        );
    }

    #[cfg(unix)]
    #[test]
    fn config_read_refuses_a_fifo_without_blocking() {
        use std::os::unix::fs::OpenOptionsExt;

        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("fifo.yaml");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(status.success());
        // A blocking open would hang here; the nonblocking open returns at once.
        assert_eq!(read_config_bytes(&fifo), Err(ConfigReadFailure::Unreadable));
        assert_eq!(
            read_optional_config_bytes(&fifo),
            Err(ConfigReadFailure::Unreadable)
        );

        let regular = directory.path().join("regular.yaml");
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&regular)
            .unwrap();
        use std::io::Write;
        file.write_all(b"ok").unwrap();
        assert_eq!(read_config_bytes(&regular).unwrap(), b"ok");
    }
}
