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

    pub(crate) fn revision(&self, bytes: &[u8]) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.0).expect("HMAC-SHA256 accepts a 32-byte key");
        mac.update(bytes);
        hex::encode(mac.finalize().into_bytes())
    }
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
    let file = match File::open(path) {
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
        let revision = first.revision(bytes);
        assert_eq!(revision, first.revision(bytes));
        assert_ne!(revision, second.revision(bytes));
        assert_eq!(revision.len(), 64);
        assert!(revision.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(revision, hex::encode(Sha256::digest(bytes)));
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
}
