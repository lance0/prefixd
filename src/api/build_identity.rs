use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

#[derive(Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum BuildChannel {
    Release,
    Main,
    Dev,
    #[default]
    Unknown,
}

/// Self-reported provenance, not evidence of a signature or permission to install.
#[derive(Debug, Default, Serialize, ToSchema)]
pub struct BuildIdentity {
    channel: BuildChannel,
    /// First twelve hex digits of the source commit, or null if unavailable.
    #[schema(required = true)]
    commit: Option<String>,
    /// Whether the source tree had local changes. Null means unknown.
    #[schema(required = true)]
    dirty: Option<bool>,
}

fn valid_commit(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// The CLI reads this from a remote controller. Each unreadable part reads as
// unknown, so a malformed build never hides the health around it, and an
// arbitrary ref is never printed.
impl<'de> Deserialize<'de> for BuildIdentity {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(d)?;
        let channel = match value.get("channel").and_then(Value::as_str) {
            Some("release") => BuildChannel::Release,
            Some("main") => BuildChannel::Main,
            Some("dev") => BuildChannel::Dev,
            _ => BuildChannel::Unknown,
        };
        let commit = value
            .get("commit")
            .and_then(Value::as_str)
            .filter(|s| valid_commit(s, 12))
            .map(str::to_owned);
        let dirty = value.get("dirty").and_then(Value::as_bool);
        Ok(Self {
            channel,
            commit,
            dirty,
        })
    }
}

impl BuildIdentity {
    pub fn current() -> Self {
        Self::from_metadata(
            option_env!("PREFIXD_BUILD_REF"),
            option_env!("PREFIXD_BUILD_SHA"),
            option_env!("PREFIXD_BUILD_DIRTY"),
        )
    }

    fn from_metadata(reference: Option<&str>, sha: Option<&str>, dirty: Option<&str>) -> Self {
        let commit = sha
            .filter(|s| valid_commit(s, 40))
            .map(|s| s[..12].to_owned());
        let dirty = dirty.and_then(|s| s.parse().ok());
        let channel = match reference {
            Some("main") => BuildChannel::Main,
            Some("dev") => BuildChannel::Dev,
            Some(concat!("v", env!("CARGO_PKG_VERSION")))
                if commit.is_some() && dirty == Some(false) =>
            {
                BuildChannel::Release
            }
            _ => BuildChannel::Unknown,
        };
        Self {
            channel,
            commit,
            dirty,
        }
    }
}

impl std::fmt::Display for BuildIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let channel = match self.channel {
            BuildChannel::Release => "release",
            BuildChannel::Main => "main",
            BuildChannel::Dev => "dev",
            BuildChannel::Unknown if self.commit.is_none() && self.dirty.is_none() => {
                return f.write_str("unknown");
            }
            BuildChannel::Unknown => "unknown",
        };
        let state = match self.dirty {
            Some(true) => "dirty",
            Some(false) => "clean",
            None => "dirty unknown",
        };
        write!(
            f,
            "{channel} {} {state}",
            self.commit.as_deref().unwrap_or("unknown")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));
    const RELEASE: &str = "0123456789abcdef0123456789abcdef01234567";
    const MAIN: &str = "fedcba9876543210fedcba9876543210fedcba98";

    #[test]
    fn same_package_version_distinguishes_release_main_and_unstamped_builds() {
        for (reference, sha, dirty, expected) in [
            (
                Some(TAG),
                Some(RELEASE),
                Some("false"),
                json!({"channel":"release", "commit":"0123456789ab", "dirty":false}),
            ),
            (
                Some("main"),
                Some(MAIN),
                Some("false"),
                json!({"channel":"main", "commit":"fedcba987654", "dirty":false}),
            ),
            (
                None,
                None,
                None,
                json!({"channel":"unknown", "commit":null, "dirty":null}),
            ),
        ] {
            let build = BuildIdentity::from_metadata(reference, sha, dirty);
            assert_eq!(serde_json::to_value(build).unwrap(), expected);
        }
    }

    #[test]
    fn a_tag_needs_a_clean_revision_and_unknown_inputs_are_not_echoed() {
        for (reference, sha, dirty) in [
            (TAG, RELEASE, "true"),
            (TAG, RELEASE, "not-known"),
            (TAG, "seeded-secret", "false"),
            ("v0.0.0", MAIN, "false"),
            ("seeded-secret", MAIN, "false"),
        ] {
            let build = BuildIdentity::from_metadata(Some(reference), Some(sha), Some(dirty));
            let json = serde_json::to_value(build).unwrap();
            assert_eq!(json["channel"], "unknown");
            assert!(!json.to_string().contains("seeded-secret"));
        }
        let local = BuildIdentity::from_metadata(Some("dev"), Some(MAIN), Some("true"));
        assert_eq!(local.to_string(), "dev fedcba987654 dirty");
    }
}
