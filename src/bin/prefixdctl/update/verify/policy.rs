//! Strict `prefixd.release-manifest/v1` parsing and semantic validation for
//! stable release targets. Mirrors scripts/release-manifest.py.
use super::super::version;
use serde::Deserialize;
use std::collections::BTreeSet;

const SCHEMA: &str = "prefixd.release-manifest/v1";
const REPOSITORY: &str = "lance0/prefixd";
const OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
const WORKFLOW: &str = ".github/workflows/release.yml";
const CONTROLLER_REPOSITORY: &str = "ghcr.io/lance0/prefixd";
const DASHBOARD_REPOSITORY: &str = "ghcr.io/lance0/prefixd-dashboard";
const PLATFORMS: [&str; 2] = ["linux/amd64", "linux/arm64"];
const BAD_DOCUMENT: &str = "release manifest is not a strict prefixd.release-manifest/v1 document";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Images {
    pub(super) controller: Image,
    pub(super) dashboard: Image,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Image {
    pub(super) repository: String,
    pub(super) index_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Upgrade {
    pub(super) from: String,
    pub(super) guide: String,
    pub(super) migration: Migration,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Migration {
    pub(super) kind: String,
    pub(super) schema_before: u32,
    pub(super) schema_after: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    schema: String,
    pub(super) release: RawRelease,
    signing: RawSigning,
    pub(super) images: Images,
    pub(super) platforms: Vec<String>,
    artifacts: RawArtifacts,
    pub(super) speaker: RawSpeaker,
    pub(super) upgrades: Vec<Upgrade>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawRelease {
    repository: String,
    version: String,
    pub(super) tag: String,
    pub(super) commit: String,
    channel: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSigning {
    kind: String,
    issuer: String,
    repository: String,
    workflow: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArtifacts {
    #[serde(rename = "prefixd-linux-amd64.tar.gz")]
    linux_amd64: String,
    #[serde(rename = "prefixd-linux-arm64.tar.gz")]
    linux_arm64: String,
    #[serde(rename = "prefixd-sbom.cdx.json")]
    sbom: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSpeaker {
    pub(super) rustbgpd: RawRustbgpd,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawRustbgpd {
    pub(super) minimum_version: String,
    qualified_versions: Vec<String>,
}

/// Parse and fully validate a manifest for the requested stable tag `vX.Y.Z`.
pub(super) fn parse(bytes: &[u8], tag: &str) -> Result<Manifest, &'static str> {
    let Some(version_text) = tag.strip_prefix('v') else {
        return Err("expected final release tag vX.Y.Z");
    };
    if version(version_text).is_none() {
        return Err("expected final release tag vX.Y.Z");
    }
    let raw: Manifest = serde_json::from_slice(bytes).map_err(|_| BAD_DOCUMENT)?;
    validate(&raw, tag, version_text)?;
    Ok(raw)
}

fn validate(raw: &Manifest, tag: &str, version_text: &str) -> Result<(), &'static str> {
    if raw.schema != SCHEMA {
        return Err("unsupported release manifest schema");
    }
    let release = &raw.release;
    if release.repository != REPOSITORY {
        return Err("manifest release repository must be lance0/prefixd");
    }
    if release.version != version_text || release.tag != tag {
        return Err("manifest release version and tag must match the requested tag");
    }
    if release.channel != "stable" {
        return Err("manifest release channel must be stable");
    }
    if !valid_commit(&release.commit) {
        return Err("manifest release commit must be a 40-character lowercase Git commit");
    }

    let signing = &raw.signing;
    if signing.kind != "sigstore-keyless" {
        return Err("manifest signing kind must be sigstore-keyless");
    }
    if signing.issuer != OIDC_ISSUER {
        return Err("manifest signing issuer must be the GitHub OIDC issuer");
    }
    if signing.repository != release.repository {
        return Err("manifest signing repository must equal manifest.release.repository");
    }
    if signing.workflow != WORKFLOW {
        return Err("manifest signing workflow must be .github/workflows/release.yml");
    }

    validate_images(&raw.images)?;
    validate_platforms(&raw.platforms)?;
    for digest in [
        &raw.artifacts.linux_amd64,
        &raw.artifacts.linux_arm64,
        &raw.artifacts.sbom,
    ] {
        if !valid_digest(digest) {
            return Err("manifest artifact digest must be sha256:<64 lowercase hex>");
        }
    }
    validate_speaker(&raw.speaker)?;
    validate_upgrades(&raw.upgrades, version_text, tag)?;
    Ok(())
}

fn validate_images(images: &Images) -> Result<(), &'static str> {
    for (image, expected) in [
        (&images.controller, CONTROLLER_REPOSITORY),
        (&images.dashboard, DASHBOARD_REPOSITORY),
    ] {
        if image.repository != expected {
            return Err("manifest image repository does not match the published repository");
        }
        if !valid_digest(&image.index_digest) {
            return Err("manifest image index_digest must be sha256:<64 lowercase hex>");
        }
    }
    Ok(())
}

fn validate_platforms(platforms: &[String]) -> Result<(), &'static str> {
    if platforms.len() != PLATFORMS.len()
        || !PLATFORMS.iter().all(|p| platforms.iter().any(|s| s == p))
    {
        return Err("manifest platforms must be exactly linux/amd64 and linux/arm64");
    }
    Ok(())
}

fn validate_speaker(speaker: &RawSpeaker) -> Result<(), &'static str> {
    let rustbgpd = &speaker.rustbgpd;
    if rustbgpd.qualified_versions.first() != Some(&rustbgpd.minimum_version) {
        return Err("qualified versions must start with the speaker minimum");
    }
    let mut previous = None;
    for item in &rustbgpd.qualified_versions {
        let parsed = version(item).ok_or("invalid qualified speaker version")?;
        if previous.is_some_and(|prev| prev >= parsed) {
            return Err("qualified speaker versions must increase");
        }
        previous = Some(parsed);
    }
    Ok(())
}

fn validate_upgrades(
    upgrades: &[Upgrade],
    version_text: &str,
    tag: &str,
) -> Result<(), &'static str> {
    let target = version(version_text).ok_or("manifest release version must be X.Y.Z")?;
    let mut seen = BTreeSet::new();
    let mut target_schema = None;
    for upgrade in upgrades {
        let source = version(&upgrade.from)
            .ok_or("manifest upgrade from must be a unique version below the target")?;
        if !seen.insert(upgrade.from.as_str()) || source >= target {
            return Err("manifest upgrade from must be a unique version below the target");
        }
        let anchor = format!("v{}--{version_text}", upgrade.from).replace('.', "");
        let expected =
            format!("https://github.com/{REPOSITORY}/blob/{tag}/docs/how-to/upgrading.md#{anchor}");
        if upgrade.guide != expected {
            return Err(
                "manifest upgrade guide must be pinned to the repository, tag and version-pair heading",
            );
        }
        let migration = &upgrade.migration;
        if migration.schema_before == 0 || migration.schema_after == 0 {
            return Err("manifest upgrade schema versions must be positive integers");
        }
        match migration.kind.as_str() {
            "none" => {
                if migration.schema_before != migration.schema_after {
                    return Err("manifest upgrade says none but changes the schema");
                }
            }
            "one_way" => {
                if migration.schema_before >= migration.schema_after {
                    return Err("manifest upgrade says one_way but does not advance the schema");
                }
            }
            _ => return Err("manifest upgrade migration kind must be none or one_way"),
        }
        if target_schema.is_some_and(|schema| schema != migration.schema_after) {
            return Err("manifest upgrade migrations must agree on the target schema");
        }
        target_schema = Some(migration.schema_after);
    }
    Ok(())
}

fn valid_commit(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn valid_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const FIXTURE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/update/prefixd-release-manifest.json"
    ));
    const TAG: &str = "v0.30.0";

    fn fixture() -> Value {
        serde_json::from_slice(FIXTURE).unwrap()
    }

    fn parse_value(value: &Value) -> Result<Manifest, &'static str> {
        parse(&serde_json::to_vec(value).unwrap(), TAG)
    }

    fn mutate(mutate: impl FnOnce(&mut Value)) -> Result<Manifest, &'static str> {
        let mut value = fixture();
        mutate(&mut value);
        parse_value(&value)
    }

    #[test]
    fn parses_the_published_shape() {
        let manifest = parse(FIXTURE, TAG).unwrap();
        assert_eq!(
            manifest.release.commit,
            "4c9faffd280bb9bd5f45cedaa32a7d75e5a45a40"
        );
        assert_eq!(
            manifest.platforms,
            vec![String::from("linux/amd64"), String::from("linux/arm64")]
        );
        assert_eq!(manifest.speaker.rustbgpd.minimum_version, "0.88.0");
        assert_eq!(manifest.images.controller.repository, CONTROLLER_REPOSITORY);
        assert_eq!(manifest.images.dashboard.repository, DASHBOARD_REPOSITORY);
        assert_eq!(
            manifest.images.controller.index_digest,
            "sha256:6bd9cf41ba89910905b4c9284b006c497b821628ad6519585878a6c0d563343d"
        );
        assert_eq!(
            manifest.images.dashboard.index_digest,
            "sha256:a47f1a2d044d5763bc1fd7fba72834b0d378f043c53ff5ef9300d63f4409d56f"
        );
        assert_eq!(manifest.upgrades.len(), 1);
        let upgrade = &manifest.upgrades[0];
        assert_eq!(upgrade.from, "0.29.1");
        assert_eq!(
            upgrade.guide,
            "https://github.com/lance0/prefixd/blob/v0.30.0/docs/how-to/upgrading.md#v0291--0300"
        );
        assert_eq!(upgrade.migration.kind, "one_way");
        assert_eq!(upgrade.migration.schema_before, 27);
        assert_eq!(upgrade.migration.schema_after, 28);
    }

    #[test]
    fn refuses_non_object_non_json_trailing_and_unknown_or_missing_fields() {
        assert!(parse(b"[]", TAG).is_err());
        assert!(parse(b"{", TAG).is_err());
        let mut trailing = FIXTURE.to_vec();
        trailing.extend_from_slice(b"{}");
        assert!(parse(&trailing, TAG).is_err());
        for field in [
            "schema",
            "release",
            "signing",
            "images",
            "platforms",
            "artifacts",
            "speaker",
            "upgrades",
        ] {
            assert!(
                mutate(|value| {
                    value.as_object_mut().unwrap().remove(field);
                })
                .is_err(),
                "missing {field}"
            );
        }
        assert!(mutate(|value| value["unexpected"] = json!(true)).is_err());
        assert!(mutate(|value| value["release"]["unexpected"] = json!(true)).is_err());
        assert!(mutate(|value| value["images"]["controller"]["tag"] = json!("x")).is_err());
        assert!(mutate(|value| value["upgrades"][0]["migration"]["extra"] = json!(1)).is_err());
        assert!(mutate(|value| value["speaker"]["rustbgpd"]["extra"] = json!(1)).is_err());
    }

    #[test]
    fn refuses_duplicate_fields() {
        let text = std::str::from_utf8(FIXTURE).unwrap();
        let schema = "\"schema\": \"prefixd.release-manifest/v1\",";
        let duplicate = format!("{schema} {schema}");
        let top = text.replacen(schema, &duplicate, 1);
        assert_ne!(top, text);
        assert!(parse(top.as_bytes(), TAG).is_err());

        let commit = "\"commit\": \"4c9faffd280bb9bd5f45cedaa32a7d75e5a45a40\"";
        let duplicate = format!("{commit}, {commit}");
        let nested = text.replacen(commit, &duplicate, 1);
        assert_ne!(nested, text);
        assert!(parse(nested.as_bytes(), TAG).is_err());
    }

    #[test]
    fn refuses_requested_tag_and_release_identity_tampering() {
        assert!(parse(FIXTURE, "v0.30.1").is_err());
        assert!(parse(FIXTURE, "0.30.0").is_err());
        assert!(parse(FIXTURE, "v0.30.0-rc.1").is_err());
        assert!(parse(FIXTURE, "v0.29.1").is_err());
        assert!(mutate(|value| value["schema"] = json!("prefixd.release-manifest/v2")).is_err());
        assert!(mutate(|value| value["release"]["repository"] = json!("other/prefixd")).is_err());
        assert!(mutate(|value| value["release"]["repository"] = json!("lance0")).is_err());
        assert!(mutate(|value| value["release"]["version"] = json!("0.30.1")).is_err());
        assert!(mutate(|value| value["release"]["version"] = json!("0.30")).is_err());
        assert!(mutate(|value| value["release"]["tag"] = json!("v0.30.1")).is_err());
        assert!(mutate(|value| value["release"]["channel"] = json!("prerelease")).is_err());
        assert!(mutate(|value| value["release"]["commit"] = json!("A".repeat(40))).is_err());
        assert!(mutate(|value| value["release"]["commit"] = json!("a".repeat(39))).is_err());
    }

    #[test]
    fn refuses_signer_workflow_tampering() {
        assert!(mutate(|value| value["signing"]["kind"] = json!("key")).is_err());
        assert!(
            mutate(|value| value["signing"]["issuer"] = json!("https://accounts.example.test"))
                .is_err()
        );
        assert!(mutate(|value| value["signing"]["repository"] = json!("other/prefixd")).is_err());
        assert!(
            mutate(|value| value["signing"]["workflow"] = json!(".github/workflows/other.yml"))
                .is_err()
        );
    }

    #[test]
    fn refuses_image_platform_and_artifact_tampering() {
        assert!(
            mutate(
                |value| value["images"]["controller"]["repository"] = json!(DASHBOARD_REPOSITORY)
            )
            .is_err()
        );
        assert!(
            mutate(|value| value["images"]["dashboard"]["index_digest"] =
                json!(format!("sha256:{}", "A".repeat(64))))
            .is_err()
        );
        assert!(
            mutate(|value| value["images"]["dashboard"]["index_digest"] = json!("sha256:1234"))
                .is_err()
        );
        for platforms in [
            json!([]),
            json!(["linux/amd64"]),
            json!(["linux/amd64", "linux/arm64", "linux/riscv64"]),
            json!(["linux/amd64", "linux/amd64"]),
            json!(["linux/amd64", "windows/amd64"]),
        ] {
            assert!(mutate(|value| value["platforms"] = platforms.clone()).is_err());
        }
        let reordered = mutate(|value| value["platforms"].as_array_mut().unwrap().swap(0, 1));
        assert!(reordered.is_ok());
        assert!(
            mutate(|value| {
                value["artifacts"]
                    .as_object_mut()
                    .unwrap()
                    .remove("prefixd-sbom.cdx.json");
            })
            .is_err()
        );
        assert!(
            mutate(|value| value["artifacts"]["prefixd-linux-amd64.tar.gz"] = json!("sha256:abc"))
                .is_err()
        );
        assert!(
            mutate(|value| value["artifacts"]["prefixd-extra.tar.gz"] =
                json!(format!("sha256:{}", "1".repeat(64))))
            .is_err()
        );
    }

    #[test]
    fn refuses_speaker_minimum_and_qualified_version_tampering() {
        assert!(
            mutate(|value| value["speaker"]["rustbgpd"]["minimum_version"] = json!("0.88"))
                .is_err()
        );
        for qualified in [
            json!([]),
            json!(["0.88.0", "0.88.0"]),
            json!(["0.89.0", "0.88.0"]),
            json!(["0.89.0"]),
            json!(["0.87.0", "0.88.0"]),
            json!(["0.88"]),
        ] {
            assert!(
                mutate(
                    |value| value["speaker"]["rustbgpd"]["qualified_versions"] = qualified.clone()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn refuses_upgrade_policy_tampering() {
        assert!(mutate(|value| value["upgrades"][0]["from"] = json!("0.30.0")).is_err());
        assert!(mutate(|value| value["upgrades"][0]["from"] = json!("0.31.0")).is_err());
        assert!(mutate(|value| value["upgrades"][0]["from"] = json!("0.29")).is_err());
        assert!(
            mutate(|value| {
                let duplicate = value["upgrades"][0].clone();
                value["upgrades"].as_array_mut().unwrap().push(duplicate);
            })
            .is_err()
        );
        assert!(
            mutate(|value| value["upgrades"][0]["guide"] = json!(
                "https://github.com/lance0/prefixd/blob/main/docs/how-to/upgrading.md#v0291--0300"
            ))
            .is_err()
        );
        assert!(
            mutate(|value| value["upgrades"][0]["guide"] =
                json!("https://github.com/lance0/prefixd/blob/v0.30.0/docs/how-to/upgrading.md#x"))
            .is_err()
        );
        assert!(
            mutate(|value| value["upgrades"][0]["migration"]["kind"] = json!("rollback")).is_err()
        );
        assert!(
            mutate(|value| value["upgrades"][0]["migration"]["schema_before"] = json!(28)).is_err()
        );
        assert!(
            mutate(|value| {
                value["upgrades"][0]["migration"]["kind"] = json!("none");
                value["upgrades"][0]["migration"]["schema_after"] = json!(29);
            })
            .is_err()
        );
        assert!(
            mutate(|value| value["upgrades"][0]["migration"]["schema_before"] = json!(0)).is_err()
        );
        assert!(
            mutate(|value| value["upgrades"][0]["migration"]["schema_after"] = json!(0)).is_err()
        );
        assert!(
            mutate(|value| {
                value["upgrades"][0]["migration"]
                    .as_object_mut()
                    .unwrap()
                    .remove("schema_after");
            })
            .is_err()
        );
        assert!(
            mutate(|value| {
                value["upgrades"].as_array_mut().unwrap().push(json!({
                    "from": "0.29.0",
                    "guide": "https://github.com/lance0/prefixd/blob/v0.30.0/docs/how-to/upgrading.md#v0290--0300",
                    "migration": {"kind": "one_way", "schema_before": 26, "schema_after": 29}
                }));
            })
            .is_err()
        );
    }
}
