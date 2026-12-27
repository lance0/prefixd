//! Shared admission for preview and apply. Only fixed diagnostics are printable.
use super::{
    Args, Failure, OutputFormat, REPO, Report, authenticate, compose, configuration, database, hop,
    host, images, policy::Manifest, signature, version,
};
use serde::{Deserialize, Serialize};
use std::process::ExitCode;

const POLICY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/release/upgrades.json"
));
const BUILD: &str =
    "This binary does not match the target release; use the target release's prefixdctl.";
const MANUAL: &str =
    "No image-only upgrade is qualified for this source; follow the manual upgrade guide.";
const SCHEMA: &str = "The database schema differs from the controller or signed upgrade path; check migrations before upgrading.";
const EFFECTS: &str = "For the configuration check, the preview downloads the signed target controller image if missing and leaves it in Docker's cache. The upgrade would back up the database, stop the controller, copy and migrate the database, then replace the controller and dashboard images without restarting the speaker. New attacks get no rule during the stop. No rehearsal or upgrade ran.";

#[derive(Deserialize, Serialize, Debug)]
struct Point {
    when: String,
    text: String,
    guide: String,
}
#[derive(Deserialize)]
struct PathPolicy {
    guide: String,
    compose: String,
    points: Vec<Point>,
    not_shown: std::collections::BTreeMap<String, String>,
}
fn path_policy(target: &str, from: &str) -> Option<PathPolicy> {
    let mut data: serde_json::Value = serde_json::from_str(POLICY).ok()?;
    let path = data["releases"][target]["upgrades"]
        .as_array_mut()?
        .iter_mut()
        .find(|p| p["from"] == from)?;
    serde_json::from_value(path.take()).ok()
}

#[derive(Default, Debug, Serialize)]
pub(super) struct Plan {
    status: &'static str,
    pub(super) from: Option<String>,
    target: String,
    target_verified: bool,
    source_verified: bool,
    pub(super) images_verified: bool,
    pub(super) old_config_valid: Option<bool>,
    pub(super) new_config_valid: Option<bool>,
    pub(super) schema: Option<u32>,
    pub(super) schema_after: Option<u32>,
    pub(super) postgres_major: Option<u64>,
    pub(super) database_bytes: Option<u64>,
    pub(super) volume_free_bytes: Option<u64>,
    pub(super) backup_free_bytes: Option<u64>,
    pub(super) leased: Option<u64>,
    pub(super) unleased: Option<u64>,
    pub(super) lease_seconds: Option<u64>,
    pub(super) remaining_seconds: Option<u64>,
    hold_limit_seconds: Option<u64>,
    pub(super) config_digest: Option<String>,
    pub(super) running_schema: Option<u32>,
    #[serde(skip)]
    pub(super) running_pop: Option<String>,
    pub(super) speaker_version: Option<[u32; 3]>,
    #[serde(skip)]
    pub(super) target_id: Option<uuid::Uuid>,
    /// The registered speaker's backend, endpoint and namespace.
    #[serde(skip)]
    pub(super) bound_speaker: Option<[String; 3]>,
    #[serde(skip)]
    pub(super) database_owner: Option<String>,
    #[serde(skip)]
    pub(super) running_owner: Option<String>,
    #[serde(skip)]
    pub(super) lease_state: Option<String>,
    pub(super) has_leased_intent: Option<bool>,
    pub(super) renewal_overdue: Option<bool>,
    guide: Option<String>,
    points: Vec<Point>,
    effects: &'static str,
    pub(super) refusals: Vec<&'static str>,
    pub(super) unverified: Vec<&'static str>,
    errors: Vec<&'static str>,
}

impl Plan {
    pub(super) fn refuse(&mut self, reason: &'static str) {
        if !self.refusals.contains(&reason) {
            self.refusals.push(reason);
        }
    }
    pub(super) fn unknown(&mut self, reason: &'static str) {
        if !self.unverified.contains(&reason) {
            self.unverified.push(reason);
        }
    }
    pub(super) fn outcome(&self) -> (u8, &'static str) {
        if !self.errors.is_empty() {
            (1, "error")
        } else if !self.refusals.is_empty() {
            (7, "refused")
        } else if !self.unverified.is_empty()
            || !self.source_verified
            || !self.target_verified
            || !self.images_verified
            || self.schema_after.is_none()
            || self.old_config_valid != Some(true)
            || self.new_config_valid != Some(true)
        {
            (8, "not verified")
        } else {
            (0, "ready for rehearsal")
        }
    }
    pub(super) fn points(&self, when: &str) -> impl Iterator<Item = (&str, &str)> {
        self.points
            .iter()
            .filter(move |p| p.when == when)
            .map(|p| (p.text.as_str(), p.guide.as_str()))
    }
    pub(super) fn print(mut self, format: OutputFormat, verbose: bool) -> ExitCode {
        let (code, status) = self.outcome();
        if code == 8 && self.unverified.is_empty() {
            self.unknown("Deployment evidence is incomplete; check both releases and the running Compose project.");
        }
        self.status = status;
        if matches!(format, OutputFormat::Json) {
            println!(
                "{}",
                serde_json::to_string(&self).expect("serializable plan")
            );
        } else {
            if !self.target.is_empty() {
                println!(
                    "Upgrade prefixd {} to {} (preview): {status}",
                    self.from.as_deref().unwrap_or("unknown"),
                    self.target
                );
                println!(
                    "Release signature and tag: {}",
                    if self.target_verified {
                        "verified"
                    } else {
                        "not verified"
                    }
                );
                if self.images_verified {
                    println!(
                        "Controller and dashboard: signed source images match; image settings compatible"
                    );
                }
                if self.old_config_valid == Some(true) && self.new_config_valid == Some(true) {
                    println!("Configuration: accepted by the running and target controllers");
                }
                if let (Some(old), Some(new)) = (self.schema, self.schema_after) {
                    println!("Database schema: {old} to {new}");
                }
                if let (Some(leased), Some(unleased)) = (self.leased, self.unleased) {
                    println!("Active rules: {leased} with a lease, {unleased} without");
                }
                if let Some(size) = self.database_bytes {
                    println!(
                        "Backup: allow {size} bytes each for the dump and rehearsal WAL (estimates)"
                    );
                }
                if verbose {
                    for (name, value) in [
                        ("PostgreSQL major", self.postgres_major),
                        ("Database bytes", self.database_bytes),
                        ("Volume free bytes", self.volume_free_bytes),
                        ("Backup free bytes", self.backup_free_bytes),
                        ("Lease seconds remaining", self.remaining_seconds),
                    ] {
                        if let Some(n) = value {
                            println!("{name}: {n}");
                        }
                    }
                }
                println!("{}", self.effects);
                if let Some(seconds) = self.hold_limit_seconds {
                    println!(
                        "Leased rules could outlive their expiry by up to {seconds} seconds from the start of the stop; withdrawals are unavailable during the stop."
                    );
                }
                if let Some(link) = self.guide {
                    println!("Guide: {link}");
                }
                for point in self.points {
                    println!("{}: {} {}", point.when, point.text, point.guide);
                }
            }
            for (label, items) in [
                ("Refused", self.refusals),
                ("Not verified", self.unverified),
                ("Error", self.errors),
            ] {
                for reason in items {
                    println!("{label}: {reason}");
                }
            }
        }
        ExitCode::from(code)
    }
    fn policy(&mut self, from: &str) {
        let link = |path: &str| format!("https://github.com/{REPO}/blob/v{}/{path}", self.target);
        self.guide = Some(link("docs/how-to/upgrading.md"));
        let Some(path) = path_policy(&self.target, from) else {
            self.refuse(MANUAL);
            return;
        };
        self.guide = Some(link(&path.guide));
        self.points = path
            .points
            .into_iter()
            .map(|mut p| {
                p.guide = link(&p.guide);
                p
            })
            .collect();
        if path.compose != "images_only" || path.not_shown.values().any(|s| s.trim().is_empty()) {
            self.refuse(MANUAL);
        }
    }
    fn signed_path(&mut self, target: &Manifest, from: &str) {
        if self.speaker_version < version(&target.speaker.rustbgpd.minimum_version)
            && self.speaker_version.is_some()
        {
            self.refuse(
                "The speaker is below the signed minimum; upgrade rustbgpd before the controller.",
            );
        }
        match hop(target, from) {
            Ok(path) => {
                self.schema_after = Some(path.migration.schema_after);
                if [self.schema, self.running_schema].into_iter().flatten()
                    .any(|n| n != path.migration.schema_before) {
                    self.refuse(SCHEMA);
                }
            }
            Err(_) => self.refuse(
                "The signed release has no direct upgrade from this version; follow the upgrade guide.",
            ),
        }
    }

    fn failure(&mut self, failure: Failure, source: bool) {
        match failure {
            Failure::Refused("release manifest or signature missing") => self.refuse(if source {
                "The source manifest or signature is missing; use the manual upgrade guide."
            } else {
                "The target manifest or signature is missing; choose a published signed release."
            }),
            Failure::Refused(_) => self.refuse(if source {
                "The source release failed authentication; check its signed manifest and tag."
            } else {
                "The target release failed authentication; check its signed manifest and tag."
            }),
            Failure::Operational(_) | Failure::Usage => self.errors.push(
                "Verification could not run; check the local verifier and temporary storage.",
            ),
            _ => self.unknown(if source {
                "The source signature or tag could not be checked; check access to the published source release."
            } else {
                "The target signature or tag could not be checked; check access to the published target release."
            }),
        }
    }
}

pub(crate) fn credential_error(format: OutputFormat) -> ExitCode {
    Plan {
        errors: vec!["Cannot read the token file; check its permissions and contents."],
        ..Default::default()
    }
    .print(format, false)
}

pub(super) fn target_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub(crate) fn lab() -> bool {
    #[cfg(all(debug_assertions, feature = "test-utils"))]
    {
        std::env::var_os("PREFIXD_UPDATE_LAB").is_some()
    }
    #[cfg(not(all(debug_assertions, feature = "test-utils")))]
    {
        false
    }
}

async fn release(args: &Args, tag: &str) -> Result<Manifest, Failure> {
    #[cfg(all(debug_assertions, feature = "test-utils"))]
    if let Some(dir) = std::env::var_os("PREFIXD_UPDATE_LAB") {
        let path = std::path::PathBuf::from(dir).join(format!("{tag}.json"));
        let bytes = std::fs::read(path).map_err(|_| Failure::Refused("missing lab manifest"))?;
        let mut manifest = super::policy::parse(&bytes, tag).map_err(Failure::Refused)?;
        if tag == args.to
            && let Ok(registry) = std::env::var("PREFIXD_UPDATE_REGISTRY")
        {
            manifest.images.controller.repository = format!("{registry}/prefixd");
            manifest.images.dashboard.repository = format!("{registry}/prefixd-dashboard");
        }
        return Ok(manifest);
    }
    authenticate(args, tag, &mut Report::new()).await
}

pub(super) struct Admission {
    pub deployment: compose::Deployment,
    pub old: [String; 2],
    pub new: [String; 2],
}

fn pins(m: &Manifest) -> [String; 2] {
    [&m.images.controller, &m.images.dashboard]
        .map(|i| format!("{}@{}", i.repository, i.index_digest))
}

pub(super) fn points(from: &str) -> Plan {
    let mut plan = Plan {
        target: target_version().to_owned(),
        ..Default::default()
    };
    plan.policy(from);
    plan
}

pub(crate) async fn run(
    target: String,
    verbose: bool,
    format: OutputFormat,
    client: Option<crate::Client>,
) -> ExitCode {
    assess(target, client.as_ref())
        .await
        .0
        .print(format, verbose)
}

pub(super) async fn assess(
    target: String,
    client: Option<&crate::Client>,
) -> (Plan, Option<Admission>) {
    let mut plan = Plan::default();
    if version(&target).is_none() {
        plan.errors
            .push("Invalid target; supply a stable version as X.Y.Z.");
        return (plan, None);
    }
    plan.target = target;
    plan.effects = EFFECTS;
    let Some(client) = client else {
        plan.errors
            .push("Cannot initialize the controller client; check the API address.");
        return (plan, None);
    };
    host::preview(client, &mut plan).await;
    let from = plan.from.clone();
    let tag = format!("v{}", plan.target);
    if plan.target != target_version()
        || (!lab()
            && (option_env!("PREFIXD_BUILD_REF") != Some(tag.as_str())
                || option_env!("PREFIXD_BUILD_DIRTY") != Some("false")))
    {
        plan.refuse(BUILD);
    }
    let mut deployment = None;
    if let Some(from) = from.as_deref() {
        if version(from) >= version(&plan.target) {
            plan.refuse("The target is not newer; choose a later stable release.");
        }
        plan.policy(from);
    }
    match compose::platform().await {
        Ok(platform) => {
            deployment =
                compose::preview(from.as_deref().unwrap_or_default(), platform, &mut plan).await
        }
        Err("unsupported Docker platform") => {
            plan.refuse("The Docker platform is unsupported; use Linux amd64 or arm64.")
        }
        Err(_) => plan.unknown("Docker is unavailable; check access to the local daemon."),
    }
    if let Some(d) = &deployment {
        database::inspect(d, &mut plan).await;
        if plan.schema.is_some()
            && plan.running_schema.is_some()
            && plan.schema != plan.running_schema
        {
            plan.refuse(SCHEMA);
        }
        configuration::inspect(d, &mut plan).await;
        if plan.leased.is_some_and(|n| n > 0) {
            plan.hold_limit_seconds = plan.lease_seconds.map(|n| 240 + n);
        }
    }
    let args = Args {
        to: tag,
        from_version: from.clone().unwrap_or_default(),
        bundle_dir: None,
        trusted_root: None,
        tags: None,
        trust: Default::default(),
    };
    if !lab()
        && let Err(error) = args.trust.get_or_try_init(signature::initialize).await
    {
        match error {
            Failure::Incomplete(reason) => plan.unknown(reason),
            _ => plan.failure(error, false),
        }
        return (plan, None);
    }
    let target = release(&args, &args.to).await;
    let mut admission = None;
    if let Ok(target) = &target {
        plan.target_verified = true;
        if !lab() && option_env!("PREFIXD_BUILD_SHA") != Some(target.release.commit.as_str()) {
            plan.refuse(BUILD);
        }
        if let Some(from) = from.as_deref() {
            plan.signed_path(target, from);
        }
        if let Some(d) = &deployment {
            configuration::new_check(d, &target.images.controller, &mut plan).await;
        }
    }
    if let Some(from) = from {
        match release(&args, &format!("v{from}")).await {
            Ok(source) => {
                plan.source_verified = true;
                if let (Some(d), Ok(target)) = (deployment, &target) {
                    images::preview(&d, &source, target, &mut plan).await;
                    if plan.outcome().0 == 0 {
                        admission = Some(Admission {
                            deployment: d,
                            old: pins(&source),
                            new: pins(target),
                        });
                    }
                }
            }
            Err(error) => plan.failure(error, true),
        }
    }
    if let Err(error) = target {
        plan.failure(error, false);
    }
    (plan, admission)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn router_upgrade_keeps_the_controller_running_until_confirmation() {
        let mut plan = Plan {
            target: "0.33.0".into(),
            ..Default::default()
        };
        plan.policy("0.32.0");
        assert!(plan.refusals.is_empty());
        let before = plan
            .points("before")
            .map(|(text, _)| text.to_lowercase())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(before.contains("router_session_down") && before.contains("detail"));
        assert!(!before.contains("stop") && !before.contains("back up"));
    }
    #[test]
    fn only_qualified_paths_print_reviewed_points() {
        let mut plan = Plan {
            target: "0.32.0".into(),
            ..Default::default()
        };
        plan.policy("0.31.1");
        assert!(plan.refusals.is_empty());
        // Policy alone cannot substitute for checking both image configurations.
        assert_eq!(plan.outcome().0, 8);
        for when in ["check", "before", "after"] {
            assert!(
                plan.points
                    .iter()
                    .any(|p| p.when == when && p.guide.contains("/v0.32.0/docs/"))
            );
        }
        let mut old = Plan {
            target: "0.31.1".into(),
            ..Default::default()
        };
        old.policy("0.31.0");
        assert_eq!(old.refusals, [MANUAL]);
    }
    #[test]
    fn signed_path_checks_live_schema_and_speaker_independently() {
        let bytes = std::fs::read("tests/fixtures/update/prefixd-release-manifest.json").unwrap();
        let target = super::super::policy::parse(&bytes, "v0.30.0").unwrap();
        let mut plan = Plan {
            speaker_version: Some([0, 87, 0]),
            running_schema: Some(27),
            schema: Some(26),
            ..Default::default()
        };
        plan.signed_path(&target, "0.29.1");
        assert!(plan.refusals.contains(&SCHEMA));
        assert!(plan.refusals.iter().any(|r| r.contains("signed minimum")));
        let mut ready = Plan {
            target_verified: true,
            source_verified: true,
            images_verified: true,
            speaker_version: Some([0, 88, 0]),
            running_schema: Some(27),
            schema: Some(27),
            old_config_valid: Some(true),
            new_config_valid: Some(true),
            ..Default::default()
        };
        ready.signed_path(&target, "0.29.1");
        assert_eq!(ready.schema_after, Some(28));
        assert_eq!(ready.outcome().0, 0);
        ready.signed_path(&target, "0.29.0");
        assert_eq!(ready.outcome().0, 7);
    }
    #[test]
    fn distinguish_missing_evidence_refusal_and_local_failure() {
        let mut plan = Plan::default();
        plan.failure(Failure::Transport, true);
        assert_eq!(plan.outcome().0, 8);
        plan.failure(Failure::Refused("private"), false);
        assert_eq!(plan.outcome().0, 7);
        plan.failure(Failure::Operational("private"), false);
        assert_eq!(plan.outcome().0, 1);
        plan.running_owner = Some("private".into());
        assert!(!serde_json::to_string(&plan).unwrap().contains("private"));
    }
}
