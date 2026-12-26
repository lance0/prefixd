//! Read and compare configuration, lease owner and leased rules without writes.
use super::{
    capture,
    compose::{self, Deployment},
    plan::Plan,
    policy::Image,
    runtime::Runtime,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Duration};
use tokio::process::Command;
#[cfg(test)]
use uuid::Uuid;

const CONFIG_DIR: &str = "/etc/prefixd";
/// Required and optional files the controller loads from its config directory.
const FILES: [&str; 5] = [
    "prefixd.yaml",
    "inventory.yaml",
    "playbooks.yaml",
    "alerting.yaml",
    "correlation.yaml",
];

const CONFIG_FILES_UNREADABLE: &str = "The configuration files could not be read from the running controller; check Docker access to the controller and run the plan again.";
const OLD_CHECK_FAILED: &str = "The running controller rejects the configuration in its check; fix the configuration that prefixd --check reports and run the plan again.";
const OLD_CHECK_UNREADABLE: &str = "The running controller's configuration check could not be read; check Docker access to the controller and run the plan again.";
const NEW_CHECK_FAILED: &str = "The configuration fails the new controller's check; fix the configuration that the new prefixd --check reports and run the plan again.";
const NEW_CHECK_UNAVAILABLE: &str = "The new controller check is not verified; check Docker access, the signed controller image and the running environment, then retry.";
const TARGET_UNKNOWN: &str = "The speaker target binding could not be read from the database; check the database and run the plan again.";
const DB_OWNER_UNKNOWN: &str =
    "The database lease owner could not be read; check the database and run the plan again.";
const DB_OWNER_MISMATCH: &str = "The database lease owner does not match the configuration; restore the matching POP and speaker target before upgrading.";
const RUNNING_OWNER_MISMATCH: &str = "The running controller reports a lease owner that does not match the configuration; restart it from the matching configuration before upgrading.";
const OWNERS_DISAGREE: &str = "The running controller's lease owner does not match the database; stop the mismatched controller and run the plan again.";
const RUNNING_OWNER_UNKNOWN: &str = "The running controller did not report a lease owner while the configuration enables leases; check controller health and run the plan again.";
const UNEXPECTED_LEASE: &str = "The running controller reports a lease that the configuration does not enable; align the configuration and the running controller before upgrading.";
const LEASE_UNKNOWN: &str = "The speaker lease state is unknown while leased rules are active; restore a known lease state and run the plan again.";
const LEASE_INTENT_MISMATCH: &str = "The running controller reports no leased intent while active leased rules exist; reconcile the controller and speaker before upgrading.";
const LEASE_RANGE: &str = "To hold the rules during the upgrade, set blackhole.lease_seconds to 20 through 3360 and restart prefixd first.";
const POP_MISMATCH: &str = "The running controller's POP differs from prefixd.yaml; check the API address and restore the matching configuration.";
const SPEAKER_CHANGED: &str = "The speaker in prefixd.yaml is not the one registered in the database, and prefixd would refuse to start; restore the registered speaker before upgrading.";
const POP_UNKNOWN: &str =
    "The controller did not report its POP; check health detail before upgrading.";
const EXTRA_LEASE_INTENT: &str = "The controller reports leased intent but the database has no active leased rules; reconcile the controller and database before upgrading.";

// Docker can also exit 1 before it starts the process. Reserve 42 for a
// rejection from prefixd itself; a failed pull or launch is missing evidence.
// The time limit runs inside: killing the client does not stop a container.
const CHECK: &str = "timeout -k 3 12 /usr/local/bin/prefixd --check --config /etc/prefixd; case $? in 0) exit 0;; 1) exit 42;; *) exit 125;; esac";

pub(super) async fn inspect(deployment: &Deployment, plan: &mut Plan) {
    let id = deployment.controller_id.as_str();
    let mut cmd = compose::docker();
    cmd.args(["exec", id, "/bin/sh", "-c", CHECK]);
    let (old, files) = tokio::join!(capture(cmd), read_config_files(id));
    plan.old_config_valid = check_result(old, plan, OLD_CHECK_FAILED, OLD_CHECK_UNREADABLE);
    evaluate_lease(plan);
    let Some(files) = files else {
        return plan.unknown(CONFIG_FILES_UNREADABLE);
    };
    plan.config_digest = Some(config_digest(&files));
    // Only the POP and lease selection are needed here. Both full preflights
    // run inside the corresponding image, never in prefixdctl's environment.
    if let Some((settings, _)) = files
        .get("prefixd.yaml")
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(|text| prefixd::config::Settings::from_yaml(text).ok())
    {
        evaluate_owner(
            plan,
            &settings.pop,
            settings.injection_lease_seconds().is_some(),
        );
        evaluate_speaker(plan, &settings.bgp);
    } else {
        plan.unknown(CONFIG_FILES_UNREADABLE);
    }
}

fn check_result(
    result: Result<Vec<u8>, super::CommandError>,
    plan: &mut Plan,
    rejected: &'static str,
    unavailable: &'static str,
) -> Option<bool> {
    match result {
        Ok(_) => Some(true),
        Err(super::CommandError::Exited(42)) => {
            plan.refuse(rejected);
            Some(false)
        }
        Err(_) => {
            plan.unknown(unavailable);
            None
        }
    }
}

pub(super) fn apply_controller_env(cmd: &mut Command, variables: &[String]) -> Option<()> {
    for variable in variables {
        let (name, value) = variable.split_once('=')?;
        // The host client needs its own PATH, and the controller image has one.
        if name == "PATH" {
            continue;
        }
        // These values also reach the host Docker client. Never let a container
        // redirect the client, change its loader or select a host executable.
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || name.starts_with("DOCKER_")
            || name.starts_with("LD_")
            || name.starts_with("DYLD_")
            || matches!(
                name,
                "HOME" | "BASH_ENV" | "ENV" | "GODEBUG" | "GOTRACEBACK"
            )
        {
            return None;
        }
        cmd.env(name, value).args(["-e", name]);
    }
    Some(())
}

fn check_command(deployment: &Deployment, image: &Image) -> Option<Command> {
    // A drifted account is already a refusal. Do not run a check as root.
    if deployment.controller_user != "999:999" {
        return None;
    }
    let mut cmd = compose::docker();
    cmd.args([
        "run",
        "--rm",
        "--pull=missing",
        "--network",
        "none",
        "--read-only",
        "--log-driver=none",
        "--volumes-from",
        &format!("{}:ro", deployment.controller_id),
        "--user",
        &deployment.controller_user,
        "--entrypoint",
        "/bin/sh",
    ]);
    apply_controller_env(&mut cmd, deployment.controller_env.as_ref()?)?;
    cmd.arg(format!("{}@{}", image.repository, image.index_digest))
        .args(["-c", CHECK]);
    Some(cmd)
}

/// Only called with the controller digest from an authenticated release.
pub(super) async fn new_check(deployment: &Deployment, image: &Image, plan: &mut Plan) {
    let Some(cmd) = check_command(deployment, image) else {
        return plan.unknown(NEW_CHECK_UNAVAILABLE);
    };
    let result = super::capture_with(cmd, Duration::from_secs(300), None).await;
    plan.new_config_valid = check_result(result, plan, NEW_CHECK_FAILED, NEW_CHECK_UNAVAILABLE);
}

// Frame raw bytes, including empty files, in one exec. An incomplete read
// or a different byte count invalidates the entire snapshot.
const READ_CONFIG: &str = r#"cd "$1"; shift
for file do
    if [ -e "$file" ] || [ -L "$file" ]; then
        test -f "$file"
        wc -c < "$file"
        cat "$file"
    else
        echo -
    fi
done"#;

fn decode_files(mut bytes: &[u8]) -> Option<BTreeMap<&'static str, Vec<u8>>> {
    let mut files = BTreeMap::new();
    for name in FILES {
        let end = bytes.iter().position(|&b| b == b'\n')?;
        let header = std::str::from_utf8(&bytes[..end]).ok()?.trim();
        bytes = &bytes[end + 1..];
        if header != "-" {
            let (file, rest) = bytes.split_at_checked(header.parse().ok()?)?;
            files.insert(name, file.to_vec());
            bytes = rest;
        }
    }
    bytes.is_empty().then_some(files)
}

async fn read_config_files(id: &str) -> Option<BTreeMap<&'static str, Vec<u8>>> {
    let mut cmd = compose::docker();
    cmd.args(["exec", id, "sh", "-ec", READ_CONFIG, "sh", CONFIG_DIR])
        .args(FILES);
    decode_files(&capture(cmd).await.ok()?)
}

const CONFIG_DIGEST_UNREADABLE: &str = "The configuration files could not be read from the controller container; check Docker access and retry.";
const CONFIG_DIGEST_MISMATCH: &str =
    "The configuration files changed after the checks; restore the configuration and try again.";
const OLD_IMAGE_CHECK_FAILED: &str =
    "The old version rejects the configuration in its check; fix the configuration and try again.";
const OLD_IMAGE_CHECK_UNAVAILABLE: &str = "The old version configuration check could not be run; check the old controller image and Docker access, then retry.";
const NEW_IMAGE_CHECK_FAILED: &str =
    "The new version rejects the configuration in its check; fix the configuration and try again.";
const NEW_IMAGE_CHECK_UNAVAILABLE: &str = "The new version configuration check could not be run; check the new controller image and Docker access, then retry.";

fn valid_container_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) async fn digest_in(container_id: &str) -> Result<String, &'static str> {
    if !valid_container_id(container_id) {
        return Err(CONFIG_DIGEST_UNREADABLE);
    }
    let files = read_config_files(container_id)
        .await
        .ok_or(CONFIG_DIGEST_UNREADABLE)?;
    Ok(config_digest(&files))
}

pub(super) async fn verify_digest(container_id: &str, expected: &str) -> Result<(), &'static str> {
    if digest_in(container_id).await? == expected {
        Ok(())
    } else {
        Err(CONFIG_DIGEST_MISMATCH)
    }
}

enum ImageCheck {
    Valid,
    Rejected,
    Unavailable,
}

async fn run_image_check(runtime: &Runtime, reference: &str) -> ImageCheck {
    if runtime.controller_user != "999:999" {
        return ImageCheck::Unavailable;
    }
    let Ok(environment) = runtime.controller_env().await else {
        return ImageCheck::Unavailable;
    };
    let Ok(image) = runtime.local_image_id(reference).await else {
        return ImageCheck::Unavailable;
    };
    let Some(mounts) = runtime
        .controller_mounts
        .iter()
        .map(|mount| compose::mount_spec(mount, true))
        .collect::<Option<Vec<_>>>()
    else {
        return ImageCheck::Unavailable;
    };
    let mut cmd = compose::docker();
    cmd.args([
        "run",
        "--rm",
        "--pull=never",
        "--network",
        "none",
        "--read-only",
        "--log-driver=none",
        "--user",
        "999:999",
        "--entrypoint",
        "/bin/sh",
    ]);
    for mount in mounts {
        cmd.args(["--mount", &mount]);
    }
    if apply_controller_env(&mut cmd, &environment).is_none() {
        return ImageCheck::Unavailable;
    }
    cmd.arg(image).args(["-c", CHECK]);
    match capture(cmd).await {
        Ok(_) => ImageCheck::Valid,
        Err(super::CommandError::Exited(42)) => ImageCheck::Rejected,
        Err(_) => ImageCheck::Unavailable,
    }
}

pub(super) async fn check_old(runtime: &Runtime) -> Result<(), &'static str> {
    match run_image_check(runtime, &runtime.old[0]).await {
        ImageCheck::Valid => Ok(()),
        ImageCheck::Rejected => Err(OLD_IMAGE_CHECK_FAILED),
        ImageCheck::Unavailable => Err(OLD_IMAGE_CHECK_UNAVAILABLE),
    }
}

pub(super) async fn check_new(runtime: &Runtime) -> Result<(), &'static str> {
    match run_image_check(runtime, &runtime.new[0]).await {
        ImageCheck::Valid => Ok(()),
        ImageCheck::Rejected => Err(NEW_IMAGE_CHECK_FAILED),
        ImageCheck::Unavailable => Err(NEW_IMAGE_CHECK_UNAVAILABLE),
    }
}

fn config_digest(files: &BTreeMap<&'static str, Vec<u8>>) -> String {
    let mut hash = Sha256::new();
    hash.update(b"prefixd.update.config.v1\0");
    for (name, bytes) in files {
        hash.update((name.len() as u64).to_be_bytes());
        hash.update(name.as_bytes());
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    format!("sha256:{}", hex::encode(hash.finalize()))
}

fn evaluate_owner(plan: &mut Plan, pop: &str, lease_enabled: bool) {
    match plan.running_pop.as_deref() {
        Some(running) if running != pop => plan.refuse(POP_MISMATCH),
        None => plan.unknown(POP_UNKNOWN),
        _ => {}
    }
    if let (Some(database), Some(running)) = (
        plan.database_owner.as_deref(),
        plan.running_owner.as_deref(),
    ) && database != running
    {
        plan.refuse(OWNERS_DISAGREE);
    }
    let Some(expected) = plan
        .target_id
        .map(|id| prefixd::domain::controller_owner(pop, id))
    else {
        plan.unknown(TARGET_UNKNOWN);
        if lease_enabled && plan.running_owner.is_none() {
            plan.unknown(RUNNING_OWNER_UNKNOWN);
        }
        return;
    };
    match plan.database_owner.as_deref() {
        Some(owner) if owner == expected => {}
        Some(_) => plan.refuse(DB_OWNER_MISMATCH),
        None => plan.unknown(DB_OWNER_UNKNOWN),
    }
    match plan.running_owner.as_deref() {
        Some(owner) if owner == expected => {}
        Some(_) => plan.refuse(RUNNING_OWNER_MISMATCH),
        None if lease_enabled => plan.unknown(RUNNING_OWNER_UNKNOWN),
        None => {}
    }
    if !lease_enabled && plan.running_owner.is_some() {
        plan.refuse(UNEXPECTED_LEASE);
    }
}

/// The same comparison as at startup, before the running controller is stopped.
fn evaluate_speaker(plan: &mut Plan, config: &prefixd::config::BgpConfig) {
    let Ok(speaker) = prefixd::domain::SpeakerTarget::from_config(config) else {
        return plan.unknown(TARGET_UNKNOWN);
    };
    if plan
        .bound_speaker
        .as_ref()
        .is_some_and(|bound| *bound != [speaker.backend(), speaker.endpoint(), speaker.namespace()])
    {
        plan.refuse(SPEAKER_CHANGED);
    }
}

fn evaluate_lease(plan: &mut Plan) {
    match plan.leased {
        None => return,
        Some(0) => {
            if plan.has_leased_intent == Some(true) {
                plan.refuse(EXTRA_LEASE_INTENT);
            }
            return;
        }
        Some(_) => {}
    }
    // The running keeper, not a pending edit to prefixd.yaml, renews until stop.
    if plan.lease_seconds.is_some_and(|seconds| {
        !(u64::from(super::helper::MIN_LEASE)..=u64::from(super::helper::MAX_LEASE))
            .contains(&seconds)
    }) {
        plan.refuse(LEASE_RANGE);
    }
    if plan.has_leased_intent == Some(false) {
        plan.refuse(LEASE_INTENT_MISMATCH);
    }
    if plan.lease_state.as_deref() != Some("live")
        || plan.has_leased_intent.is_none()
        || plan.remaining_seconds.unwrap_or_default() == 0
        || plan.renewal_overdue != Some(false)
    {
        plan.refuse(LEASE_UNKNOWN);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(content: &str) -> BTreeMap<&'static str, Vec<u8>> {
        BTreeMap::from([
            ("prefixd.yaml", content.as_bytes().to_vec()),
            (
                "inventory.yaml",
                std::fs::read("configs/inventory.yaml").unwrap(),
            ),
            (
                "playbooks.yaml",
                std::fs::read("configs/playbooks.yaml").unwrap(),
            ),
        ])
    }

    fn prefixd_yaml(leased_flowspec: bool) -> String {
        std::fs::read_to_string("configs/prefixd.yaml")
            .unwrap()
            .replace(
                "leased_flowspec: true",
                &format!("leased_flowspec: {leased_flowspec}"),
            )
    }

    fn target() -> Uuid {
        Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888)
    }

    fn owner_pop(pop: &str) -> String {
        prefixd::domain::controller_owner(pop, target())
    }

    #[test]
    fn config_snapshot_distinguishes_empty_absent_and_failed_reads() {
        let dir = tempfile::tempdir().unwrap();
        let read = || {
            std::process::Command::new("sh")
                .args(["-ec", READ_CONFIG, "sh"])
                .arg(dir.path())
                .args(FILES)
                .output()
                .unwrap()
        };
        std::fs::write(dir.path().join(FILES[0]), b"\xff\n-\n").unwrap();
        std::fs::write(dir.path().join(FILES[3]), b"").unwrap();
        let mut output = read();
        assert!(output.status.success());
        assert_eq!(
            decode_files(&output.stdout).unwrap(),
            BTreeMap::from([(FILES[0], b"\xff\n-\n".to_vec()), (FILES[3], vec![]),])
        );
        assert!(decode_files(&output.stdout[..output.stdout.len() - 1]).is_none());
        output.stdout.push(0);
        assert!(decode_files(&output.stdout).is_none());
        std::fs::create_dir(dir.path().join(FILES[4])).unwrap();
        assert!(!read().status.success());
    }

    #[test]
    fn digest_is_order_independent_length_framed_and_content_bound() {
        let left = BTreeMap::from([
            ("prefixd.yaml", b"a".to_vec()),
            ("playbooks.yaml", b"bc".to_vec()),
        ]);
        let right = BTreeMap::from([
            ("prefixd.yaml", b"ab".to_vec()),
            ("playbooks.yaml", b"c".to_vec()),
        ]);
        let reordered = BTreeMap::from([
            ("playbooks.yaml", b"bc".to_vec()),
            ("prefixd.yaml", b"a".to_vec()),
        ]);
        assert_ne!(config_digest(&left), config_digest(&right));
        assert_eq!(config_digest(&left), config_digest(&reordered));
        assert!(config_digest(&left).starts_with("sha256:"));
        assert_ne!(
            config_digest(&left),
            config_digest(&BTreeMap::from([("prefixd.yaml", b"a".to_vec())]))
        );
    }

    #[test]
    fn optional_absent_file_matches_absent_and_changes_when_present() {
        let base = files(&prefixd_yaml(true));
        let mut with_optional = base.clone();
        with_optional.insert("alerting.yaml", b"destinations: []\nevents: []\n".to_vec());
        assert!(config_digest(&base).starts_with("sha256:"));
        assert_ne!(config_digest(&base), config_digest(&with_optional));
    }

    #[test]
    fn new_controller_uses_running_environment_without_secret_arguments() {
        let secret = "oidc-canary=a b#$";
        let mut deployment = Deployment {
            profile: "rustbgpd".into(),
            platform: "linux/amd64".into(),
            controller: String::new(),
            dashboard: String::new(),
            postgres_id: String::new(),
            postgres_volume_major: None,
            controller_id: "a".repeat(64),
            controller_ip: String::new(),
            controller_user: "999:999".into(),
            controller_env: Some(vec![
                "PATH=/container/only".into(),
                format!("PREFIXD_OIDC_SECRET={secret}"),
                format!("DATABASE_URL=postgres://prefixd:{secret}@postgres/prefixd"),
            ]),
            project: String::new(),
            overlays: Vec::new(),
            network: String::new(),
            controller_mounts: Vec::new(),
            env_digest: String::new(),
            layout_digest: String::new(),
        };
        let image = Image {
            repository: "ghcr.io/lance0/prefixd".into(),
            index_digest: format!("sha256:{}", "b".repeat(64)),
        };
        let command = check_command(&deployment, &image).unwrap();
        let cmd = command.as_std();
        let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
        assert!(args.iter().all(|s| !s.contains(secret)));
        assert!(args.windows(2).any(|a| a == ["-e", "PREFIXD_OIDC_SECRET"]));
        assert!(
            cmd.get_envs()
                .any(|(key, val)| key == "PREFIXD_OIDC_SECRET" && val == Some(secret.as_ref()))
        );
        assert!(!args.contains(&"PATH"));
        assert!(
            !cmd.get_envs()
                .any(|(_, value)| value == Some("/container/only".as_ref()))
        );
        assert!(args.last().unwrap().starts_with("timeout "));
        assert!(args.windows(2).any(|a| a == ["--network", "none"]));
        assert!(args.windows(2).any(|a| a == ["--user", "999:999"]));
        assert!(args.windows(2).any(|a| a
            == [
                "--volumes-from",
                &format!("{}:ro", deployment.controller_id)
            ]));
        assert!(args.contains(&format!("{}@{}", image.repository, image.index_digest).as_str()));
        assert!(
            args.contains(&"--read-only")
                && args.contains(&"--rm")
                && !args.contains(&"--env-file")
        );
        deployment.controller_user = "0:0".into();
        assert!(check_command(&deployment, &image).is_none());
        deployment.controller_user = "999:999".into();
        deployment.controller_env = Some(vec!["DOCKER_HOST=tcp://example.invalid".into()]);
        assert!(check_command(&deployment, &image).is_none());
    }

    #[test]
    fn new_only_rejection_is_not_a_docker_failure() {
        use super::super::CommandError::Exited;
        let mut plan = Plan::default();
        plan.old_config_valid = check_result(
            Ok(vec![]),
            &mut plan,
            OLD_CHECK_FAILED,
            OLD_CHECK_UNREADABLE,
        );
        plan.new_config_valid = check_result(
            Err(Exited(42)),
            &mut plan,
            NEW_CHECK_FAILED,
            NEW_CHECK_UNAVAILABLE,
        );
        assert_eq!(plan.old_config_valid, Some(true));
        assert_eq!(plan.new_config_valid, Some(false));
        assert_eq!(plan.refusals, [NEW_CHECK_FAILED]);
        for code in [1, 125, 126, 127] {
            let mut plan = Plan::default();
            assert_eq!(
                check_result(
                    Err(Exited(code)),
                    &mut plan,
                    NEW_CHECK_FAILED,
                    NEW_CHECK_UNAVAILABLE
                ),
                None
            );
            assert_eq!(plan.unverified, [NEW_CHECK_UNAVAILABLE]);
            assert!(plan.refusals.is_empty());
        }
    }

    #[tokio::test]
    #[ignore = "requires local Docker, GitHub, Sigstore and the published 0.31.0 and 0.31.1 images"]
    async fn signed_controller_checks_https_oidc_and_rejects_only_the_new_burst_limit() {
        use super::super::{Args, Report, authenticate};
        let args = Args {
            from_version: "0.31.0".into(),
            to: "v0.31.1".into(),
            bundle_dir: None,
            trusted_root: None,
            tags: None,
            trust: Default::default(),
        };
        let source = authenticate(&args, "v0.31.0", &mut Report::new())
            .await
            .unwrap()
            .images
            .controller;
        let target = authenticate(&args, &args.to, &mut Report::new())
            .await
            .unwrap()
            .images
            .controller;
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        std::fs::create_dir(&config).unwrap();
        let yaml = prefixd_yaml(true)
            .replace("secure_cookies: false", "secure_cookies: true")
            .replace(
                "    mode: credentials",
                r#"    mode: credentials
    oidc:
      issuer: https://sso.example.org/realms/network
      client_id: prefixd
      client_secret_env: PREFIXD_OIDC_SECRET
      redirect_uri: https://localhost/api/prefixd/v1/auth/oidc/callback
      role_claim: groups
      role_mappings:
        admins: admin"#,
            );
        for (name, bytes) in files(&yaml) {
            let path = config.join(name);
            std::fs::write(&path, bytes).unwrap();
            // UID 999 must be able to read these public fixtures even under umask 077.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let secret = "oidc-test-secret=$# one";
        let mut start = compose::docker();
        start.env("PREFIXD_OIDC_SECRET", secret).args([
            "run",
            "--rm",
            "-d",
            "--network",
            "none",
            "--user",
            "999:999",
            "--read-only",
            "--mount",
            &format!(
                "type=bind,src={},dst=/etc/prefixd,readonly",
                config.display()
            ),
            "-e",
            "PREFIXD_OIDC_SECRET",
            "--entrypoint",
            "/bin/sleep",
            &format!("{}@{}", source.repository, source.index_digest),
            "240",
        ]);
        let output = super::super::capture_with(start, Duration::from_secs(300), None)
            .await
            .unwrap();
        let id = std::str::from_utf8(&output).unwrap().trim();
        assert!(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        eprintln!("test controller: {id}");
        let mut env = compose::docker();
        env.args(["inspect", "--format", "{{json .Config.Env}}", id]);
        let mut d = Deployment {
            profile: "rustbgpd".into(),
            platform: String::new(),
            controller: String::new(),
            dashboard: String::new(),
            postgres_id: String::new(),
            postgres_volume_major: None,
            controller_ip: String::new(),
            controller_id: id.into(),
            controller_user: "999:999".into(),
            controller_env: serde_json::from_slice(&capture(env).await.unwrap()).unwrap(),
            project: String::new(),
            overlays: Vec::new(),
            network: String::new(),
            controller_mounts: Vec::new(),
            env_digest: String::new(),
            layout_digest: String::new(),
        };
        let mut clean = Plan::default();
        inspect(&d, &mut clean).await;
        new_check(&d, &target, &mut clean).await;
        let mut missing = Plan::default();
        let mut env = d.controller_env.take().unwrap();
        env.retain(|entry| !entry.starts_with("PREFIXD_OIDC_SECRET="));
        d.controller_env = Some(env);
        new_check(&d, &target, &mut missing).await;
        d.controller_env
            .as_mut()
            .unwrap()
            .push(format!("PREFIXD_OIDC_SECRET={secret}"));
        std::fs::write(
            config.join("prefixd.yaml"),
            yaml.replace("burst: 500", "burst: 0"),
        )
        .unwrap();
        let mut changed = Plan::default();
        inspect(&d, &mut changed).await;
        new_check(&d, &target, &mut changed).await;
        let mut remove = compose::docker();
        remove.args(["rm", "-f", id]);
        capture(remove).await.unwrap();
        assert_eq!(clean.old_config_valid, Some(true));
        assert_eq!(clean.new_config_valid, Some(true));
        assert_eq!(missing.new_config_valid, Some(false));
        assert_eq!(changed.old_config_valid, Some(true));
        assert_eq!(changed.new_config_valid, Some(false));
        assert!(changed.refusals.contains(&NEW_CHECK_FAILED));
        for plan in [clean, missing, changed] {
            assert!(!serde_json::to_string(&plan).unwrap().contains(secret));
        }
        for file in std::fs::read_dir(config).unwrap() {
            assert!(
                !std::fs::read_to_string(file.unwrap().path())
                    .unwrap()
                    .contains(secret)
            );
        }
    }
    #[test]
    fn owner_mismatches_refuse_and_accumulate() {
        let mut plan = Plan::default();
        plan.target_id = Some(target());
        plan.database_owner = Some("prefixd.wrong.0000000000000000".into());
        plan.running_owner = Some("prefixd.other.1111111111111111".into());
        evaluate_owner(&mut plan, "iad1", true);
        assert!(
            plan.refusals.contains(&DB_OWNER_MISMATCH),
            "{:?}",
            plan.refusals
        );
        assert!(
            plan.refusals.contains(&RUNNING_OWNER_MISMATCH),
            "{:?}",
            plan.refusals
        );
    }

    #[test]
    fn a_speaker_changed_after_the_start_is_refused_without_its_address() {
        let yaml = include_str!("../../../../../configs/prefixd.yaml");
        let (mut settings, _) = prefixd::config::Settings::from_yaml(yaml).unwrap();
        let speaker = prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap();
        let bound = [speaker.backend(), speaker.endpoint(), speaker.namespace()];
        let mut plan = Plan::default();
        plan.bound_speaker = Some(bound.map(str::to_owned));
        evaluate_speaker(&mut plan, &settings.bgp);
        assert!(plan.refusals.is_empty() && plan.unverified.is_empty());
        settings.bgp.mode = prefixd::config::BgpMode::Gobgp;
        settings.bgp.gobgp_grpc = "192.0.2.77:50051".into();
        evaluate_speaker(&mut plan, &settings.bgp);
        assert_eq!(plan.refusals, [SPEAKER_CHANGED]);
        assert!(!serde_json::to_string(&plan).unwrap().contains("192.0.2.77"));
    }

    #[test]
    fn matching_owner_and_lease_have_no_refusal() {
        let mut plan = Plan::default();
        plan.running_pop = Some("iad1".into());
        plan.target_id = Some(target());
        plan.database_owner = Some(owner_pop("iad1"));
        plan.running_owner = Some(owner_pop("iad1"));
        evaluate_owner(&mut plan, "iad1", true);
        evaluate_lease(&mut plan);
        assert!(plan.refusals.is_empty(), "{:?}", plan.refusals);
        assert!(plan.unverified.is_empty(), "{:?}", plan.unverified);
    }

    #[test]
    fn missing_target_is_unverified_and_disagreeing_owners_refuse() {
        let mut plan = Plan::default();
        plan.database_owner = Some(owner_pop("iad1"));
        plan.running_owner = Some("prefixd.other.1111111111111111".into());
        evaluate_owner(&mut plan, "iad1", true);
        assert!(
            plan.unverified.contains(&TARGET_UNKNOWN),
            "{:?}",
            plan.unverified
        );
        assert!(
            plan.refusals.contains(&OWNERS_DISAGREE),
            "{:?}",
            plan.refusals
        );
    }

    #[test]
    fn missing_database_and_running_owners_are_unverified() {
        let mut plan = Plan::default();
        plan.target_id = Some(target());
        evaluate_owner(&mut plan, "iad1", true);
        assert!(
            plan.unverified.contains(&DB_OWNER_UNKNOWN),
            "{:?}",
            plan.unverified
        );
        assert!(
            plan.unverified.contains(&RUNNING_OWNER_UNKNOWN),
            "{:?}",
            plan.unverified
        );
    }

    #[test]
    fn running_owner_without_lease_in_config_is_refused() {
        let mut plan = Plan::default();
        plan.target_id = Some(target());
        plan.database_owner = Some(owner_pop("iad1"));
        plan.running_owner = Some(owner_pop("iad1"));
        evaluate_owner(&mut plan, "iad1", false);
        assert!(
            plan.refusals.contains(&UNEXPECTED_LEASE),
            "{:?}",
            plan.refusals
        );
    }

    #[test]
    fn handover_range_applies_only_to_active_leased_rules() {
        for (leased, seconds, refused) in [
            (1, 15, true),
            (1, 19, true),
            (1, 20, false),
            (1, 3360, false),
            (1, 3361, true),
            (1, 3600, true),
            (0, 3600, false),
            (0, 5, false),
        ] {
            let mut plan = Plan::default();
            plan.leased = Some(leased);
            plan.unleased = Some(1);
            plan.lease_seconds = Some(seconds);
            plan.lease_state = Some("live".into());
            plan.remaining_seconds = Some(5);
            plan.has_leased_intent = Some(leased > 0);
            plan.renewal_overdue = Some(false);
            evaluate_lease(&mut plan);
            if refused {
                assert_eq!(plan.refusals, [LEASE_RANGE]);
            } else {
                assert!(plan.refusals.is_empty());
            }
        }
    }

    #[test]
    fn unknown_lease_with_leased_rules_is_refused() {
        for (state, intent) in [
            (None, None),
            (None, Some(true)),
            (Some("unknown"), Some(true)),
            (Some("live"), None),
        ] {
            let mut plan = Plan::default();
            plan.leased = Some(2);
            plan.lease_state = state.map(str::to_owned);
            plan.has_leased_intent = intent;
            evaluate_lease(&mut plan);
            assert!(
                plan.refusals.contains(&LEASE_UNKNOWN),
                "{state:?} {intent:?}: {:?}",
                plan.refusals
            );
        }
    }

    #[test]
    fn pop_is_required_even_without_leases() {
        let mut plan = Plan::default();
        plan.target_id = Some(target());
        plan.database_owner = Some(owner_pop("iad1"));
        plan.running_pop = Some("other-pop".into());
        evaluate_owner(&mut plan, "iad1", false);
        assert_eq!(plan.refusals, [POP_MISMATCH]);
        assert!(!serde_json::to_string(&plan).unwrap().contains("other-pop"));
        plan.running_pop = None;
        evaluate_owner(&mut plan, "iad1", false);
        assert_eq!(plan.unverified, [POP_UNKNOWN]);
    }

    #[test]
    fn zero_leased_rows_must_agree_with_the_controller() {
        let mut plan = Plan::default();
        plan.has_leased_intent = Some(true);
        evaluate_lease(&mut plan);
        assert!(plan.refusals.is_empty());
        plan.leased = Some(0);
        evaluate_lease(&mut plan);
        assert_eq!(plan.refusals, [EXTRA_LEASE_INTENT]);
    }
    #[test]
    fn unknown_lease_without_leased_rules_is_allowed() {
        let mut plan = Plan::default();
        plan.leased = Some(0);
        plan.unleased = Some(3);
        plan.lease_state = Some("unknown".into());
        evaluate_lease(&mut plan);
        assert!(plan.refusals.is_empty(), "{:?}", plan.refusals);
    }

    #[test]
    fn no_leased_intent_with_leased_rules_is_refused() {
        let mut plan = Plan::default();
        plan.leased = Some(1);
        plan.lease_state = Some("live".into());
        plan.has_leased_intent = Some(false);
        evaluate_lease(&mut plan);
        assert!(
            plan.refusals.contains(&LEASE_INTENT_MISMATCH),
            "{:?}",
            plan.refusals
        );
    }
}
