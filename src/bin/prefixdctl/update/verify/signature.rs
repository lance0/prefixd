use super::{
    BUNDLE, Command, CommandError, Evidence, Failure, Incomplete, MANIFEST, Operational, Path,
    PathBuf, REPO, Refused, capture, fs,
};

const ISSUER: &str = "https://token.actions.githubusercontent.com";
const VERSION: &str = "v3.1.6";
macro_rules! pinned_image {
    () => {
        "ghcr.io/sigstore/cosign/cosign@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769"
    };
}
const IMAGE: &str = pinned_image!();
const IMAGE_UNAVAILABLE: Failure = Incomplete(concat!(
    "cannot run the pinned image; install cosign 3.1.6 or check the local Docker socket and mounts, then run `docker pull ",
    pinned_image!(),
    "` while connected",
));
const REQUIRED: Failure = Incomplete("install cosign 3.1.6; no other version is accepted");
const TRUST_UNAVAILABLE: Failure = Incomplete(
    "cannot load the Sigstore trusted root; retry or verify offline with --trusted-root",
);

// `home` is a private directory: cosign keeps its TUF cache, and `initialize`
// its mirror choice, under $HOME/.sigstore, which must not be the operator's.
fn cosign(home: &Path, verifier: &Verifier) -> Command {
    // Do not inherit alternate Sigstore authorities, flags or API credentials.
    let mut cmd = match verifier {
        Verifier::Path(path) => Command::new(path),
        Verifier::Image => Command::new("cosign"),
    };
    cmd.env_clear().env("HOME", home);
    for key in ["PATH", "SSL_CERT_FILE", "SSL_CERT_DIR"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

pub(super) struct Trust {
    home: tempfile::TempDir,
    verifier: Verifier,
}

enum Verifier {
    Path(PathBuf),
    Image,
}

enum Step<'a> {
    Version { offline: bool },
    Initialize(&'a Path),
    Verify(&'a Path),
}

impl Verifier {
    async fn run(&self, cmd: Command, step: Step<'_>) -> Result<Vec<u8>, CommandError> {
        match self {
            Self::Path(_) => capture(cmd).await,
            Self::Image => image(cmd, step).await,
        }
    }

    fn failure(&self, error: CommandError) -> Failure {
        match self {
            Self::Path(_) => operational(error),
            Self::Image => IMAGE_UNAVAILABLE,
        }
    }
}

#[cfg(unix)]
async fn image(cmd: Command, step: Step<'_>) -> Result<Vec<u8>, CommandError> {
    use rustix::process::{getegid, geteuid};

    // A fresh Docker config also excludes proxy settings injected by the client.
    let config = private_dir().map_err(|_| CommandError::Unavailable)?;
    let docker = || {
        let mut docker = Command::new("docker");
        docker.env_clear().env("DOCKER_CONFIG", config.path());
        if let Some(path) = std::env::var_os("PATH") {
            docker.env("PATH", path);
        }
        docker
    };
    if let Step::Version { offline } = step {
        let mut inspect = docker();
        inspect.args(["image", "inspect", "--format", "{{.Id}}", IMAGE]);
        let cached = match offline {
            true => Ok(Vec::new()),
            false => capture(inspect).await,
        };
        if cached == Err(CommandError::Exited(1)) {
            eprintln!("cosign: pulling Docker image {IMAGE} (about 70 MB)");
            let mut pull = docker();
            pull.args(["pull", IMAGE]);
            super::capture_with(pull, std::time::Duration::from_secs(300), None).await?;
        } else {
            eprintln!("cosign: Docker {IMAGE}");
            cached?;
        }
    }
    let cid = config.path().join("cid");
    let name = format!("prefixd-cosign-{}", uuid::Uuid::new_v4());
    let mut run = docker();
    run.args(["run", "--rm", "--name", &name, "--user"])
        .arg(format!("{}:{}", geteuid().as_raw(), getegid().as_raw()))
        .args([
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--env",
            "HOME=/work",
        ]);
    run.args(["--pull=never", "--cidfile"]).arg(&cid);
    if !matches!(step, Step::Initialize(_)) {
        run.args(["--network", "none"]);
    }
    if let Step::Initialize(dir) | Step::Verify(dir) = step {
        let source = dir.canonicalize().map_err(|_| CommandError::Unavailable)?;
        let source = source
            .to_str()
            .filter(|s| !s.contains([',', '"', '\n', '\r']))
            .ok_or(CommandError::Unavailable)?;
        let mode = if matches!(step, Step::Verify(_)) {
            ",readonly"
        } else {
            ""
        };
        run.arg("--mount")
            .arg(format!("type=bind,src={source},dst=/work{mode}"));
    }
    run.arg(IMAGE).args(cmd.as_std().get_args());
    let mut diagnostics = Vec::new();
    let result = super::capture_with(run, super::COMMAND_LIMIT, Some(&mut diagnostics)).await;
    // Docker itself can exit 1. Only a created container with no evidence of
    // a daemon or file-access failure can report a signature mismatch.
    if result == Err(CommandError::Exited(1)) {
        let created = fs::read_to_string(cid).is_ok_and(|id| {
            id.trim().len() == 64 && id.trim().bytes().all(|b| b.is_ascii_hexdigit())
        });
        diagnostics.make_ascii_lowercase();
        let text = String::from_utf8_lossy(&diagnostics);
        if !created
            || [
                "open /work",
                "mkdir /work",
                "stat /work",
                "read /work",
                "permission denied",
                "no such file or directory",
                "read-only file system",
                "docker daemon",
                "docker api",
                "error response from daemon",
            ]
            .iter()
            .any(|message| text.contains(message))
            || text.lines().any(|line| line.starts_with("docker: "))
        {
            return Err(CommandError::Unavailable);
        }
    }
    // Killing the client does not stop a container owned by the daemon.
    if matches!(
        result,
        Err(CommandError::TimedOut | CommandError::Crashed | CommandError::Output)
    ) {
        let mut remove = docker();
        remove.args(["rm", "-f", &name]);
        let _ = capture(remove).await;
    }
    result
}

#[cfg(not(unix))]
async fn image(_: Command, _: Step<'_>) -> Result<Vec<u8>, CommandError> {
    Err(CommandError::Unavailable)
}

fn trusted_root(home: &Path) -> PathBuf {
    home.join(".sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json")
}

pub(super) fn private_dir() -> Result<tempfile::TempDir, Failure> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder
        .tempdir()
        .map_err(|_| Operational("cannot create verification directory"))
}

fn require_version(bytes: &[u8]) -> Result<(), Failure> {
    #[derive(serde::Deserialize)]
    struct Version {
        #[serde(rename = "gitVersion")]
        version: String,
    }
    match serde_json::from_slice::<Version>(bytes) {
        Ok(v) if v.version == VERSION => Ok(()),
        _ => Err(REQUIRED),
    }
}

fn required_claims(event: &str, reference: &str, commit: &str) -> [(&'static str, String); 7] {
    [
        ("--certificate-oidc-issuer", ISSUER.to_string()),
        ("--certificate-github-workflow-repository", REPO.to_string()),
        ("--certificate-github-workflow-name", "Release".to_string()),
        ("--certificate-github-workflow-sha", commit.to_string()),
        ("--certificate-github-workflow-trigger", event.to_string()),
        ("--certificate-github-workflow-ref", reference.to_string()),
        (
            "--certificate-identity",
            format!("https://github.com/{REPO}/.github/workflows/release.yml@{reference}"),
        ),
    ]
}

/// The `cosign verify-blob` command `verify` runs for one accepted trigger.
fn verify_blob(
    mut cmd: Command,
    [bundle, root, manifest]: [&Path; 3],
    event: &str,
    reference: &str,
    commit: &str,
) -> Command {
    cmd.args(["verify-blob", "--bundle"])
        .arg(bundle)
        .arg("--trusted-root")
        .arg(root);
    for (flag, value) in required_claims(event, reference, commit) {
        cmd.args([flag, &value]);
    }
    cmd.arg(manifest);
    cmd
}

fn snapshot(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, Failure> {
    let file = dir.join(name);
    fs::write(&file, bytes).map_err(|_| Operational("cannot stage release evidence"))?;
    Ok(file)
}

fn operational(error: CommandError) -> Failure {
    match error {
        CommandError::Missing | CommandError::Unavailable => REQUIRED,
        CommandError::TimedOut => Operational("cosign timed out"),
        CommandError::Output => Operational("cosign output unreadable or too large"),
        CommandError::Crashed | CommandError::Exited(_) => {
            Operational("cosign terminated unexpectedly")
        }
    }
}

async fn check_version(home: &Path, offline: bool) -> Result<Verifier, Failure> {
    // ENOENT at exec time can mean a missing interpreter, not a missing
    // cosign. Resolve once and keep the selected path through the source check.
    let path = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            // Absolute, or an empty entry (this folder) starts another PATH search.
            .filter_map(|dir| {
                let file = dir.join(format!("cosign{}", std::env::consts::EXE_SUFFIX));
                std::path::absolute(file).ok()
            })
            .find(|file| file.symlink_metadata().is_ok())
    });
    let verifier = match path {
        Some(path) => {
            eprintln!("cosign: PATH (requires {VERSION})");
            Verifier::Path(path)
        }
        None => Verifier::Image,
    };
    let mut cmd = cosign(home, &verifier);
    cmd.args(["version", "--json"]);
    let bytes = verifier
        .run(cmd, Step::Version { offline })
        .await
        .map_err(|error| verifier.failure(error))?;
    require_version(&bytes).map_err(|_| match verifier {
        Verifier::Path(_) => REQUIRED,
        Verifier::Image => IMAGE_UNAVAILABLE,
    })?;
    Ok(verifier)
}

// Only a clean failure or a timeout while loading trust is incomplete
// verification. Every verify-blob uses the initialized root, so a slow
// initialize cannot hide a tampered bundle.
fn initialize_failure(error: CommandError) -> Failure {
    match error {
        CommandError::Exited(1) | CommandError::TimedOut => TRUST_UNAVAILABLE,
        error => operational(error),
    }
}

// Once per online command, before any download. Every verify-blob then uses
// this trusted root and makes no TUF request of its own, so its exit 1 is a
// signature or claims refusal, never unreachable trust. Keep the returned
// directory alive until the last verification.
pub(super) async fn initialize() -> Result<Trust, Failure> {
    let home = private_dir()?;
    let verifier = check_version(home.path(), false).await?;
    let mut cmd = cosign(home.path(), &verifier);
    cmd.arg("initialize");
    verifier
        .run(cmd, Step::Initialize(home.path()))
        .await
        .map_err(|error| match (&verifier, error) {
            (Verifier::Path(_), error) => initialize_failure(error),
            (_, CommandError::Exited(1) | CommandError::TimedOut) => TRUST_UNAVAILABLE,
            _ => IMAGE_UNAVAILABLE,
        })?;
    // A mirror without trusted_root.json falls back to legacy targets.
    if !trusted_root(home.path()).is_file() {
        return Err(TRUST_UNAVAILABLE);
    }
    Ok(Trust { home, verifier })
}

pub(super) async fn verify(evidence: &Evidence, tag: &str, commit: &str) -> Result<(), Failure> {
    // Use the same bytes for parsing and verification, even on a mutable mount.
    let dir = private_dir()?;
    let trust = evidence
        .trust
        .get_or_try_init(|| async {
            let home = private_dir()?;
            let verifier = check_version(home.path(), true).await?;
            Ok::<_, Failure>(Trust { home, verifier })
        })
        .await?;
    let (home, verifier) = (trust.home.path(), &trust.verifier);
    if let Some(root) = &evidence.root {
        // Catch a misplaced TUF bootstrap root or malformed file separately.
        // Only cosign decides whether the trust material verifies the signature.
        let value = serde_json::from_slice::<serde_json::Value>(root).ok();
        if !value.is_some_and(|v| {
            v["mediaType"]
                .as_str()
                .is_some_and(|s| s.starts_with("application/vnd.dev.sigstore.trustedroot+json;"))
                && ["certificateAuthorities", "tlogs", "ctlogs"]
                    .iter()
                    .all(|k| v[k].as_array().is_some_and(|a| !a.is_empty()))
        }) {
            return Err(Incomplete(
                "invalid --trusted-root; supply Sigstore trusted_root.json",
            ));
        }
    }
    let stage = |name, bytes: &[u8]| {
        let file = snapshot(dir.path(), name, bytes)?;
        Ok::<_, Failure>(match verifier {
            Verifier::Path(_) => file,
            Verifier::Image => Path::new("/work").join(name),
        })
    };
    let manifest = stage(MANIFEST, &evidence.manifest)?;
    let bundle = stage(BUNDLE, &evidence.bundle)?;
    let root = match (&evidence.root, verifier) {
        (Some(data), _) => stage("trusted_root.json", data)?,
        (None, Verifier::Path(_)) => trusted_root(home),
        (None, Verifier::Image) => {
            let data = super::local(&trusted_root(home)).ok_or(TRUST_UNAVAILABLE)?;
            stage("trusted_root.json", &data)?
        }
    };
    for (event, reference) in [
        ("workflow_run", "refs/heads/main"),
        ("push", &format!("refs/tags/{tag}")),
    ] {
        let cmd = verify_blob(
            cosign(home, verifier),
            [&bundle, &root, &manifest],
            event,
            reference,
            commit,
        );
        match verifier.run(cmd, Step::Verify(dir.path())).await {
            Ok(_) => return Ok(()),
            Err(CommandError::Exited(1)) => continue,
            Err(error) => return Err(verifier.failure(error)),
        }
    }
    Err(Refused(
        "signature or required Release workflow claims did not verify against the trusted root",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_crashes_and_timeouts_are_not_signature_refusals() {
        for error in [
            CommandError::Crashed,
            CommandError::TimedOut,
            CommandError::Exited(2),
            CommandError::Output,
        ] {
            assert_eq!(operational(error).outcome().0, 1);
        }
    }

    #[test]
    fn only_a_clean_trust_failure_is_incomplete() {
        for error in [CommandError::Exited(1), CommandError::TimedOut] {
            assert_eq!(initialize_failure(error), TRUST_UNAVAILABLE);
        }
        assert_eq!(initialize_failure(CommandError::Unavailable), REQUIRED);
        for error in [
            CommandError::Crashed,
            CommandError::Exited(2),
            CommandError::Output,
        ] {
            assert_eq!(initialize_failure(error).outcome().0, 1);
        }
    }

    // Lay out a home as `initialize` leaves it, with the recorded trusted root
    // and a bogus mirror that breaks any TUF lookup. This passes only if every
    // verify-blob uses the initialized trusted root. `published_release` covers
    // a live `initialize` (release checklist preconditions).
    #[tokio::test]
    #[ignore = "requires independently installed cosign 3.1.6"]
    async fn initialized_root_is_the_only_trust_source() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let release = fixtures.join("update");
        let manifest = fs::read(release.join(MANIFEST)).unwrap();
        let signed = super::super::policy::parse(&manifest, "v0.30.0").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let root = trusted_root(home);
        fs::create_dir_all(root.parent().unwrap()).unwrap();
        fs::copy(fixtures.join("update-trust/trusted-root.json"), &root).unwrap();
        fs::write(
            home.join(".sigstore/root/remote.json"),
            r#"{"mirror":"https://tuf.example.invalid"}"#,
        )
        .unwrap();
        let evidence = Evidence {
            manifest,
            bundle: fs::read(release.join(BUNDLE)).unwrap(),
            root: None,
            commit: None,
            trust: std::sync::Arc::new(tokio::sync::OnceCell::new_with(Some(Trust {
                home: dir,
                verifier: Verifier::Path("cosign".into()),
            }))),
        };
        verify(&evidence, "v0.30.0", &signed.release.commit)
            .await
            .unwrap();
    }

    #[test]
    fn cosign_gets_exactly_the_seven_release_claims() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let cmd = verify_blob(
            Command::new("cosign"),
            [Path::new("b"), Path::new("r"), Path::new("m")],
            "workflow_run",
            "refs/heads/main",
            commit,
        );
        let args: Vec<_> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_str().unwrap())
            .collect();
        assert_eq!(
            args,
            [
                "verify-blob",
                "--bundle",
                "b",
                "--trusted-root",
                "r",
                "--certificate-oidc-issuer",
                "https://token.actions.githubusercontent.com",
                "--certificate-github-workflow-repository",
                "lance0/prefixd",
                "--certificate-github-workflow-name",
                "Release",
                "--certificate-github-workflow-sha",
                commit,
                "--certificate-github-workflow-trigger",
                "workflow_run",
                "--certificate-github-workflow-ref",
                "refs/heads/main",
                "--certificate-identity",
                "https://github.com/lance0/prefixd/.github/workflows/release.yml@refs/heads/main",
                "m",
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn first_download_uses_the_same_image_and_claims_for_both_triggers() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        // No installed cosign, network, or Docker daemon. Record the actual
        // arguments and refuse both signatures, even on a host with cosign.
        for name in [
            "chmod",
            "cp",
            "env",
            "id",
            "jq",
            "ln",
            "mktemp",
            "rm",
            "sha256sum",
            "tar",
            "timeout",
            "uname",
        ] {
            symlink(format!("/usr/bin/{name}"), dir.join(name)).unwrap();
        }
        let fixture = root.join("tests/fixtures/update");
        let manifest = fs::read(fixture.join(MANIFEST)).unwrap();
        let data: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        let commit = data["release"]["commit"].as_str().unwrap();
        let tag = data["release"]["tag"].as_str().unwrap();
        for (name, body) in [
            (
                "curl",
                r#"while [ "$1" != -o ]; do shift; done
case $2 in *.json) cp "$FIXTURE/${2##*/}" "$2";; *) : > "$2";; esac"#
                    .to_owned(),
            ),
            (
                "docker",
                format!(
                    r#"while [ "$#" -gt 1 ] && [ "$2" != version ] && [ "$2" != initialize ] && [ "$2" != verify-blob ]; do shift; done
printf '%s\n' "$1" >> calls
if [ "$2" = version ]; then echo '{{"gitVersion":"{VERSION}"}}'; exit 0; fi
if [ "$2" = initialize ]; then exit 0; fi
shift 4
while [ "$#" -gt 1 ]; do printf '%s\n' "$1" >> calls; shift; done
exit 1"#
                ),
            ),
        ] {
            let path = dir.join(name);
            fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let out = std::process::Command::new("/bin/sh")
            .arg(root.join("scripts/first-download.sh"))
            .arg(tag)
            .env_clear()
            .env("PATH", dir)
            .env("FIXTURE", fixture)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("not verified: release signature"));
        assert!(!dir.join("prefixdctl").exists());
        let mut expected = vec![IMAGE.to_owned(), IMAGE.to_owned()];
        for (event, reference) in [
            ("workflow_run", "refs/heads/main"),
            ("push", &format!("refs/tags/{tag}")),
        ] {
            expected.push(IMAGE.to_owned());
            for (flag, value) in required_claims(event, reference, commit) {
                expected.extend([flag.to_owned(), value]);
            }
        }
        let calls = fs::read_to_string(dir.join("calls")).unwrap();
        assert_eq!(calls.lines().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn documented_image_and_version_match_the_verifier() {
        let docs =
            fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/reference/cli.md"))
                .unwrap();
        assert!(docs.contains(&format!("docker pull {IMAGE}")));
        assert!(docs.contains(&format!("cosign {}", &VERSION[1..])));
        assert!(docs.contains("/var/run/docker.sock") && docs.contains("DOCKER_HOST"));
    }

    #[tokio::test]
    #[ignore = "requires the pinned cosign image in the local Docker cache"]
    async fn pinned_image_reports_required_version() {
        let home = private_dir().unwrap();
        let mut cmd = cosign(home.path(), &Verifier::Image);
        cmd.args(["version", "--json"]);
        let bytes = image(cmd, Step::Version { offline: true }).await.unwrap();
        require_version(&bytes).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_source_reuses_the_target_verifier() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "PREFIXD_TEST_REPEAT_VERIFY";
        if std::env::var_os(CHILD).is_none() {
            let bin = tempfile::tempdir().unwrap();
            let exe = bin.path().join("cosign");
            fs::write(
                &exe,
                r#"#!/bin/sh
case "$1" in
version) [ ! -e "$0.seen" ] || exit 1; : > "$0.seen"; echo '{"gitVersion":"v3.1.6"}' ;;
verify-blob) echo checked >> "$0.calls" ;;
*) exit 1 ;;
esac
"#,
            )
            .unwrap();
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                // An entry that is no folder is skipped, as the shell does.
                .env("PATH", std::env::join_paths([&*exe, bin.path()]).unwrap())
                .env(CHILD, "1")
                .args(["offline_source_reuses_the_target_verifier", "--nocapture"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&out.stderr)
                    .matches("cosign:")
                    .count(),
                1
            );
            assert_eq!(
                fs::read_to_string(bin.path().join("cosign.calls")).unwrap(),
                "checked\nchecked\n"
            );
            return;
        }
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let args = super::super::Args {
            to: "v0.30.0".into(),
            from_version: "0.29.1".into(),
            bundle_dir: Some(fixtures.join("update")),
            trusted_root: Some(fixtures.join("update-trust/trusted-root.json")),
            tags: Some(fixtures.join("update-trust/tags.json")),
            trust: Default::default(),
        };
        for _ in 0..2 {
            super::super::authenticate(&args, &args.to, &mut super::super::Report::new())
                .await
                .unwrap();
        }
    }

    #[test]
    fn exact_cosign_version() {
        assert_eq!(require_version(br#"{"gitVersion":"v3.1.6"}"#), Ok(()));
        for value in ["v3.1.60", "v3.1.6-rc1", "v3.1.5", ""] {
            assert_eq!(
                require_version(format!(r#"{{"gitVersion":"{value}"}}"#).as_bytes()),
                Err(REQUIRED)
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires independently installed cosign 3.1.6"]
    async fn recorded_certificate_rejects_each_wrong_claim() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let release = fixtures.join("update");
        let manifest = release.join(MANIFEST);
        let signed = super::super::policy::parse(&fs::read(&manifest).unwrap(), "v0.30.0").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let root = fixtures.join("update-trust/trusted-root.json");
        let bundle = release.join(BUNDLE);
        let verifier = Verifier::Path("cosign".into());
        let real = verify_blob(
            cosign(home, &verifier),
            [&bundle, &root, &manifest],
            "workflow_run",
            "refs/heads/main",
            &signed.release.commit,
        );
        let verify = |wrong: &str| {
            let mut cmd = cosign(home, &verifier);
            let mut replaced = wrong.is_empty();
            let mut args = real.as_std().get_args();
            while let Some(arg) = args.next() {
                cmd.arg(arg);
                if arg == wrong {
                    args.next().unwrap();
                    cmd.arg("mismatched");
                    replaced = true;
                }
            }
            assert!(replaced, "required claim omitted: {wrong}");
            capture(cmd)
        };
        verify("").await.unwrap();
        for flag in [
            "--certificate-identity",
            "--certificate-oidc-issuer",
            "--certificate-github-workflow-trigger",
            "--certificate-github-workflow-ref",
            "--certificate-github-workflow-name",
            "--certificate-github-workflow-repository",
            "--certificate-github-workflow-sha",
        ] {
            assert_eq!(verify(flag).await, Err(CommandError::Exited(1)), "{flag}");
        }
    }
}
