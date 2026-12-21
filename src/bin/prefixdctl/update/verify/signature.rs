use super::{
    BUNDLE, Command, CommandError, Evidence, Failure, Incomplete, MANIFEST, Operational, Path,
    PathBuf, REPO, Refused, capture, fs,
};

const ISSUER: &str = "https://token.actions.githubusercontent.com";
const REQUIRED: Failure = Incomplete("install cosign 3.1.6; no other version is accepted");
const TRUST_UNAVAILABLE: Failure = Incomplete(
    "cannot load the Sigstore trusted root; retry or verify offline with --trusted-root",
);

// `home` is a private directory: cosign keeps its TUF cache, and `initialize`
// its mirror choice, under $HOME/.sigstore, which must not be the operator's.
fn cosign(home: &Path) -> Command {
    // Do not inherit alternate Sigstore authorities, flags or API credentials.
    let mut cmd = Command::new("cosign");
    cmd.env_clear().env("HOME", home);
    for key in ["PATH", "SSL_CERT_FILE", "SSL_CERT_DIR"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

pub(super) fn home(dir: &Path) -> PathBuf {
    dir.join("home")
}

fn trusted_root(home: &Path) -> PathBuf {
    home.join(".sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json")
}

fn private_home(dir: &Path) -> Result<PathBuf, Failure> {
    let home = home(dir);
    fs::create_dir(&home).map_err(|_| Operational("cannot create verification directory"))?;
    Ok(home)
}

fn private_dir() -> Result<tempfile::TempDir, Failure> {
    tempfile::tempdir().map_err(|_| Operational("cannot create verification directory"))
}

fn require_version(bytes: &[u8]) -> Result<(), Failure> {
    #[derive(serde::Deserialize)]
    struct Version {
        #[serde(rename = "gitVersion")]
        version: String,
    }
    match serde_json::from_slice::<Version>(bytes) {
        Ok(v) if v.version == "v3.1.6" => Ok(()),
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
    home: &Path,
    [bundle, root, manifest]: [&Path; 3],
    event: &str,
    reference: &str,
    commit: &str,
) -> Command {
    let mut cmd = cosign(home);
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
        CommandError::Unavailable => REQUIRED,
        CommandError::TimedOut => Operational("cosign timed out"),
        CommandError::Output => Operational("cosign output unreadable or too large"),
        CommandError::Crashed | CommandError::Exited(_) => {
            Operational("cosign terminated unexpectedly")
        }
    }
}

async fn check_version(home: &Path) -> Result<(), Failure> {
    let mut version = cosign(home);
    version.args(["version", "--json"]);
    require_version(&capture(version).await.map_err(operational)?)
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
pub(super) async fn initialize() -> Result<tempfile::TempDir, Failure> {
    let dir = private_dir()?;
    let home = private_home(dir.path())?;
    check_version(&home).await?;
    let mut cmd = cosign(&home);
    cmd.arg("initialize");
    capture(cmd).await.map_err(initialize_failure)?;
    // A mirror without trusted_root.json falls back to legacy targets.
    if !trusted_root(&home).is_file() {
        return Err(TRUST_UNAVAILABLE);
    }
    Ok(dir)
}

pub(super) async fn verify(evidence: &Evidence, tag: &str, commit: &str) -> Result<(), Failure> {
    // Use the same bytes for parsing and verification, even on a mutable mount.
    let dir = private_dir()?;
    let home = match &evidence.home {
        Some(home) => home.clone(),
        None => private_home(dir.path())?,
    };
    if let Some(root) = &evidence.root {
        check_version(&home).await?;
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
    let manifest = snapshot(dir.path(), MANIFEST, &evidence.manifest)?;
    let bundle = snapshot(dir.path(), BUNDLE, &evidence.bundle)?;
    let root = match &evidence.root {
        Some(data) => snapshot(dir.path(), "trusted_root.json", data)?,
        None => trusted_root(&home),
    };
    for (event, reference) in [
        ("workflow_run", "refs/heads/main"),
        ("push", &format!("refs/tags/{tag}")),
    ] {
        let cmd = verify_blob(&home, [&bundle, &root, &manifest], event, reference, commit);
        match capture(cmd).await {
            Ok(_) => return Ok(()),
            Err(CommandError::Exited(1)) => continue,
            Err(error) => return Err(operational(error)),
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
        let home = home(dir.path());
        let root = trusted_root(&home);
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
            home: Some(home),
        };
        verify(&evidence, "v0.30.0", &signed.release.commit)
            .await
            .unwrap();
    }

    #[test]
    fn cosign_gets_exactly_the_seven_release_claims() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let cmd = verify_blob(
            Path::new("/home"),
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
        let real = verify_blob(
            home,
            [&bundle, &root, &manifest],
            "workflow_run",
            "refs/heads/main",
            &signed.release.commit,
        );
        let verify = |wrong: &str| {
            let mut cmd = cosign(home);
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
