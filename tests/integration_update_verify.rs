use serde_json::Value;
use std::{fs, path::Path, process::Command};

const RELEASE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/update");
const TRUST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/update-trust");
const MANIFEST: &str = "prefixd-release-manifest.json";
const BUNDLE: &str = "prefixd-release-manifest.sigstore.json";
const SECRET: &str = "secret-that-must-never-appear";

fn verify(from: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
    cmd.env_remove("PREFIXD_TOKEN_FILE")
        .env_remove("PREFIXD_SESSION_COOKIE")
        .env("PREFIXD_TOKEN", SECRET)
        .env(
            "DATABASE_URL",
            format!("postgres://user:{SECRET}@localhost/db"),
        )
        .args([
            "--api",
            "http://127.0.0.1:0",
            "update",
            "verify",
            "--to",
            "v0.30.0",
            "--from-version",
            from,
        ]);
    cmd
}

fn offline(dir: &Path) -> Command {
    let mut cmd = verify("0.29.1");
    cmd.arg("--bundle-dir")
        .arg(dir)
        .arg("--trusted-root")
        .arg(Path::new(TRUST).join("trusted-root.json"));
    cmd
}

fn tags(cmd: &mut Command) -> &mut Command {
    cmd.arg("--tags").arg(Path::new(TRUST).join("tags.json"))
}

fn output(cmd: &mut Command, exit: i32) -> String {
    let result = cmd.output().unwrap();
    let out = String::from_utf8(result.stdout).unwrap();
    let err = String::from_utf8(result.stderr).unwrap();
    assert!(!out.contains(SECRET) && !err.contains(SECRET));
    assert_eq!(result.status.code(), Some(exit), "{out} {err}");
    out
}

fn refused(cmd: &mut Command, exit: i32) -> Value {
    let value: Value = serde_json::from_str(&output(cmd.args(["-f", "json"]), exit)).unwrap();
    assert_eq!(value["plan"], serde_json::json!([]));
    assert_ne!(value["status"], "manual only");
    value
}

#[test]
fn rejects_non_increasing_versions_and_missing_signature_or_verifier() {
    for from in ["0.30.0", "0.31.0"] {
        assert!(
            refused(&mut verify(from), 7)["reason"]
                .as_str()
                .unwrap()
                .contains("increase")
        );
    }
    let dir = tempfile::tempdir().unwrap();
    fs::copy(Path::new(RELEASE).join(MANIFEST), dir.path().join(MANIFEST)).unwrap();
    assert!(
        refused(&mut offline(dir.path()), 7)["reason"]
            .as_str()
            .unwrap()
            .contains("signature")
    );
    assert!(
        refused(offline(Path::new(RELEASE)).env("PATH", dir.path()), 7)["reason"]
            .as_str()
            .unwrap()
            .contains("cosign 3.1.6")
    );
}

#[test]
fn cannot_bootstrap_trust_from_a_release() {
    let dir = tempfile::tempdir().unwrap();
    for name in [MANIFEST, BUNDLE] {
        fs::copy(Path::new(RELEASE).join(name), dir.path().join(name)).unwrap();
    }
    let root = dir.path().join("root");
    fs::copy(Path::new(TRUST).join("trusted-root.json"), &root).unwrap();
    assert_eq!(
        refused(
            verify("0.29.1")
                .arg("--bundle-dir")
                .arg(dir.path())
                .arg("--trusted-root")
                .arg(root),
            8
        )["status"],
        "incomplete verification"
    );
}

#[test]
#[ignore = "requires independently installed cosign 3.1.6"]
fn recorded_release_and_tampered_copies() {
    let dir = tempfile::tempdir().unwrap();
    let release = Path::new(RELEASE);
    let text = output(tags(&mut offline(release)), 7);
    assert!(text.contains("one_way") && text.contains("27 → 28") && text.contains("manual only"));
    assert!(!text.contains(" up -d"));
    assert_eq!(refused(&mut offline(release), 8)["signature"], "verified");
    let bad_tags = dir.path().join("tags.json");
    fs::write(
        &bad_tags,
        r#"{"v0.30.0":"0000000000000000000000000000000000000000"}"#,
    )
    .unwrap();
    assert_eq!(
        refused(offline(release).arg("--tags").arg(bad_tags), 7)["tag"],
        "unconfirmed"
    );
    let unlisted = &mut verify("0.29.0");
    unlisted
        .arg("--bundle-dir")
        .arg(release)
        .arg("--trusted-root")
        .arg(Path::new(TRUST).join("trusted-root.json"));
    assert_eq!(refused(tags(unlisted), 7)["hop"], "unlisted");
    for name in [MANIFEST, BUNDLE] {
        fs::copy(release.join(name), dir.path().join(name)).unwrap();
    }
    let mut tampered = fs::read(dir.path().join(MANIFEST)).unwrap();
    tampered.push(b' ');
    fs::write(dir.path().join(MANIFEST), tampered).unwrap();
    assert_eq!(
        refused(tags(&mut offline(dir.path())), 7)["signature"],
        "not verified"
    );
    fs::copy(release.join(MANIFEST), dir.path().join(MANIFEST)).unwrap();
    fs::write(dir.path().join(BUNDLE), b"{}").unwrap();
    assert_eq!(
        refused(tags(&mut offline(dir.path())), 7)["signature"],
        "not verified"
    );
}

#[test]
#[ignore = "requires network and independently installed cosign 3.1.6"]
fn published_release() {
    let report: Value =
        serde_json::from_str(&output(verify("0.29.1").args(["-f", "json"]), 7)).unwrap();
    assert_eq!(report["signature"], "verified");
    assert_eq!(report["tag"], "verified");
    assert_eq!(report["hop"], "listed");
    assert_eq!(report["status"], "manual only");
    assert!(report["schema"].as_str().unwrap().contains("one_way"));
}
