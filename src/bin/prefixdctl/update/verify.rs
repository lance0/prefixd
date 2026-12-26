//! Verify immutable release evidence before printing any operator instructions.
use super::{LIMIT, OutputFormat, version};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{ExitCode, Stdio},
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

#[path = "verify/apply.rs"]
pub(crate) mod apply;
#[path = "verify/bridge.rs"]
mod bridge;
#[path = "verify/compose.rs"]
mod compose;
#[path = "verify/configuration.rs"]
mod configuration;
#[path = "verify/database.rs"]
mod database;
#[path = "verify/helper.rs"]
pub(crate) mod helper;
#[path = "verify/host.rs"]
mod host;
#[path = "verify/images.rs"]
mod images;
#[path = "verify/journal.rs"]
mod journal;
#[path = "verify/plan.rs"]
pub(crate) mod plan;
#[path = "verify/policy.rs"]
mod policy;
#[path = "verify/rollback.rs"]
mod rollback;
#[path = "verify/runtime.rs"]
mod runtime;
#[path = "verify/signature.rs"]
mod signature;

const MANIFEST: &str = "prefixd-release-manifest.json";
const BUNDLE: &str = "prefixd-release-manifest.sigstore.json";
const REPO: &str = "lance0/prefixd";

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Stable release tag, including the leading v
    #[arg(long)]
    to: String,
    /// Installed stable version without a leading v
    #[arg(long)]
    from_version: String,
    /// Read the manifest and bundle locally instead of downloading them
    #[arg(long)]
    bundle_dir: Option<PathBuf>,
    /// Independent Sigstore trusted_root.json for offline verification
    #[arg(long, requires = "bundle_dir")]
    trusted_root: Option<PathBuf>,
    /// Independent JSON object mapping release tags to full source commit IDs
    #[arg(long, requires = "bundle_dir")]
    tags: Option<PathBuf>,
    /// Shared by the target and source. Offline selection waits for local evidence.
    #[arg(skip)]
    trust: std::sync::Arc<tokio::sync::OnceCell<signature::Trust>>,
}

#[derive(Serialize)]
struct Report {
    status: &'static str,
    reason: &'static str,
    signature: &'static str,
    tag: &'static str,
    hop: &'static str,
    schema: String,
    speaker: String,
    platform: String,
    host: String,
    plan: Vec<String>,
}

impl Report {
    fn new() -> Self {
        Self {
            status: "not checked",
            reason: "",
            signature: "not checked",
            tag: "not checked",
            hop: "not checked",
            schema: "unknown".into(),
            speaker: "unknown".into(),
            platform: "unknown".into(),
            host: "unknown".into(),
            plan: Vec::new(),
        }
    }

    fn print(&self, format: OutputFormat) {
        if matches!(format, OutputFormat::Json) {
            println!(
                "{}",
                serde_json::to_string(self).expect("serializable verification report")
            );
            return;
        }
        println!("{}: {}", self.status, self.reason);
        println!(
            "Signature: {}\nTag: {}\nHop: {}\nSchema: {}\nSpeaker: {}\nPlatform: {}\nHost: {}",
            self.signature, self.tag, self.hop, self.schema, self.speaker, self.platform, self.host
        );
        for step in &self.plan {
            println!("{step}");
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    Refused(&'static str),
    Incomplete(&'static str),
    Operational(&'static str),
    Transport,
    Usage,
}
use Failure::*;

impl Failure {
    fn outcome(self) -> (u8, &'static str, &'static str) {
        match self {
            Refused(reason) => (7, "refused", reason),
            Incomplete(reason) => (8, "incomplete verification", reason),
            Operational(reason) => (1, "error", reason),
            Transport => (3, "error", "release download failed in transport"),
            Usage => (2, "usage", "expected --to vX.Y.Z and --from-version A.B.C"),
        }
    }
}

// Never relay child output or stderr: even a diagnostic can include credentials.
#[derive(Debug, PartialEq, Eq)]
enum CommandError {
    Missing,
    Unavailable,
    Output,
    TimedOut,
    Exited(i32),
    Crashed,
}

const COMMAND_LIMIT: Duration = Duration::from_secs(20);

async fn capture(cmd: Command) -> Result<Vec<u8>, CommandError> {
    capture_with(cmd, COMMAND_LIMIT, None).await
}

async fn capture_with(
    mut cmd: Command,
    limit: Duration,
    diagnostics: Option<&mut Vec<u8>>,
) -> Result<Vec<u8>, CommandError> {
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if diagnostics.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => CommandError::Missing,
            _ => CommandError::Unavailable,
        })?;
    let mut pipe = child
        .stdout
        .take()
        .expect("piped stdout")
        .take(LIMIT as u64 + 1);
    timeout(limit, async {
        let mut bytes = Vec::new();
        let read_stdout = async {
            pipe.read_to_end(&mut bytes)
                .await
                .map_err(|_| CommandError::Output)?;
            if bytes.len() > LIMIT {
                return Err(CommandError::Output);
            }
            Ok(())
        };
        let read_stderr = async {
            if let Some(buffer) = diagnostics {
                const MAX: usize = 64 * 1024;
                child
                    .stderr
                    .take()
                    .expect("piped stderr")
                    .take(MAX as u64 + 1)
                    .read_to_end(buffer)
                    .await
                    .map_err(|_| CommandError::Output)?;
                if buffer.len() > MAX {
                    return Err(CommandError::Output);
                }
            }
            Ok(())
        };
        tokio::try_join!(read_stdout, read_stderr)?;
        match child.wait().await.ok().and_then(|status| status.code()) {
            Some(0) => Ok(bytes),
            Some(code) => Err(CommandError::Exited(code)),
            None => Err(CommandError::Crashed),
        }
    })
    .await
    .map_err(|_| CommandError::TimedOut)?
}

fn local(path: &Path) -> Option<Vec<u8>> {
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= LIMIT && !bytes.is_empty()).then_some(bytes)
}

fn independent(dir: &Path, path: Option<&Path>) -> Option<Vec<u8>> {
    let path = path?.canonicalize().ok()?;
    if path.starts_with(dir.canonicalize().ok()?) {
        return None;
    }
    local(&path)
}

fn release_http() -> Result<reqwest::Client, Failure> {
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .user_agent("prefixdctl")
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::limited(4))
        .build()
        .map_err(|_| Operational("cannot initialize release HTTPS client"))
}

async fn download(request: reqwest::RequestBuilder) -> Result<Vec<u8>, Failure> {
    let mut response = request.send().await.map_err(|_| Transport)?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(Refused("release manifest or signature missing"));
    }
    if !response.status().is_success() {
        return Err(Operational("release server returned an error"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Transport)? {
        if chunk.len() > LIMIT - bytes.len() {
            return Err(Refused("release evidence exceeds 1 MiB"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

struct Evidence {
    manifest: Vec<u8>,
    bundle: Vec<u8>,
    root: Option<Vec<u8>>,
    commit: Option<String>,
    trust: std::sync::Arc<tokio::sync::OnceCell<signature::Trust>>,
}

impl Evidence {
    async fn load(args: &Args, tag: &str) -> Result<Self, Failure> {
        if let Some(dir) = &args.bundle_dir {
            let manifest =
                local(&dir.join(MANIFEST)).ok_or(Refused("missing or invalid release manifest"))?;
            let bundle =
                local(&dir.join(BUNDLE)).ok_or(Refused("missing or invalid signature bundle"))?;
            let root = independent(dir, args.trusted_root.as_deref()).ok_or(Incomplete(
                "supply --trusted-root outside the release directory",
            ))?;
            let commit = independent(dir, args.tags.as_deref()).and_then(|data| {
                let mut tags: std::collections::BTreeMap<String, String> =
                    serde_json::from_slice(&data).ok()?;
                tags.remove(tag)
            });
            return Ok(Self {
                manifest,
                bundle,
                root: Some(root),
                commit,
                trust: args.trust.clone(),
            });
        }
        args.trust.get_or_try_init(signature::initialize).await?;
        let http = release_http()?;
        let base = format!("https://github.com/{REPO}/releases/download/{tag}");
        let (manifest, bundle) = tokio::try_join!(
            download(http.get(format!("{base}/{MANIFEST}"))),
            download(http.get(format!("{base}/{BUNDLE}")))
        )?;
        #[derive(Deserialize)]
        struct Commit {
            sha: String,
        }
        let url = format!("https://api.github.com/repos/{REPO}/commits/refs/tags/{tag}");
        let commit = download(http.get(url))
            .await
            .ok()
            .and_then(|data| serde_json::from_slice::<Commit>(&data).ok())
            .map(|c| c.sha);
        Ok(Self {
            manifest,
            bundle,
            root: None,
            commit,
            trust: args.trust.clone(),
        })
    }
}

fn binding(commit: Option<&str>, signed: &str, offline: bool) -> Result<(), Failure> {
    let Some(commit) = commit.filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return Err(Incomplete(if offline {
            "cannot confirm tag-to-commit mapping; supply independent --tags"
        } else {
            "cannot confirm tag-to-commit mapping with GitHub; retry the lookup"
        }));
    };
    if commit != signed {
        return Err(Refused("tag resolves to a different commit"));
    }
    Ok(())
}

async fn authenticate(
    args: &Args,
    tag: &str,
    report: &mut Report,
) -> Result<policy::Manifest, Failure> {
    report.signature = "not verified";
    let evidence = Evidence::load(args, tag).await?;
    let manifest = policy::parse(&evidence.manifest, tag).map_err(Refused)?;
    signature::verify(&evidence, tag, &manifest.release.commit).await?;
    report.signature = "verified";
    let result = binding(
        evidence.commit.as_deref(),
        &manifest.release.commit,
        args.bundle_dir.is_some(),
    );
    report.tag = match result {
        Ok(()) => "verified",
        Err(Refused(_)) => "mismatch",
        Err(_) => "unconfirmed",
    };
    result?;
    Ok(manifest)
}

fn hop<'a>(manifest: &'a policy::Manifest, from: &str) -> Result<&'a policy::Upgrade, Failure> {
    manifest
        .upgrades
        .iter()
        .find(|u| u.from == from)
        .ok_or(Refused("no signed direct upgrade from this version"))
}

fn versions(args: &Args) -> Result<(), Failure> {
    let from = version(&args.from_version).ok_or(Usage)?;
    let to = args.to.strip_prefix('v').and_then(version).ok_or(Usage)?;
    if from >= to {
        return Err(Refused("target version must increase"));
    }
    Ok(())
}

async fn check(
    args: &Args,
    report: &mut Report,
    controller: &crate::Client,
) -> Result<(), Failure> {
    versions(args)?;
    let manifest = authenticate(args, &args.to, report).await?;
    report.hop = "unlisted";
    let upgrade = hop(&manifest, &args.from_version)?;
    report.hop = "listed";
    let m = &upgrade.migration;
    report.schema = format!("{} → {} ({})", m.schema_before, m.schema_after, m.kind);
    host::observe(args, controller, &manifest, upgrade, report).await;
    report.plan = host::plan(&manifest, upgrade);
    Ok(())
}

pub(crate) async fn run(args: Args, format: OutputFormat, controller: &crate::Client) -> ExitCode {
    let mut report = Report::new();
    let (code, status, reason) = match check(&args, &mut report, controller).await {
        Ok(()) => (
            7,
            "manual only",
            "no signed image-only Compose qualification",
        ),
        Err(error) => error.outcome(),
    };
    report.status = status;
    report.reason = reason;
    report.print(format);
    ExitCode::from(code)
}

#[test]
fn unconfirmed_tag_names_only_the_available_recovery_path() {
    for offline in [true, false] {
        let Err(Incomplete(reason)) = binding(None, "", offline) else {
            panic!("unknown tag should be incomplete")
        };
        assert_eq!(reason.contains("--tags"), offline);
        assert_eq!(reason.contains("GitHub"), !offline);
    }
}
