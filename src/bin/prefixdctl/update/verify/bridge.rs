//! Host-side protocol to the temporary upgrade helper container.
//!
//! Every long-lived helper process is a `docker exec -i` child. Closing its
//! stdin, or dropping it, ends the helper; every wait is bounded and reaps the
//! child so a killed or resumed attempt cannot leave a helper behind.
use super::compose::docker;
use super::helper;
use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, Command},
    sync::mpsc,
    time::timeout,
};
use uuid::Uuid;

const CONTAINER: &str = "upgrade helper container is unavailable";
const SPAWN: &str = "upgrade helper could not start";
const INPUT: &str = "upgrade helper input was rejected";
const PROTOCOL: &str = "upgrade helper sent an unexpected reply";
const EXIT: &str = "upgrade helper exited before completing";
const TIMEOUT: &str = "upgrade helper timed out";
const IO: &str = "upgrade helper connection failed";
const WRITE_LIMIT: Duration = Duration::from_secs(5);
const REAP_LIMIT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeaseSpec {
    pub seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_boot_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HelperRequest {
    pub owner: String,
    pub lease: Option<LeaseSpec>,
    pub copy_ms: u64,
    pub migration_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReportRequest {
    pub owner: String,
    pub check_intent: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ObservedLease {
    pub incarnation: u64,
    pub sequence: u64,
    pub remaining_ms: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Prepared {
    pub lease: Option<ObservedLease>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SpeakerReport {
    pub lease: Option<ObservedLease>,
    pub boot_ms: u64,
    pub leased_rules: u64,
    pub unleased_rules: u64,
    pub expired_rules: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rehearsal {
    pub backup: String,
    pub copy_ms: u64,
    pub migrate_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HoldEvent {
    Waiting,
    Fenced,
    Held,
    Space { required: u64 },
    CopyReady,
    Copied,
    UnfencedCopy,
    NotCopied,
    Released,
}

pub(super) fn valid_container(container: &str) -> bool {
    !container.is_empty()
        && container.len() <= 128
        && !container.starts_with('-')
        && container
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn command(container: &str, args: &[&str]) -> Result<Command, &'static str> {
    if !valid_container(container) {
        return Err(CONTAINER);
    }
    let mut cmd = docker();
    cmd.args(["exec", "-i"]);
    #[cfg(unix)]
    cmd.process_group(0);
    if super::plan::lab()
        && let Some(value) = env::var_os("PREFIXD_UPDATE_LAB")
    {
        let mut assignment = OsString::from("PREFIXD_UPDATE_LAB=");
        assignment.push(value);
        cmd.arg("-e").arg(assignment);
        #[cfg(all(debug_assertions, feature = "test-utils"))]
        if args == ["hold"]
            && let Ok(fault) = env::var("PREFIXD_UPDATE_COPY_FAULT")
        {
            cmd.arg("-e")
                .arg(format!("PREFIXD_UPDATE_COPY_FAULT={fault}"));
        }
    }
    cmd.arg(container)
        .args(["prefixdctl", "upgrade-helper"])
        .args(args);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    Ok(cmd)
}

struct Protocol {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
}

impl Protocol {
    fn spawn(container: &str, args: &[&str]) -> Result<Self, &'static str> {
        let mut cmd = command(container, args)?;
        let mut child = cmd.spawn().map_err(|_| SPAWN)?;
        let stdin = child.stdin.take().ok_or(SPAWN)?;
        let stdout = child.stdout.take().ok_or(SPAWN)?;
        let stderr = child.stderr.take().ok_or(SPAWN)?;
        // Only the helper's fixed error boundary is safe to relay. Docker
        // diagnostics can contain endpoint credentials and environment data.
        let diagnostic = tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            let mut last = None;
            while let Ok(Some(line)) = lines.next_line().await {
                last = Some(line);
            }
            if let Some(reason) = last
                .as_deref()
                .and_then(|s| s.strip_prefix(helper::DIAGNOSTIC))
            {
                use std::io::Write;
                let _ = writeln!(std::io::stderr().lock(), "Upgrade helper: {reason}");
            }
        });
        let (tx, lines) = mpsc::channel(16);
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) => break,
                    Ok(_) => {
                        let text = line.trim_end_matches(['\r', '\n']).to_owned();
                        if tx.send(text).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = diagnostic.await;
        });
        Ok(Self {
            child,
            stdin: Some(stdin),
            lines,
        })
    }

    async fn write(&mut self, text: &str) -> Result<(), &'static str> {
        let stdin = self.stdin.as_mut().ok_or(INPUT)?;
        timeout(WRITE_LIMIT, async {
            stdin.write_all(text.as_bytes()).await.map_err(|_| IO)?;
            stdin.write_all(b"\n").await.map_err(|_| IO)?;
            stdin.flush().await.map_err(|_| IO)
        })
        .await
        .map_err(|_| TIMEOUT)??;
        Ok(())
    }

    async fn line(&mut self, limit: Duration) -> Result<String, &'static str> {
        match timeout(limit, self.lines.recv()).await {
            Ok(Some(line)) => Ok(line),
            Ok(None) => Err(EXIT),
            Err(_) => Err(TIMEOUT),
        }
    }

    async fn exit(&mut self, limit: Duration) -> Result<(), &'static str> {
        let outcome = {
            let lines = &mut self.lines;
            let child = &mut self.child;
            timeout(limit, async {
                if lines.recv().await.is_some() {
                    return Err(PROTOCOL);
                }
                child.wait().await.map_err(|_| EXIT)
            })
            .await
        };
        self.stdin.take();
        match outcome {
            Ok(Ok(status)) if status.success() => Ok(()),
            Ok(Ok(_)) => Err(EXIT),
            Ok(Err(error)) => {
                self.terminate().await;
                Err(error)
            }
            Err(_) => {
                self.terminate().await;
                Err(TIMEOUT)
            }
        }
    }

    async fn terminate(&mut self) {
        self.stdin.take();
        let _ = timeout(REAP_LIMIT, self.child.kill()).await;
        let _ = timeout(REAP_LIMIT, self.child.wait()).await;
    }
}

impl Drop for Protocol {
    fn drop(&mut self) {
        // Child has kill_on_drop; closing stdin first gives hold/watch EOF.
        self.stdin.take();
    }
}

fn parse_event(line: &str) -> Result<HoldEvent, &'static str> {
    match line {
        "waiting" => Ok(HoldEvent::Waiting),
        "fenced" => Ok(HoldEvent::Fenced),
        "held" => Ok(HoldEvent::Held),
        "copy ready" => Ok(HoldEvent::CopyReady),
        "copied" => Ok(HoldEvent::Copied),
        "copied without fence" => Ok(HoldEvent::UnfencedCopy),
        "not copied" => Ok(HoldEvent::NotCopied),
        "unknown" => Err("Copy outcome unknown. Do not start a controller; rerun apply."),
        "released" => Ok(HoldEvent::Released),
        other => match other.strip_prefix("space ") {
            Some(bytes) => {
                let required: u64 = bytes.parse().map_err(|_| PROTOCOL)?;
                Ok(HoldEvent::Space { required })
            }
            None => Err(PROTOCOL),
        },
    }
}

fn parse_generation(line: &str) -> Result<ObservedLease, &'static str> {
    let mut parts = line.split_whitespace();
    if parts.next() != Some("generation") {
        return Err(PROTOCOL);
    }
    let incarnation: u64 = parts
        .next()
        .ok_or(PROTOCOL)?
        .parse()
        .map_err(|_| PROTOCOL)?;
    let sequence: u64 = parts
        .next()
        .ok_or(PROTOCOL)?
        .parse()
        .map_err(|_| PROTOCOL)?;
    let remaining_ms: u32 = parts
        .next()
        .ok_or(PROTOCOL)?
        .parse()
        .map_err(|_| PROTOCOL)?;
    if parts.next().is_some() {
        return Err(PROTOCOL);
    }
    Ok(ObservedLease {
        incarnation,
        sequence,
        remaining_ms,
    })
}

pub(crate) async fn prepare(
    container: &str,
    request: &HelperRequest,
    limit: Duration,
) -> Result<Prepared, &'static str> {
    let mut protocol = Protocol::spawn(container, &["prepare"])?;
    let result = async {
        let encoded = serde_json::to_string(request).map_err(|_| INPUT)?;
        protocol.write(&encoded).await?;
        if protocol.line(limit).await? != "prepared" {
            return Err(PROTOCOL);
        }
        let lease = if request.lease.is_some() {
            Some(parse_generation(&protocol.line(limit).await?)?)
        } else {
            None
        };
        protocol.exit(limit).await?;
        Ok(Prepared { lease })
    }
    .await;
    if result.is_err() {
        protocol.terminate().await;
    }
    result
}

pub(crate) struct Hold {
    protocol: Protocol,
}

impl Hold {
    pub(crate) async fn start(
        container: &str,
        request: &HelperRequest,
    ) -> Result<Self, &'static str> {
        let mut protocol = Protocol::spawn(container, &["hold"])?;
        let encoded = serde_json::to_string(request).map_err(|_| INPUT)?;
        if let Err(error) = protocol.write(&encoded).await {
            protocol.terminate().await;
            return Err(error);
        }
        Ok(Self { protocol })
    }

    pub(crate) async fn resume(
        container: &str,
        request: &HelperRequest,
        limit: Duration,
    ) -> Result<Self, &'static str> {
        let mut protocol = Protocol::spawn(container, &["watch"])?;
        let result = async {
            let encoded = serde_json::to_string(request).map_err(|_| INPUT)?;
            protocol.write(&encoded).await?;
            if protocol.line(limit).await? != "watching" {
                return Err(PROTOCOL);
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => Ok(Self { protocol }),
            Err(error) => {
                protocol.terminate().await;
                Err(error)
            }
        }
    }

    pub(crate) async fn next(&mut self, limit: Duration) -> Result<HoldEvent, &'static str> {
        let line = self.protocol.line(limit).await?;
        parse_event(&line)
    }

    pub(crate) async fn space(&mut self, free: u64) -> Result<(), &'static str> {
        self.protocol.write(&format!("space {free}")).await
    }

    pub(crate) async fn copy(&mut self) -> Result<(), &'static str> {
        self.protocol.write("copy").await
    }

    pub(crate) async fn release(&mut self, limit: Duration) -> Result<(), &'static str> {
        self.protocol.write("release").await?;
        match self.next(limit).await? {
            HoldEvent::Released => Ok(()),
            _ => Err(PROTOCOL),
        }
    }

    pub(crate) async fn ready(&mut self, limit: Duration) -> Result<(), &'static str> {
        if self.protocol.write("ready").await.is_err() {
            // The watch may already have ended cleanly at its cutoff.
            match self.protocol.child.try_wait() {
                Ok(Some(status)) if status.success() => {
                    self.protocol.stdin.take();
                    return Ok(());
                }
                Ok(Some(_)) => {
                    self.protocol.stdin.take();
                    return Err(EXIT);
                }
                _ => {}
            }
        }
        self.protocol.stdin.take();
        self.protocol.exit(limit).await
    }

    // Non-blocking watcher health: true means the helper exited successfully
    // (the hold reached its cutoff or the caller already sent ready).
    pub(crate) fn try_wait(&mut self) -> Result<bool, &'static str> {
        if self.protocol.lines.try_recv().is_ok() {
            return Err(PROTOCOL);
        }
        match self.protocol.child.try_wait() {
            Ok(Some(status)) => {
                self.protocol.stdin.take();
                if status.success() {
                    Ok(true)
                } else {
                    Err(EXIT)
                }
            }
            Ok(None) => Ok(false),
            Err(_) => Err(EXIT),
        }
    }

    pub(crate) async fn close(mut self, limit: Duration) -> Result<(), &'static str> {
        self.protocol.stdin.take();
        self.protocol.exit(limit).await
    }
}

pub(crate) async fn report(
    container: &str,
    owner: &str,
    check_intent: bool,
    limit: Duration,
) -> Result<SpeakerReport, &'static str> {
    if owner.is_empty() {
        return Err(INPUT);
    }
    let mut protocol = Protocol::spawn(container, &["report"])?;
    let result = async {
        let encoded = serde_json::to_string(&ReportRequest {
            owner: owner.to_owned(),
            check_intent,
        })
        .map_err(|_| INPUT)?;
        protocol.write(&encoded).await?;
        let line = protocol.line(limit).await?;
        let body = line.strip_prefix("report ").ok_or(PROTOCOL)?;
        let report: SpeakerReport = serde_json::from_str(body).map_err(|_| PROTOCOL)?;
        protocol.exit(limit).await?;
        Ok(report)
    }
    .await;
    if result.is_err() {
        protocol.terminate().await;
    }
    result
}

pub(crate) async fn rehearse(
    postgres: &str,
    backup_parent: &Path,
    helper_container: &str,
) -> Result<Rehearsal, &'static str> {
    let (backup, copy_ms, migrate_ms) =
        helper::execute_rehearsal(postgres, backup_parent, helper_container).await?;
    Ok(Rehearsal {
        backup,
        copy_ms,
        migrate_ms,
    })
}

pub(crate) async fn cleanup_rehearsal(
    postgres: &str,
    backup_parent: &Path,
) -> Result<(), &'static str> {
    helper::cleanup_rehearsal(postgres, backup_parent).await
}

pub(crate) fn has_rehearsal(parent: &Path) -> Result<bool, &'static str> {
    helper::has_rehearsal(parent)
}

pub(crate) fn backup_parent() -> Result<PathBuf, &'static str> {
    super::database::ensure_backup_parent()
}

pub(crate) fn data_directory(major: u64) -> Option<&'static str> {
    super::database::data_directory(major)
}

pub(crate) async fn container_free(postgres_id: &str, data_directory: &str) -> Option<u64> {
    super::database::container_free(postgres_id, data_directory).await
}

pub(crate) fn boot_ms() -> Result<u64, &'static str> {
    helper::boot_ms()
}

pub(crate) fn copy_name() -> Result<String, &'static str> {
    helper::copy_name()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_events_accept_only_helper_vocabulary() {
        assert_eq!(parse_event("copy ready"), Ok(HoldEvent::CopyReady));
        assert_eq!(parse_event("not copied"), Ok(HoldEvent::NotCopied));
        assert_eq!(
            parse_event("unknown"),
            Err("Copy outcome unknown. Do not start a controller; rerun apply.")
        );
        assert_eq!(parse_event("copy"), Err(PROTOCOL));
        assert_eq!(parse_event("space"), Err(PROTOCOL));
        assert_eq!(parse_event("space -1"), Err(PROTOCOL));
    }

    #[test]
    fn report_request_round_trips_and_rejects_unknown_fields() {
        let request = ReportRequest {
            owner: "owner".into(),
            check_intent: true,
        };
        let encoded = serde_json::to_string(&request).unwrap();
        assert_eq!(
            serde_json::from_str::<ReportRequest>(&encoded)
                .unwrap()
                .owner,
            "owner"
        );
        assert!(
            serde_json::from_str::<ReportRequest>(
                r#"{"owner":"owner","check_intent":true,"extra":1}"#
            )
            .is_err()
        );
    }
}
