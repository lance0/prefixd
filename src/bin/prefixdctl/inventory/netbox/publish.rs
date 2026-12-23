use super::super::super::{protection_loss_or_http_error, reload_retry_command};
use super::{Args, CliError, Client, Inventory, OutputFormat, Value, previous};
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
    time::Duration,
};
use tempfile::NamedTempFile;

fn stage(dir: &Path, text: &str) -> io::Result<NamedTempFile> {
    let mut temp = tempfile::Builder::new()
        .prefix(".inventory-")
        .tempfile_in(dir)?;
    temp.write_all(text.as_bytes())?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

#[cfg(test)]
#[test]
fn interrupted_publication_never_exposes_partial_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("inventory.yaml");
    let old = "customers: []\n";
    std::fs::write(&target, old).unwrap();
    let new = "customers:\n  - customer_id: lab\n    name: Example\n    prefixes: []\n";
    let mut staged = stage(dir.path(), new).unwrap();
    staged.as_file_mut().set_len(15).unwrap();
    drop(staged);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), old);
    stage(dir.path(), new).unwrap().persist(&target).unwrap();
    assert_eq!(std::fs::read_to_string(target).unwrap(), new);
}

async fn verify(client: &Client, text: &str) -> Result<(), CliError> {
    let running: Inventory = client.get("/v1/config/inventory").await?;
    let (disk, _) = Inventory::from_yaml(text).map_err(|_| "cannot verify inventory")?;
    if serde_json::to_vec(&running).unwrap() != serde_json::to_vec(&disk).unwrap() {
        return Err(
            "running inventory differs from disk; check the target and directory mount".into(),
        );
    }
    Ok(())
}

async fn reload(client: &Client, text: &str) -> Result<Option<CliError>, CliError> {
    let resp = client
        .post_response("/v1/config/reload", &serde_json::json!({}))
        .await?;
    if resp.status().is_client_error() && resp.status() != reqwest::StatusCode::REQUEST_TIMEOUT {
        return Ok(Some(
            protection_loss_or_http_error(
                resp,
                client,
                OutputFormat::Table,
                |digest| reload_retry_command(client, OutputFormat::Table, digest),
                None,
            )
            .await,
        ));
    }
    if !resp.status().is_success() {
        return Err("controller did not acknowledge reload".into());
    }
    let body: Value = resp.json().await.map_err(|_| "invalid reload response")?;
    if !body["reloaded"]
        .as_array()
        .is_some_and(|items| items.iter().any(|v| v == "inventory"))
    {
        return Err("controller did not report an inventory reload".into());
    }
    verify(client, text).await?;
    Ok(None)
}

pub(super) async fn write(
    client: &Client,
    args: &Args,
    old: Option<&str>,
    text: &str,
    unchanged: bool,
) -> Result<(), CliError> {
    let target = &args.file;
    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let io_error =
        |e: io::Error| format!("inventory publication failed: {e}; check disk before retrying");
    let directory = File::open(dir).map_err(io_error)?;
    directory
        .try_lock()
        .map_err(|_| "cannot lock inventory directory; exclude concurrent writers")?;
    let online = args.additions_only || args.reload;
    let timeout = Duration::from_secs(30);
    if online {
        tokio::time::timeout(
            timeout,
            verify(client, old.ok_or("reload requires an existing file")?),
        )
        .await
        .map_err(|_| "controller inventory check timed out")??;
    }
    if previous(target)?.as_deref() != old {
        return Err("inventory changed during import; preview again".into());
    }
    if unchanged && old.is_some() {
        eprintln!("inventory unchanged");
        return Ok(());
    }
    let candidate = stage(dir, text).map_err(io_error)?;
    let backup = if let Some(old) = old {
        let (_, path) = stage(dir, old)
            .and_then(|f| f.keep().map_err(|e| e.error))
            .map_err(io_error)?;
        directory.sync_all().map_err(io_error)?;
        eprintln!("previous inventory saved at {path:?}");
        candidate.persist(target).map_err(|e| io_error(e.error))?;
        Some(path)
    } else {
        candidate
            .persist_noclobber(target)
            .map_err(|e| io_error(e.error))?;
        None
    };
    directory.sync_all().map_err(io_error)?;
    if online {
        match tokio::time::timeout(timeout, reload(client, text)).await {
            Ok(Ok(None)) => eprintln!("inventory reloaded and verified"),
            Ok(Ok(Some(mut refusal))) => {
                if previous(target)?.as_deref() != Some(text) {
                    return Err(
                        "file changed after refusal; reconcile disk and running inventory".into(),
                    );
                }
                std::fs::rename(backup.unwrap(), target).map_err(io_error)?;
                directory.sync_all().map_err(io_error)?;
                refusal.message = format!(
                    "previous inventory restored; re-publish the reviewed file offline before any confirmation\n{refusal}"
                );
                return Err(refusal);
            }
            other => {
                let mut error = other
                    .unwrap_or_else(|_| Err("reload timed out".into()))
                    .unwrap_err();
                error.message = format!(
                    "reload uncertain: {error}; candidate left on disk, reconcile before retrying"
                );
                return Err(error);
            }
        }
    } else {
        eprintln!("published inventory without reload");
    }
    Ok(())
}
