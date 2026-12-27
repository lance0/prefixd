use super::super::super::{
    http_error_from_body, protection_loss_or_http_error, reload_retry_command, response_error,
    response_json,
};
use super::{Args, CliError, Client, Inventory, OutputFormat, Value, previous};
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
    time::Duration,
};
use tempfile::NamedTempFile;

fn stage(
    dir: &Path,
    text: &str,
    original: Option<&std::fs::Metadata>,
) -> io::Result<NamedTempFile> {
    let mut temp = tempfile::Builder::new()
        .prefix(".inventory-")
        .tempfile_in(dir)?;
    temp.write_all(text.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
        let file = temp.as_file();
        let mut mode = 0o644;
        if let Some(old) = original {
            let new = file.metadata()?;
            let uid = (new.uid() != old.uid()).then_some(old.uid());
            let gid = (new.gid() != old.gid()).then_some(old.gid());
            if uid.is_some() || gid.is_some() {
                fchown(file, uid, gid).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "cannot preserve inventory owner {} and group {}: {e}",
                            old.uid(),
                            old.gid()
                        ),
                    )
                })?;
            }
            mode = old.mode() & 0o7777;
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        if file.metadata()?.mode() & 0o7777 != mode {
            return Err(io::Error::other("cannot preserve inventory permissions"));
        }
    }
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
    let mut staged = stage(dir.path(), new, None).unwrap();
    staged.as_file_mut().set_len(15).unwrap();
    drop(staged);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), old);
    stage(dir.path(), new, None)
        .unwrap()
        .persist(&target)
        .unwrap();
    assert_eq!(std::fs::read_to_string(target).unwrap(), new);
}

async fn verify(client: &Client, text: &str) -> Result<(), CliError> {
    let redirects = client.redirect_count();
    let resp = client
        .request(reqwest::Method::GET, "/v1/config/inventory")
        .send()
        .await
        .map_err(|e| client.request_failed(e, redirects))?;
    if resp.status() == reqwest::StatusCode::FORBIDDEN {
        return Err(admin_required());
    }
    if !resp.status().is_success() {
        return Err(response_error(resp, client.credential()).await);
    }
    let running: Inventory = response_json(resp).await?;
    let (disk, _) = Inventory::from_yaml(text).map_err(|_| "cannot verify inventory")?;
    if serde_json::to_vec(&running).unwrap() != serde_json::to_vec(&disk).unwrap() {
        return Err(
            "running inventory differs from disk; check the target and directory mount".into(),
        );
    }
    Ok(())
}

fn admin_required() -> CliError {
    CliError::new(
        super::ExitCategory::Auth,
        "403 Forbidden: use an Admin credential for inventory verification and reload, not the Operator token in .prefixd/cli.token, or omit --reload for offline publication",
    )
}

async fn reload(client: &Client, text: &str) -> Result<Option<CliError>, CliError> {
    let resp = client
        .post_change_response("/v1/config/reload", &serde_json::json!({}))
        .await?;
    if resp.status() == reqwest::StatusCode::FORBIDDEN {
        return Ok(Some(admin_required()));
    }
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
    // A 503 with one of these codes proves the reload published nothing:
    // standby and fence_lost come from fence checks before publication;
    // storage_unavailable (also used for InvalidStoredSafelist) comes from the
    // storage/safelist reads before publication; lookup_unavailable comes from
    // API-token lookup before the handler. Nothing fallible follows the
    // publication point, and audit failures do not change the response.
    if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_default();
        if matches!(
            body["code"].as_str(),
            Some("standby" | "fence_lost" | "storage_unavailable" | "lookup_unavailable")
        ) {
            return Ok(Some(http_error_from_body(client, status, &body)));
        }
        return Err("controller did not acknowledge reload".into());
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
    let timeout = Duration::from_secs(30);
    if args.reload {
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
    let metadata = old
        .map(|_| target.metadata())
        .transpose()
        .map_err(io_error)?;
    let candidate = stage(dir, text, metadata.as_ref()).map_err(io_error)?;
    if let Some(old) = old {
        let mut path = target.clone();
        path.add_extension("bak");
        if let Some(base) = &args.base
            && path.exists()
            && base.canonicalize().map_err(io_error)? == path.canonicalize().map_err(io_error)?
        {
            return Err("move the manual base away from the inventory backup path".into());
        }
        stage(dir, old, metadata.as_ref())
            .map_err(io_error)?
            .persist(&path)
            .map_err(|e| io_error(e.error))?;
        directory.sync_all().map_err(io_error)?;
        eprintln!("previous inventory saved at {path:?}");
        candidate.persist(target).map_err(|e| io_error(e.error))?;
    } else {
        candidate
            .persist_noclobber(target)
            .map_err(|e| io_error(e.error))?;
    }
    directory.sync_all().map_err(io_error)?;
    if args.reload {
        match tokio::time::timeout(timeout, reload(client, text)).await {
            Ok(Ok(None)) => eprintln!("inventory reloaded and verified"),
            Ok(Ok(Some(mut refusal))) => {
                if previous(target)?.as_deref() != Some(text) {
                    return Err(
                        "file changed after refusal; reconcile disk and running inventory".into(),
                    );
                }
                stage(dir, old.unwrap(), metadata.as_ref())
                    .map_err(io_error)?
                    .persist(target)
                    .map_err(|e| io_error(e.error))?;
                directory.sync_all().map_err(io_error)?;
                let hint = if refusal.category == super::ExitCategory::ProtectionLossUnconfirmed {
                    "; re-publish the reviewed file offline before any confirmation"
                } else {
                    ""
                };
                refusal.message = format!("previous inventory restored{hint}\n{refusal}");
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
