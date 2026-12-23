use super::super::{CliError, Client, ExitCategory, OutputFormat, human_text, read_token};
use ipnet::IpNet;
use prefixd::config::{Customer, Inventory};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    env, fs,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

#[path = "netbox/diff.rs"]
mod diff;
#[path = "netbox/map.rs"]
mod map;
#[path = "netbox/pages.rs"]
mod pages;
#[path = "netbox/publish.rs"]
mod publish;
#[cfg(test)]
#[path = "netbox/tests.rs"]
mod tests;

#[derive(Default, Debug, PartialEq)]
struct Snapshot {
    tenants: Vec<Value>,
    prefixes: Vec<Value>,
    addresses: Vec<Value>,
    ranges: Vec<Value>,
    services: Vec<Value>,
}

#[derive(clap::Args)]
pub(in super::super) struct Args {
    /// Previous inventory to compare and, with --output, replace
    #[arg(default_value = "inventory.yaml")]
    file: PathBuf,
    /// Stable installation label for customer and service IDs
    #[arg(long, env = "NETBOX_SOURCE")]
    source: String,
    /// Merge manual customers from a separate inventory
    #[arg(long)]
    base: Option<PathBuf>,
    /// Publish the reviewed inventory instead of previewing
    #[arg(long)]
    output: bool,
    /// Create the first inventory offline; never replace an existing file
    #[arg(long, requires="output", conflicts_with_all=["reload", "additions_only", "accept_removals"])]
    init: bool,
    /// Accept only the reviewed removal digest
    #[arg(long, requires = "output", conflicts_with = "additions_only")]
    accept_removals: Option<String>,
    /// Reload the controller and verify the running inventory
    #[arg(long, requires = "output")]
    pub(in super::super) reload: bool,
    /// Timer mode: hold edits and losses; add --reload for an Admin reload
    #[arg(long, requires = "output")]
    additions_only: bool,
}

fn token() -> Result<String, String> {
    let value = match (
        env::var_os("NETBOX_TOKEN"),
        env::var_os("NETBOX_TOKEN_FILE"),
    ) {
        (Some(raw), None) => read_token(raw.as_encoded_bytes(), "NETBOX_TOKEN")?,
        (None, Some(path)) => {
            let file =
                fs::File::open(path).map_err(|e| format!("cannot open NETBOX_TOKEN_FILE: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let meta = file.metadata().map_err(|e| e.to_string())?;
                if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
                    return Err("use a private regular file (0600) for NETBOX_TOKEN_FILE".into());
                }
            }
            read_token(file, "NETBOX_TOKEN_FILE")?
        }
        _ => return Err("set exactly one of NETBOX_TOKEN_FILE or NETBOX_TOKEN".into()),
    };
    if !value
        .strip_prefix("nbt_")
        .and_then(|s| s.split_once('.'))
        .is_some_and(|(k, v)| !k.is_empty() && !v.is_empty())
    {
        return Err("supply a write-disabled NetBox v2 token".into());
    }
    Ok(value)
}

pub(super) async fn run(client: &Client, args: Args, format: OutputFormat) -> Result<(), CliError> {
    if matches!(format, OutputFormat::Json) {
        return Err("NetBox import requires table output".into());
    }
    if args.source.is_empty()
        || !args
            .source
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("use lowercase letters, digits or hyphens for NETBOX_SOURCE".into());
    }
    let url = env::var("NETBOX_URL").map_err(|_| "set NETBOX_URL to the HTTPS installation URL")?;
    let token = token()?;
    let data = tokio::time::timeout(Duration::from_secs(300), pages::read(&url, &token))
        .await
        .map_err(|_| "NetBox scans exceeded five minutes; retry on a quiet instance")??;
    let (generated, inherited) =
        map::customers(data, &args.source).map_err(|e| e.replace(&token, "[redacted]"))?;
    inherited.report();
    apply(client, &args, &url, generated, &token).await
}

fn parse(text: &str, label: &str) -> Result<Vec<Customer>, String> {
    let (inventory, keys) = Inventory::from_yaml(text).map_err(|e| format!("fix {label}: {e}"))?;
    if !keys.is_empty() {
        return Err(format!("remove unknown keys from {label} before importing"));
    }
    Ok(inventory.customers)
}

fn previous(path: &Path) -> Result<Option<String>, String> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(m) if m.is_file() => fs::read_to_string(path)
            .map(Some)
            .map_err(|e| format!("read inventory: {e}")),
        _ => Err("use a regular inventory file, not a link or directory".into()),
    }
}

// The controller accepts overlapping manual data. An import needs unique keys
// for comparison and unambiguous ownership even for assets outside prefixes.
fn normalize(rows: &mut [Customer]) -> Result<(), String> {
    let mut ids = HashSet::new();
    let mut nets = BTreeMap::new();
    let mut ips = BTreeMap::new();
    rows.sort_by(|a, b| a.customer_id.cmp(&b.customer_id));
    for c in rows {
        let id = &c.customer_id;
        if !ids.insert(id) {
            return Err(format!("remove duplicate customer ID {id:?}"));
        }
        c.prefixes
            .sort_by_cached_key(|s| s.parse::<IpNet>().unwrap());
        for p in &c.prefixes {
            let n = p.parse::<IpNet>().unwrap();
            if n != n.trunc() || nets.insert(n, id).is_some() {
                return Err(format!(
                    "fix noncanonical or duplicate prefix {p} on {id:?}"
                ));
            }
        }
        c.services.sort_by(|a, b| a.service_id.cmp(&b.service_id));
        for s in &mut c.services {
            if !ids.insert(&s.service_id) {
                return Err(format!(
                    "remove duplicate service ID {:?} on {id:?}",
                    s.service_id
                ));
            }
            s.assets
                .sort_by_cached_key(|a| a.ip.parse::<IpAddr>().unwrap());
            for a in &mut s.assets {
                let ip = a.ip.parse::<IpAddr>().unwrap();
                a.ip = ip.to_string();
                if ips.insert(ip, id).is_some() {
                    return Err(format!("remove duplicate asset {ip} on {id:?}"));
                }
            }
            for ports in [&mut s.allowed_ports.tcp, &mut s.allowed_ports.udp] {
                ports.sort_unstable();
                ports.dedup();
            }
        }
    }
    let mut end = None;
    for (net, id) in nets {
        if end.is_some_and(|last| last >= net.network())
            || ips
                .range(net.network()..=net.broadcast())
                .any(|(_, owner)| *owner != id)
        {
            return Err(format!(
                "resolve overlapping ownership of {net} on {id:?} in the inventory"
            ));
        }
        end = Some(net.broadcast());
    }
    Ok(())
}

async fn apply(
    client: &Client,
    args: &Args,
    url: &str,
    mut rows: Vec<Customer>,
    secret: &str,
) -> Result<(), CliError> {
    let old = previous(&args.file)?;
    if args.output && old.is_none() != args.init {
        return Err(if args.init {
            "inventory already exists; omit --init"
        } else {
            "missing inventory; restore the backup or preview before --init"
        }
        .into());
    }
    let mut before = old
        .as_deref()
        .map(|s| parse(s, "previous inventory"))
        .transpose()?
        .unwrap_or_default();
    normalize(&mut before)?;
    let base = args
        .base
        .as_ref()
        .map(fs::read_to_string)
        .transpose()
        .map_err(|e| format!("read manual base: {e}"))?;
    let reserved = format!("nb-{}-", args.source);
    if let Some(text) = &base {
        for c in parse(text, "manual base")? {
            if c.customer_id.starts_with(&reserved)
                || c.services
                    .iter()
                    .any(|s| s.service_id.starts_with(&reserved))
            {
                return Err(format!(
                    "rename IDs starting with {reserved} in manual customer {:?}",
                    c.customer_id
                )
                .into());
            }
            rows.push(c);
        }
    }
    normalize(&mut rows)?;
    let candidate =
        serde_saphyr::to_string(&Inventory::new(rows)).map_err(|_| "cannot encode inventory")?;
    if candidate.contains(secret) {
        return Err("remove credential text from inventory fields".into());
    }
    let after = parse(&candidate, "candidate")?;
    let changes = diff::compare(&before, &after, &reserved);
    eprintln!(
        "NetBox source={} actor={} target={:?}",
        args.source,
        human_text(&env::var("USER").unwrap_or_else(|_| "unknown".into())),
        args.file
    );
    for line in &changes.lines {
        println!("{}", human_text(line).replace(secret, "[redacted]"));
    }
    let mut hash = Sha256::new();
    for part in [
        url,
        &args.source,
        old.as_deref().unwrap_or_default(),
        base.as_deref().unwrap_or_default(),
        &candidate,
    ]
    .into_iter()
    .chain(changes.lines.iter().map(String::as_str))
    {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let digest = hex::encode(hash.finalize());
    if changes.loss && args.accept_removals.as_ref() != Some(&digest) {
        return Err(CliError::new(
            ExitCategory::InventoryHeld,
            format!(
                "inventory held; review the full diff before --output --accept-removals {digest}"
            ),
        ));
    }
    if !changes.loss && args.accept_removals.is_some() {
        return Err("stale removal approval; preview again".into());
    }
    if changes.edit && args.additions_only {
        return Err(CliError::new(
            ExitCategory::InventoryHeld,
            "edits held; review without --additions-only",
        ));
    }
    if !args.output {
        eprintln!("preview only; no file written");
        return Ok(());
    }
    publish::write(
        client,
        args,
        old.as_deref(),
        &candidate,
        changes.lines.is_empty(),
    )
    .await
}
