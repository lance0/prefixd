use super::{CliError, Client, OutputFormat, history::emit, human_text};
use ipnet::IpNet;
use serde::Deserialize;
use std::io::{BufRead, BufReader};

#[path = "inventory/netbox.rs"]
mod netbox;

#[derive(clap::Subcommand)]
pub(super) enum Import {
    /// Preview a tagged NetBox inventory, or publish with --output
    Netbox(netbox::Args),
}

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// Build inventory.yaml from an external source
    #[command(subcommand)]
    Import(Import),
    /// List announced address space outside all customer prefixes
    Coverage {
        /// One announced IPv4 or IPv6 prefix per line
        #[arg(long, value_name = "FILE")]
        prefixes: String,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Deserialize)]
struct Inventory {
    customers: Vec<Customer>,
}

#[derive(Deserialize)]
struct Customer {
    prefixes: Vec<IpNet>,
}

// Both unions are sorted and disjoint. Split only a partially covered block:
// a fully missing block is already the largest possible gap at this boundary.
fn subtract(net: IpNet, owned: &[IpNet], gaps: &mut Vec<IpNet>) {
    let start = owned.partition_point(|p| p.broadcast() < net.network());
    let owned = &owned[start..];
    match owned.first() {
        Some(p) if p.contains(&net) => {}
        Some(p) if net.contains(p) => {
            for half in net.subnets(net.prefix_len() + 1).unwrap() {
                subtract(half, owned, gaps);
            }
        }
        _ => gaps.push(net),
    }
}

pub(super) async fn run(
    client: &Client,
    command: Command,
    format: OutputFormat,
) -> Result<(), CliError> {
    let (prefixes, json) = match command {
        Command::Import(Import::Netbox(args)) => return netbox::run(client, args, format).await,
        Command::Coverage { prefixes, json } => (prefixes, json),
    };
    let name = human_text(&prefixes);
    let file = std::fs::File::open(&prefixes).map_err(|e| format!("{name}: {e}"))?;
    let modified = file
        .metadata()
        .and_then(|m| m.modified())
        .map_err(|e| format!("{name}: {e}"))?;
    let mut announced = Vec::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let number = index + 1;
        let line = line.map_err(|e| format!("{name}:{number}: {e}"))?;
        let text = line.split('#').next().unwrap().trim();
        if text.is_empty() {
            continue;
        }
        let prefix = text
            .parse::<IpNet>()
            .map_err(|_| format!("{name}:{number}: invalid IPv4 or IPv6 prefix"))?;
        if prefix != prefix.trunc() {
            return Err(format!("{name}:{number}: prefix has host bits set").into());
        }
        announced.push(prefix);
    }
    if announced.is_empty() {
        return Err(format!("{name}: no announced prefixes").into());
    }

    let inventory: Inventory = client.get("/v1/config/inventory").await?;
    let owned = IpNet::aggregate(
        &inventory
            .customers
            .into_iter()
            .flat_map(|c| c.prefixes)
            .collect(),
    );
    let mut gaps = Vec::new();
    for net in IpNet::aggregate(&announced) {
        subtract(net, &owned, &mut gaps);
    }
    let age_seconds = modified
        .elapsed()
        .map_err(|_| format!("{name}: modification time is in the future"))?
        .as_secs();
    if json || matches!(format, OutputFormat::Json) {
        let report =
            serde_json::json!({"file": prefixes, "age_seconds": age_seconds, "uncovered": gaps});
        emit(&format!("{report}\n"))?;
    } else {
        emit(&format!("{name} (age: {age_seconds}s)\n"))?;
        if gaps.is_empty() {
            emit("All announced prefixes are covered.\n")?;
        } else {
            emit("Uncovered:\n")?;
            for gap in &gaps {
                if !emit(&format!("{gap}\n"))? {
                    break;
                }
            }
        }
    }
    if !gaps.is_empty() {
        return Err(CliError::failure("incomplete customer inventory coverage"));
    }
    Ok(())
}
