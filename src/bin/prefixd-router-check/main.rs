//! A one-shot router observation, independent of controller state.
mod netconf;
mod observation;
#[cfg(test)]
mod tests;

use std::{io::Read, net::IpAddr, path::PathBuf, process::ExitCode, time::Duration};

use clap::Parser;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::timeout;

/// Check Junos programming, not packet delivery. Use a dedicated read-only login.
#[derive(Parser)]
struct Args {
    /// Router and SSH settings (JSON).
    #[arg(long)]
    config: PathBuf,
    /// Array of expected rules (JSON, 1 to 512).
    #[arg(long)]
    rules: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    router: IpAddr,
    user: String,
    key: String,
    known_hosts: String,
    peer: IpAddr,
    local: IpAddr,
    profile: String,
}

impl Config {
    fn valid(&self) -> bool {
        let safe = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
        self.profile == "vjunos-router-25.4R1.12"
            && self.peer != self.local
            && self.peer.is_ipv4()
            && self.local.is_ipv4()
            && !self.user.is_empty()
            && !self.user.starts_with('-')
            && self.user.bytes().all(safe)
            && [&self.key, &self.known_hosts]
                .iter()
                .all(|p| p.starts_with('/') && p.bytes().all(|b| safe(b) || b == b'/'))
    }
}

#[derive(Deserialize)]
struct Rule {
    dst_prefix: Option<IpNet>,
    protocol: Option<u8>,
    dst_ports: Option<Vec<u16>>,
    action_type: Option<String>,
    #[serde(flatten)]
    extra: serde_json::Map<String, Value>,
}

impl Rule {
    fn selector(&self) -> Option<observation::Selector> {
        let dst = self.dst_prefix?;
        let &[port] = self.dst_ports.as_deref()? else {
            return None;
        };
        if dst.prefix_len() != dst.max_prefix_len()
            || self.protocol != Some(17)
            || port == 0
            || self.action_type.as_deref() != Some("discard")
            || !self.extra.is_empty()
        {
            return None;
        }
        Some(observation::Selector {
            host: dst.addr(),
            protocol: self.protocol,
            port: Some(port),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Installed,
    Pending,
    Refused,
    Missing,
    Unknown,
    Unsupported,
}

#[derive(Serialize)]
struct Row {
    rule: usize,
    state: State,
    reason: &'static str,
}

type Check<T> = Result<T, &'static str>;

fn input<T: serde::de::DeserializeOwned>(path: PathBuf) -> Option<T> {
    let mut bytes = Vec::new();
    let n = std::fs::File::open(path)
        .ok()?
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .ok()?;
    if n > 1_048_576 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn report(rules: &[Rule], result: Check<observation::Snapshot>, json: bool) -> ExitCode {
    let mut code = 0;
    let mut rows = Vec::with_capacity(rules.len());
    let requests: Vec<_> = rules.iter().map(Rule::selector).collect();
    if let Ok(snapshot) = &result {
        for family in 0..2 {
            if requests.iter().flatten().any(|key| key.family() == family) {
                let version = if family == 0 { 4 } else { 6 };
                match snapshot.skipped(family, &requests) {
                    Ok([discard, police]) => {
                        eprintln!("IPv{version} skipped: discard={discard} police={police}")
                    }
                    Err(reason) => eprintln!("IPv{version} skipped: unknown ({reason})"),
                }
            }
        }
    }
    for (i, request) in requests.into_iter().enumerate() {
        let (state, reason) = match (request, &result) {
            (None, _) => (State::Unsupported, "outside_profile"),
            (_, Err(reason)) => (State::Unknown, *reason),
            (Some(key), Ok(snapshot)) => snapshot.lookup(key),
        };
        code = code.max(match state {
            State::Installed => 0,
            State::Refused | State::Missing => 1,
            _ => 2,
        });
        rows.push(Row {
            rule: i + 1,
            state,
            reason,
        });
    }
    if json {
        println!("{}", serde_json::to_string(&rows).unwrap());
    } else {
        println!("RULE  STATE         REASON");
        for row in rows {
            println!(
                "{:<5} {:13} {}",
                row.rule,
                format!("{:?}", row.state).to_lowercase(),
                row.reason
            );
        }
    }
    ExitCode::from(code)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(e) if !e.use_stderr() => e.exit(),
        Err(_) => {
            eprintln!("Usage: prefixd-router-check --config FILE --rules FILE [--json]");
            return ExitCode::from(3);
        }
    };
    let (Some(cfg), Some(rules)) = (
        input::<Config>(args.config).filter(Config::valid),
        input::<Vec<Rule>>(args.rules).filter(|r| (1..=512).contains(&r.len())),
    ) else {
        eprintln!("Invalid configuration or rule file");
        return ExitCode::from(3);
    };
    let Ok(Ok(mut connection)) =
        timeout(Duration::from_secs(10), netconf::Session::connect(&cfg)).await
    else {
        eprintln!("NETCONF connection failed");
        return ExitCode::from(3);
    };
    let result = timeout(
        Duration::from_secs(20),
        observation::observe(&mut connection, &cfg),
    )
    .await
    .unwrap_or(Err("timeout"));
    report(&rules, result, args.json)
}
