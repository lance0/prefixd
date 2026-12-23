//! A one-shot router observation. The reader never connects to the controller.
mod netconf;
mod observation;
#[path = "../shared/router_rules.rs"]
mod router_rules;
#[cfg(test)]
mod tests;

use std::{io::Read, net::IpAddr, path::PathBuf, process::ExitCode, time::Duration};

use clap::Parser;
use ipnet::IpNet;
use jiff::Timestamp;
use router_rules::{Expected, LiveRules};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::timeout;

/// Check Junos programming, not packet delivery. Use a dedicated read-only login.
#[derive(Parser)]
struct Args {
    /// Router and SSH settings (JSON).
    #[arg(long)]
    config: PathBuf,
    /// JSON rule file (1 to 512) or - for prefixdctl mitigations list --router-check.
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
    #[serde(skip_serializing_if = "Option::is_none")]
    mitigation_id: Option<uuid::Uuid>,
    state: State,
    reason: &'static str,
}

type Check<T> = Result<T, &'static str>;

fn input<T: serde::de::DeserializeOwned>(path: PathBuf) -> Option<T> {
    decode(std::fs::File::open(path).ok()?)
}

fn decode<T: serde::de::DeserializeOwned>(reader: impl Read) -> Option<T> {
    let mut bytes = Vec::new();
    let n = reader.take(1_048_577).read_to_end(&mut bytes).ok()?;
    if n > 1_048_576 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn verdicts(
    requests: &[Option<observation::Selector>],
    live: Option<&LiveRules>,
    result: &Check<observation::Snapshot>,
    checked_at: Timestamp,
) -> (Vec<Row>, ExitCode) {
    let mut code = 0;
    let mut rows = Vec::with_capacity(requests.len());
    for (i, &request) in requests.iter().enumerate() {
        let rule = live.map(|list| &list.rules[i]);
        let (state, reason) = match (request, result) {
            _ if rule.is_some_and(|r| r.expires_at <= checked_at) => (State::Unknown, "expired"),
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
            mitigation_id: rule.map(|r| r.mitigation_id),
            state,
            reason,
        });
    }
    (rows, ExitCode::from(code))
}

fn report(
    requests: &[Option<observation::Selector>],
    live: Option<&LiveRules>,
    result: &Check<observation::Snapshot>,
    [started, finished]: [Timestamp; 2],
    emit: impl FnOnce(Vec<Row>),
) -> Check<ExitCode> {
    if let Some(list) = live {
        list.check_time(finished)?;
    }
    // A clock adjustment must not revive a row already expired at read start.
    let (rows, code) = verdicts(requests, live, result, started.max(finished));
    // Keep every selector in the comparison: Junos may still hold an expired rule.
    if let Ok(snapshot) = result {
        for family in 0..2 {
            if requests.iter().flatten().any(|key| key.family() == family) {
                let version = if family == 0 { 4 } else { 6 };
                match snapshot.skipped(family, requests) {
                    Ok([discard, police]) => {
                        eprintln!("IPv{version} skipped: discard={discard} police={police}")
                    }
                    Err(reason) => eprintln!("IPv{version} skipped: unknown ({reason})"),
                }
            }
        }
    }
    emit(rows);
    Ok(code)
}

fn print_rows(rows: Vec<Row>, json: bool) {
    if json {
        println!("{}", serde_json::to_string(&rows).unwrap());
    } else {
        if rows.first().is_some_and(|r| r.mitigation_id.is_some()) {
            print!("{:<38}", "MITIGATION ID");
        }
        println!("RULE  STATE         REASON");
        for row in rows {
            if let Some(id) = row.mitigation_id {
                print!("{id}  ");
            }
            println!(
                "{:<5} {:13} {}",
                row.rule,
                format!("{:?}", row.state).to_lowercase(),
                row.reason
            );
        }
    }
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
    exit_code(check(args).await)
}

fn exit_code(result: Check<ExitCode>) -> ExitCode {
    match result {
        Ok(code) => code,
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::from(3)
        }
    }
}

async fn check(args: Args) -> Check<ExitCode> {
    let cfg = input::<Config>(args.config)
        .filter(Config::valid)
        .ok_or("Invalid configuration")?;
    let live: Option<LiveRules> =
        if args.rules.as_os_str() == "-" {
            Some(decode(std::io::stdin().lock()).ok_or(
                "Expected a live rule list from prefixdctl mitigations list --router-check",
            )?)
        } else {
            None
        };
    let emit = |rows| print_rows(rows, args.json);
    let received = Timestamp::now();
    let requests: Vec<_> = if let Some(list) = &live {
        list.validate(received)?;
        eprintln!(
            "POP {} listed at {}",
            list.pop,
            prefixd::time::rfc3339(list.listed_at)
        );
        if list.rules.is_empty() {
            return Err("no live rules to check");
        }
        list.rules
            .iter()
            .map(|r| match r.expected {
                Expected::Unsupported => None,
                Expected::UdpDiscard { host, port } => Some(observation::Selector {
                    host,
                    protocol: Some(17),
                    port: Some(port.get()),
                }),
            })
            .collect()
    } else {
        input::<Vec<Rule>>(args.rules)
            .filter(|r| (1..=512).contains(&r.len()))
            .ok_or("Invalid rule file")?
            .iter()
            .map(Rule::selector)
            .collect()
    };
    if let Some(list) = &live
        && list
            .rules
            .iter()
            .zip(&requests)
            .all(|(r, key)| key.is_none() || r.expires_at <= received)
    {
        return report(
            &requests,
            Some(list),
            &Err("outside_profile"),
            [received, Timestamp::now()],
            emit,
        );
    }
    let mut connection = timeout(Duration::from_secs(10), netconf::Session::connect(&cfg))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or("NETCONF connection failed")?;
    let started = Timestamp::now();
    if let Some(list) = &live {
        list.check_time(started)?;
    }
    let result = timeout(
        Duration::from_secs(20),
        observation::observe(&mut connection, &cfg),
    )
    .await
    .unwrap_or(Err("timeout"));
    report(
        &requests,
        live.as_ref(),
        &result,
        [started.max(received), Timestamp::now()],
        emit,
    )
}
