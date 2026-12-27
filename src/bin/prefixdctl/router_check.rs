//! Unlike the public listing, this command must not print a partial page.
use super::{ALL_PAGE_LIMIT, CliError, Client, Page, Paging, emit, fetch};
use crate::router_rules::{Expected, LiveRule, LiveRules, Schema, valid_pop};
use ipnet::IpNet;
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;
use std::{num::NonZeroU16, time::Duration};
use uuid::Uuid;

#[derive(Deserialize)]
struct Health {
    mode: String,
    pop: String,
    status: String,
}

// Require the current list's explicit nulls. In particular, a missing
// withdrawal_pending means the ledger was not read, not that it was empty.
#[derive(Deserialize)]
pub(super) struct Candidate {
    mitigation_id: Uuid,
    pop: String,
    status: String,
    origin_mode: Value,
    withdrawal_pending: Value,
    expires_at: Timestamp,
    dst_prefix: String,
    protocol: Value,
    dst_ports: Vec<u16>,
    action_type: String,
    rate_bps: Value,
    src_prefix: Value,
    src_ports: Vec<u16>,
    fragment: Value,
    packet_length: Value,
    tcp_flags: Value,
    #[serde(default)]
    icmp_type: Value,
    #[serde(default)]
    icmp_code: Value,
    vpn_scope: Option<Value>,
    dscp: Option<Value>,
    blackhole: Option<Value>,
}

impl Candidate {
    fn expected(&self) -> Expected {
        if self.action_type == "discard"
            && self.protocol == 17
            && self.rate_bps.is_null()
            && self.dscp.is_none()
            && self.blackhole.is_none()
            && self.vpn_scope.is_none()
            && self.src_prefix.is_null()
            && self.src_ports.is_empty()
            && self.fragment.is_null()
            && self.packet_length.is_null()
            && self.tcp_flags.is_null()
            && self.icmp_type.is_null()
            && self.icmp_code.is_null()
            && let Ok(dst) = self.dst_prefix.parse::<IpNet>()
            && dst.prefix_len() == dst.max_prefix_len()
            && let [port] = self.dst_ports[..]
            && let Some(port) = NonZeroU16::new(port)
        {
            Expected::UdpDiscard {
                host: dst.addr(),
                port,
            }
        } else {
            Expected::Unsupported
        }
    }
}

page_parser!(parse, mitigations, Candidate);

async fn read(client: &Client) -> Result<LiveRules, CliError> {
    let health: Health = client.get("/v1/health/detail").await?;
    if health.mode != "enforced" || !matches!(health.status.as_str(), "healthy" | "degraded") {
        return Err("router check requires an active enforced controller".into());
    }
    if !valid_pop(&health.pop) {
        return Err("invalid controller POP".into());
    }
    let path = format!(
        "/v1/mitigations?status=active,escalated&pop={}&limit={ALL_PAGE_LIMIT}",
        urlencoding::encode(&health.pop)
    );
    let listed_at = Timestamp::now();
    let page = fetch(client, &path, parse).await?;
    if page.next()?.is_some() {
        return Err("more mitigation pages exist; refusing a partial router check".into());
    }
    let now = Timestamp::now();
    let rules = page
        .rows
        .into_iter()
        .filter(|row| {
            row.pop == health.pop
                && matches!(row.status.as_str(), "active" | "escalated")
                && row.origin_mode == "enforced"
                && row.withdrawal_pending.is_null()
                && row.expires_at > now
        })
        .map(|row| LiveRule {
            mitigation_id: row.mitigation_id,
            expires_at: row.expires_at,
            expected: row.expected(),
        })
        .collect();
    let list = LiveRules {
        schema: Schema::V1,
        pop: health.pop,
        listed_at,
        rules,
    };
    list.validate(now)?;
    Ok(list)
}

pub(crate) async fn run(client: &Client) -> Result<(), CliError> {
    let list = tokio::time::timeout(Duration::from_secs(30), read(client))
        .await
        .map_err(|_| "router check listing timed out")??;
    let mut json = serde_json::to_string(&list).map_err(|_| "cannot encode router check list")?;
    json.push('\n');
    if !emit(&json)? {
        return Err("router check pipe closed".into());
    }
    Ok(())
}
