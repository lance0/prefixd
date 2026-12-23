//! Both injection batch RPCs share one ordered, restartable page contract.
use std::collections::{HashMap, HashSet};

use prost::Message;
use tonic::Code;

use super::{RustBgpdAnnouncer, decode_export, encode_components, invalid};
use crate::bgp::{
    EXPORT_PAGE_ROWS, ExportRead, FlowSpecWriter, MAX_EXPORT_KEYS, PeerExport, rustbgpd_pb as pb,
};
use crate::domain::FlowSpecNlri;
use crate::error::{PrefixdError, Result};

const PAGE_SIZE: u32 = EXPORT_PAGE_ROWS as u32;

struct Entry<K> {
    key: Option<K>,
    found: bool,
    peers: Vec<pb::PathExportDispositionEntry>,
    error_code: Option<String>,
}

// Keep key failures cloneable for duplicate input positions. Never forward
// the daemon's free-form error text to evidence consumers.
type Outcome = std::result::Result<Option<Vec<PeerExport>>, String>;

#[derive(Default)]
struct Walk {
    outcomes: Vec<Outcome>,
    addresses: HashSet<String>,
    tokens: HashSet<String>,
}

impl Walk {
    fn append<K: PartialEq>(&mut self, keys: &[K], entries: Vec<Entry<K>>) -> Result<()> {
        let mut cost = 0;
        // rustbgpd lists each key once per page; only a page's first entry
        // may continue the key the previous page split.
        for (position, entry) in entries.into_iter().enumerate() {
            cost += entry.peers.len().max(1);
            if cost > PAGE_SIZE as usize {
                return Err(invalid("oversized export page"));
            }
            let key = entry.key.ok_or_else(|| invalid("missing export key"))?;
            let next = self.outcomes.len();
            if keys.get(next) == Some(&key) {
                self.addresses.clear();
                if let Some(code) = entry.error_code {
                    if entry.found || !entry.peers.is_empty() || code.is_empty() {
                        return Err(invalid("malformed export key error"));
                    }
                    self.outcomes
                        .push(Err(format!("rustbgpd rejected export key: {code}")));
                    continue;
                }
                if !entry.found {
                    if !entry.peers.is_empty() {
                        return Err(invalid("absent export key has peers"));
                    }
                    self.outcomes.push(Ok(None));
                    continue;
                }
                self.outcomes
                    .push(Ok(Some(Vec::with_capacity(entry.peers.len()))));
            } else if position > 0
                || next == 0
                || keys[next - 1] != key
                || !entry.found
                || entry.error_code.is_some()
                || entry.peers.is_empty()
                || self.addresses.is_empty()
            {
                return Err(invalid("out-of-order or inconsistent export key"));
            }
            let Some(Ok(Some(peers))) = self.outcomes.last_mut() else {
                return Err(invalid("invalid export continuation"));
            };
            for row in entry.peers {
                let peer = decode_export(row)?;
                if !self.addresses.insert(peer.peer_address.clone()) {
                    return Err(invalid("repeated export peer"));
                }
                peers.push(peer);
            }
        }
        if cost == 0 {
            return Err(invalid("empty export page"));
        }
        Ok(())
    }

    fn finish(self, expected: usize) -> Result<Vec<Outcome>> {
        if self.outcomes.len() != expected {
            return Err(invalid("export walk ended before all keys were read"));
        }
        // include_configured gives every found key the same ordered roster,
        // including scoped peers. Delivery progress may differ between keys.
        let mut found = self
            .outcomes
            .iter()
            .filter_map(|r| r.as_ref().ok()?.as_ref());
        if let Some(first) = found.next() {
            for peers in found {
                if !peers
                    .iter()
                    .map(|p| &p.peer_address)
                    .eq(first.iter().map(|p| &p.peer_address))
                {
                    return Err(invalid("inconsistent export peer rosters"));
                }
            }
        }
        Ok(self.outcomes)
    }
}

async fn batch<
    K: PartialEq + Message,
    F: Future<Output = std::result::Result<(Vec<Entry<K>>, String), tonic::Status>>,
>(
    operation: &'static str,
    inputs: impl ExactSizeIterator<Item = Result<K>>,
    page: impl Fn(std::sync::Arc<Vec<K>>, String) -> F,
) -> Result<Vec<ExportRead>> {
    if !(1..=MAX_EXPORT_KEYS).contains(&inputs.len()) {
        return Err(PrefixdError::InvalidRequest(format!(
            "{operation} requires 1 to {MAX_EXPORT_KEYS} keys"
        )));
    }
    // Wire keys contain no maps. Encoding the canonical fields captures the
    // exact match identity (including VPN RD) without a second key schema.
    let mut unique = Vec::with_capacity(inputs.len());
    let mut seen = HashMap::with_capacity(inputs.len());
    let mut positions = Vec::with_capacity(inputs.len());
    for key in inputs {
        positions.push(key.map(|key| {
            let next = unique.len();
            let index = *seen.entry(key.encode_to_vec()).or_insert(next);
            if index == next {
                unique.push(key);
            }
            (index, index == next)
        }));
    }
    let unique = std::sync::Arc::new(unique);
    let mut walk = Walk::default();
    let mut token = String::new();
    let mut aborts = super::ReadAborts::new(operation);
    while !unique.is_empty() {
        let (entries, next) = match page(unique.clone(), token).await {
            Ok(response) => response,
            Err(status) if status.code() == Code::Aborted && aborts.count == 0 => {
                aborts.count += 1;
                walk = Walk::default();
                token = String::new();
                continue;
            }
            Err(status) => return Err(aborts.rpc_error(&status)),
        };
        walk.append(&unique, entries)?;
        if next.is_empty() {
            break;
        }
        if !walk.tokens.insert(next.clone()) {
            return Err(invalid("repeated export page token"));
        }
        token = next;
    }
    let mut outcomes = walk.finish(unique.len())?;
    aborts.recovered = true;
    let mut results = Vec::with_capacity(positions.len());
    // In reverse order, the first occurrence can move its result; only
    // subsequent uses of the same key need a copy.
    for position in positions.into_iter().rev() {
        results.push(position.and_then(|(i, first)| {
            let outcome = if first {
                outcomes.pop().expect("one outcome per unique key")
            } else {
                outcomes[i].clone()
            };
            outcome.map_err(PrefixdError::Internal)
        }));
    }
    results.reverse();
    Ok(results)
}

pub(super) async fn blackhole_batch(
    speaker: &RustBgpdAnnouncer,
    prefixes: &[ipnet::IpNet],
) -> Result<Vec<ExportRead>> {
    const OP: &str = "BatchListPathExportDispositions";
    // rustbgpd masks host bits, so encode the network address: two inputs
    // it treats as one key must deduplicate here, or it refuses the batch.
    let inputs = prefixes.iter().map(|prefix| {
        Ok(pb::LeasedPathKey {
            prefix: prefix.network().to_string(),
            prefix_length: prefix.prefix_len().into(),
            path_id: 0,
        })
    });
    batch(OP, inputs, |keys, token| async move {
        let response = speaker
            .call(OP, || {
                let request = pb::BatchListPathExportDispositionsRequest {
                    keys: keys.to_vec(),
                    page_size: PAGE_SIZE,
                    page_token: token.clone(),
                    include_configured: true,
                };
                async move {
                    pb::injection_service_client::InjectionServiceClient::new(
                        speaker.channel.clone(),
                    )
                    .batch_list_path_export_dispositions(speaker.request(request))
                    .await
                }
            })
            .await?;
        Ok((
            response
                .routes
                .into_iter()
                .map(|r| Entry {
                    key: r.key,
                    found: r.found,
                    peers: r.peers,
                    error_code: r.error.map(|e| e.code),
                })
                .collect(),
            response.next_page_token,
        ))
    })
    .await
}

pub(super) async fn flowspec_batch(
    speaker: &RustBgpdAnnouncer,
    nlris: &[&FlowSpecNlri],
) -> Result<Vec<ExportRead>> {
    const OP: &str = "BatchListFlowSpecExportDispositions";
    let inputs = nlris.iter().copied().map(move |nlri| {
        let (afi_safi, components) = encode_components(nlri, crate::bgp::is_return_shape(nlri))?;
        speaker.register_scope(nlri.scope.as_ref())?;
        let rd = nlri
            .scope
            .as_ref()
            .map_or_else(String::new, |scope| scope.rd().to_owned());
        Ok(pb::LeasedFlowSpecKey {
            afi_safi,
            components,
            rd,
        })
    });
    batch(OP, inputs, |keys, token| async move {
        let response = speaker
            .call(OP, || {
                let request = pb::BatchListFlowSpecExportDispositionsRequest {
                    keys: keys.to_vec(),
                    page_size: PAGE_SIZE,
                    page_token: token.clone(),
                    include_configured: true,
                };
                async move {
                    pb::injection_service_client::InjectionServiceClient::new(
                        speaker.channel.clone(),
                    )
                    .batch_list_flow_spec_export_dispositions(speaker.request(request))
                    .await
                }
            })
            .await?;
        Ok((
            response
                .rules
                .into_iter()
                .map(|r| Entry {
                    key: r.key,
                    found: r.found,
                    peers: r.peers,
                    error_code: r.error.map(|e| e.code),
                })
                .collect(),
            response.next_page_token,
        ))
    })
    .await
}
