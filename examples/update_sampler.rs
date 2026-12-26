//! Read the local injection view over one Unix channel for test-update-apply.py.
//! Starting a separate gRPC client for every observation can itself cause gaps.
use hyper_util::rt::TokioIo;
use prefixd::bgp::rustbgpd_pb::{ListFlowSpecRequest, rib_service_client::RibServiceClient};
use serde::Serialize;
use std::{collections::BTreeMap, fs, io::Write, time::Duration};
use tokio::{net::UnixStream, time};
use tonic::transport::{Channel, Endpoint};

#[derive(Serialize)]
struct Lease {
    owner: String,
    incarnation: u64,
    sequence: u64,
    remaining_ms: u32,
}

async fn sample(client: &mut RibServiceClient<Channel>) -> Option<BTreeMap<String, Lease>> {
    let reply = client
        .list_flow_spec_routes(ListFlowSpecRequest {
            received_peer_address: "0.0.0.0".into(),
            ..Default::default()
        })
        .await
        .ok()?
        .into_inner();
    if !reply.received_view || !reply.next_page_token.is_empty() {
        return None;
    }
    let mut routes = BTreeMap::new();
    for entry in reply.received_routes {
        let route = entry.route?;
        let prefix = route.components.into_iter().find(|c| c.r#type == 1)?.prefix;
        let generation = route.lease_generation?;
        let lease = Lease {
            owner: route.injection_owner,
            incarnation: generation.incarnation,
            sequence: generation.sequence,
            remaining_ms: route.lease_remaining_ms?,
        };
        if lease.owner.is_empty() || routes.insert(prefix, lease).is_some() {
            return None;
        }
    }
    Some(routes)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let channel = Endpoint::from_static("http://speaker.invalid")
        .timeout(Duration::from_secs(3))
        .connect_with_connector_lazy(tower::service_fn(|_| async {
            UnixStream::connect("/run/rustbgpd/grpc.sock")
                .await
                .map(TokioIo::new)
        }));
    let mut client = RibServiceClient::new(channel);
    let mut out = fs::File::create("/out/samples.txt")?;
    loop {
        let routes = sample(&mut client).await;
        let uptime = fs::read_to_string("/proc/uptime")?;
        let seconds = uptime
            .split_whitespace()
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing uptime"))?;
        writeln!(out, "{seconds}\t{}", serde_json::to_string(&routes)?)?;
        time::sleep(Duration::from_millis(40)).await;
    }
}
