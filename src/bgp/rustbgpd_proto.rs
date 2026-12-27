//! Generated rustbgpd client stubs (ADR 023).
//!
//! `proto/rustbgpd.proto` (package `rustbgpd.v1`) is the unmodified
//! `rustbgpd.proto` asset of the rustbgpd v0.90.4 release,
//! <https://github.com/lance0/rustbgpd/releases/download/v0.90.4/rustbgpd.proto>,
//! sha256 `1770a65f2f9798c7aec35635efb62ff88fd46f297da564447c7d201432e2f53b`.
//! `proto/rustbgpd.proto.sha256` is that release's checksum asset, and
//! `just proto` checks the file against it offline. To move the pin, download
//! both assets of the new release, run `sha256sum --check --strict` on them, copy
//! both here and update this comment.
//!
//! The minimum supported daemon remains v0.88.0 (`RustBgpdAnnouncer::connect`
//! refuses anything older), so prefixd uses only wire-compatible fields and
//! RPCs that v0.88.0 serves. prefixd never
//! sets `ListRoutesRequest.live_paging`: its route walks rely on the version
//! fence. Peer identity fields are decoded; new optional read-back and replay
//! RPCs remain unused until a change adopts them. The stubs are compiled only
//! when the `bgp-rustbgpd` feature is on, so the GoBGP and rustbgpd backends
//! can coexist.
#[cfg(feature = "bgp-rustbgpd")]
pub mod rustbgpd_pb {
    #![allow(
        clippy::allow_attributes_without_reason,
        reason = "Tonic-generated bindings emit lint attributes without reasons"
    )]
    #![allow(
        clippy::large_enum_variant,
        reason = "Preserve prost-generated oneof value types from the vendored speaker API"
    )]
    tonic::include_proto!("rustbgpd.v1");
}

/// Pins the FlowSpec controller surface `RustBgpdAnnouncer` depends on, so a
/// rustbgpd upgrade that renames or drops part of it fails here instead of in
/// production.
#[cfg(all(test, feature = "bgp-rustbgpd"))]
mod tests {
    use super::rustbgpd_pb as pb;
    use prost::Message;

    #[test]
    fn neighbor_wire_contract_preserves_absent_counts_and_partial_views() {
        // A known zero (field 5) differs from an unavailable sent count.
        let peer = pb::NeighborState::decode(&[0x28, 0, 0xb8, 0x04, 2][..]).unwrap();
        assert_eq!(peer.prefixes_sent, Some(0));
        assert_eq!(peer.rib_status(), pb::NeighborRibStatus::Timeout);
        assert_eq!(pb::NeighborState::default().prefixes_sent, None);
        let session = pb::NegotiatedSessionState::decode(&[0x68, 0][..]).unwrap();
        assert_eq!(session.notification_graceful_restart, Some(false));

        let request = pb::ListNeighborsRequest::decode(&[8, 5, 18, 1, b'a'][..]).unwrap();
        assert_eq!(request.page_size, 5);
        assert_eq!(request.page_token, "a");
        let page = pb::ListNeighborsResponse::decode(&[18, 1, b'b', 24, 9, 32, 3][..]).unwrap();
        assert_eq!(page.next_page_token, "b");
        assert_eq!(page.total_count, 9);
        assert_eq!(page.rib_status(), pb::NeighborRibStatus::Unavailable);

        // NeighborConfig.max_prefixes (field 5, varint) gained presence in 0.90.4
        // without changing the wire encoding: 0.88.0 omits 0/unlimited (None),
        // 0.90.4 distinguishes explicit zero (Some(0)) from unlimited (None).
        let absent = pb::NeighborConfig::decode(&[][..]).unwrap();
        assert_eq!(absent.max_prefixes, None);
        let explicit_zero = pb::NeighborConfig::decode(&[0x28, 0][..]).unwrap();
        assert_eq!(explicit_zero.max_prefixes, Some(0));
        let bounded = pb::NeighborConfig::decode(&[0x28, 100][..]).unwrap();
        assert_eq!(bounded.max_prefixes, Some(100));

        // Renamed fields keep their wire tags: PeerGroupDefinition.md5_password_set
        // (field 21) and BgpLsRouteEntry.raw_descriptor (field 7).
        let group = pb::PeerGroupDefinition::decode(&[0xa8, 1, 1][..]).unwrap();
        assert_eq!(group.md5_password_set, Some(true));
        let bgp_ls = pb::BgpLsRouteEntry::decode(&[0x3a, 2, 0xde, 0xad][..]).unwrap();
        assert_eq!(bgp_ls.raw_descriptor, [0xde, 0xad]);
    }

    #[test]
    fn flowspec_stale_flags_have_distinct_wire_tags() {
        // GR is field 15, LLGR is field 16.
        let gr = pb::FlowSpecRouteEntry::decode(&[0x78, 1][..]).unwrap();
        let llgr = pb::FlowSpecRouteEntry::decode(&[0x80, 1, 1][..]).unwrap();
        assert!(gr.stale && !gr.llgr_stale);
        assert!(llgr.llgr_stale && !llgr.stale);
    }

    #[test]
    fn announcement_contract_is_present() {
        let afi = pb::AddressFamily::Ipv4Flowspec as i32;
        assert_eq!(afi, 3);

        // announce: upsert, and the response reports what changed
        let add = pb::AddFlowSpecRequest {
            afi_safi: afi,
            components: Vec::new(),
            actions: Vec::new(),
            communities: Vec::new(),
            extended_communities: Vec::new(),
            ipv6_extended_communities: Vec::new(),
            rd: String::new(),
            route_targets: Vec::new(),
        };
        assert_eq!(add.afi_safi, afi);
        assert_eq!(pb::FlowSpecInjectOutcome::Created as i32, 1);
        assert_eq!(pb::FlowSpecInjectOutcome::Replaced as i32, 2);
        assert_eq!(pb::FlowSpecInjectOutcome::Unchanged as i32, 3);

        // withdraw: opt-in idempotency, so "already gone" can be treated as drift
        let delete = pb::DeleteFlowSpecRequest {
            afi_safi: afi,
            components: Vec::new(),
            allow_missing: true,
            ..Default::default()
        };
        assert!(delete.allow_missing);
        assert_eq!(pb::FlowSpecDeleteOutcome::Deleted as i32, 1);
        assert_eq!(pb::FlowSpecDeleteOutcome::NotPresent as i32, 2);
    }

    #[test]
    fn reconciliation_views_are_present() {
        let afi = pb::AddressFamily::Ipv6Flowspec as i32;
        assert_eq!(afi, 4);

        // "0.0.0.0" selects the locally injected rules - exactly what was injected,
        // including rules a received candidate currently out-selects.
        let local = pb::ListFlowSpecRequest {
            afi_safi: afi,
            received_peer_address: "0.0.0.0".to_string(),
            advertised_peer_address: String::new(),
            page_size: 0,
            page_token: String::new(),
        };
        assert_eq!(local.received_peer_address, "0.0.0.0");

        // A named peer reads its committed post-export-policy Adj-RIB-Out.
        let advertised = pb::ListFlowSpecRequest {
            afi_safi: afi,
            received_peer_address: String::new(),
            advertised_peer_address: "192.0.2.1".to_string(),
            page_size: 0,
            page_token: String::new(),
        };
        assert_eq!(advertised.advertised_peer_address, "192.0.2.1");

        // Both modes are acknowledged explicitly so neither looks like an empty
        // Loc-RIB.
        let response = pb::ListFlowSpecResponse {
            routes: Vec::new(),
            received_routes: Vec::new(),
            received_view: true,
            advertised_view: true,
            next_page_token: String::new(),
            total_count: 0,
            page_version: None,
        };
        assert!(response.received_view);
        assert!(response.advertised_view);

        // Opt-in paging: page_size 0 asks for the whole view; a nonzero value
        // returns a paged reply with both a version and a total count.
        let paged = pb::ListFlowSpecRequest {
            page_size: 1000,
            page_token: "opaque".into(),
            ..local
        };
        assert_eq!(
            (paged.page_size, paged.page_token.as_str()),
            (1000, "opaque")
        );
        assert!(response.next_page_token.is_empty() && response.total_count == 0);
    }

    #[test]
    fn blackhole_contract_is_present() {
        assert_eq!(pb::AddressFamily::Ipv4Unicast as i32, 1);
        assert_eq!(pb::AddressFamily::Ipv6Unicast as i32, 2);

        // upsert keyed on (prefix, prefix_length, path_id), reporting its outcome
        let add = pb::AddPathRequest {
            prefix: "192.0.2.1".into(),
            prefix_length: 32,
            next_hop: "192.0.2.66".into(),
            as_path: Vec::new(),
            origin: 0,
            local_pref: None,
            med: None,
            communities: vec![0xFFFF_029A],
            extended_communities: Vec::new(),
            large_communities: Vec::new(),
            path_id: 0,
        };
        assert_eq!(add.path_id, 0);
        let add_reply = pb::AddPathResponse {
            outcome: pb::PathInjectOutcome::Unchanged as i32,
        };
        assert_eq!(add_reply.outcome, 3);

        // allow_missing: a missing path is OK with NOT_PRESENT, not NOT_FOUND
        let delete = pb::DeletePathRequest {
            prefix: add.prefix,
            prefix_length: 32,
            path_id: 0,
            allow_missing: true,
            ..Default::default()
        };
        assert!(delete.allow_missing);
        assert_eq!(delete.prefix_length, 32);
        let delete_reply = pb::DeletePathResponse {
            outcome: pb::PathDeleteOutcome::NotPresent as i32,
        };
        assert_eq!(delete_reply.outcome, 2);

        // "0.0.0.0" selects retained local injections; the view is paged.
        let list = pb::ListRoutesRequest {
            neighbor_address: "0.0.0.0".into(),
            afi_safi: 1,
            page_size: 100,
            page_token: String::new(),
            ..Default::default()
        };
        assert_eq!(list.neighbor_address, "0.0.0.0");
        let page = pb::ListRoutesResponse {
            routes: Vec::new(),
            next_page_token: String::new(),
            total_count: 0,
            page_version: Some(pb::RoutePageVersion {
                epoch: 1,
                generation: 1,
            }),
            selection_release: None,
        };
        assert!(page.next_page_token.is_empty());
    }

    #[test]
    fn controller_clients_are_generated() {
        use tonic::transport::Channel;
        fn assert_client<T>(_: fn(Channel) -> T) {}

        assert_client(pb::injection_service_client::InjectionServiceClient::new);
        assert_client(pb::rib_service_client::RibServiceClient::new);
        assert_client(pb::neighbor_service_client::NeighborServiceClient::new);
    }
}
