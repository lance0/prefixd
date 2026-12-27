use async_trait::async_trait;
use std::sync::Arc;
use tokio::sync::RwLock;

use super::{
    AddOutcome, BlackholeInventory, BlackholeRoute, BlackholeRouteRead, BlackholeSpeaker,
    ExportDisposition, ExportObserver, FlowSpecAnnouncer, FlowSpecMatchSupport, FlowSpecReader,
    FlowSpecWriter, InjectionLeases, LeaseGeneration, LeaseObservation, PeerExport, PeerObserver,
    PeerStatus, SessionState,
};
use crate::domain::FlowSpecRule;
use crate::error::{InjectionRefusalReason, PrefixdError, Result};

/// Daemon-side lease table (rustbgpd ADR-0141): one live generation per owner.
#[derive(Debug, Default)]
struct MockLeases {
    incarnation: u64,
    sequence: u64,
    // Tests drive expiry explicitly with expire_lease.
    live: std::collections::HashMap<String, LeaseObservation>,
}

/// Mock announcer for testing
#[derive(Debug, Default)]
pub struct MockAnnouncer {
    rules: Arc<RwLock<Vec<FlowSpecRule>>>,
    mutations: Arc<std::sync::atomic::AtomicUsize>,
    blackholes: RwLock<Vec<BlackholeRoute>>,
    leases: std::sync::Mutex<MockLeases>,
    peers: std::sync::Mutex<Vec<PeerStatus>>,
    /// Test seam: report no ADR 028 match support, like an adapter that has not opted in.
    no_match_support: bool,
    no_vpn_support: bool,
    /// Test seam: export reads for these prefixes return this instead; `Err`
    /// fails the read.
    export_overrides: std::sync::Mutex<ExportOverrides>,
    flowspec_export_overrides: std::sync::Mutex<ExportOverrides<String>>,
    /// Test seam: every export read stalls and never completes.
    pub stall_exports: std::sync::atomic::AtomicBool,
    /// Test seam: advance this clock during the next peer session read.
    #[cfg(test)]
    pub peer_clock_advance:
        std::sync::Mutex<Option<(Arc<crate::clock::ManualClock>, jiff::SignedDuration)>>,
    /// Session reads so far.
    #[cfg(test)]
    pub session_reads: std::sync::atomic::AtomicUsize,
    /// The next session read never answers.
    #[cfg(test)]
    pub stall_sessions: std::sync::atomic::AtomicBool,
    /// Every session read fails.
    #[cfg(test)]
    pub fail_sessions: std::sync::atomic::AtomicBool,
}

type ExportOverrides<K = ipnet::IpNet> =
    std::collections::HashMap<K, std::result::Result<Vec<PeerExport>, String>>;

impl MockAnnouncer {
    pub fn new() -> Self {
        Self {
            rules: Arc::new(RwLock::new(Vec::new())),
            mutations: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            blackholes: RwLock::default(),
            leases: Default::default(),
            peers: std::sync::Mutex::new(vec![PeerStatus {
                name: "mock-peer".to_string(),
                address: "127.0.0.1".to_string(),
                state: SessionState::Established,
                ..PeerStatus::default()
            }]),
            no_match_support: false,
            no_vpn_support: false,
            export_overrides: Default::default(),
            flowspec_export_overrides: Default::default(),
            stall_exports: Default::default(),
            #[cfg(test)]
            peer_clock_advance: Default::default(),
            #[cfg(test)]
            session_reads: Default::default(),
            #[cfg(test)]
            stall_sessions: Default::default(),
            #[cfg(test)]
            fail_sessions: Default::default(),
        }
    }

    /// Exports follow the peers again.
    #[cfg(test)]
    pub fn clear_exports(&self) {
        self.export_overrides.lock().unwrap().clear();
    }

    /// Replace the peer rows reported by later reads, for health freshness tests.
    #[cfg(test)]
    pub fn set_peers(&self, peers: Vec<PeerStatus>) {
        *self.peers.lock().unwrap() = peers;
    }

    pub fn with_peers(peers: Vec<PeerStatus>) -> Self {
        Self {
            rules: Arc::new(RwLock::new(Vec::new())),
            mutations: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            blackholes: RwLock::default(),
            leases: Default::default(),
            peers: std::sync::Mutex::new(peers),
            no_match_support: false,
            no_vpn_support: false,
            export_overrides: Default::default(),
            flowspec_export_overrides: Default::default(),
            stall_exports: Default::default(),
            #[cfg(test)]
            peer_clock_advance: Default::default(),
            #[cfg(test)]
            session_reads: Default::default(),
            #[cfg(test)]
            stall_sessions: Default::default(),
            #[cfg(test)]
            fail_sessions: Default::default(),
        }
    }

    /// Reports no ADR 028 match support, so callers must refuse extended rules.
    pub fn without_match_support() -> Self {
        Self {
            no_match_support: true,
            ..Self::new()
        }
    }

    /// Reports a scope-unaware speaker without changing global behavior.
    pub fn without_vpn_support() -> Self {
        Self {
            no_vpn_support: true,
            ..Self::new()
        }
    }

    fn validate_flowspec_key(&self, nlri: &crate::domain::FlowSpecNlri) -> Result<()> {
        self.register_scope(nlri.scope.as_ref())?;
        if nlri.scope.is_some() || nlri.has_icmp_match() {
            nlri.validate()
                .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))?;
        }
        Ok(())
    }

    /// Export reads for `prefix` return `exports`, or fail with the message.
    pub fn set_exports(
        &self,
        prefix: ipnet::IpNet,
        exports: std::result::Result<Vec<PeerExport>, String>,
    ) {
        self.export_overrides
            .lock()
            .unwrap()
            .insert(prefix, exports);
    }

    /// Exact-key FlowSpec export result for failure and withholding controls.
    pub fn set_flowspec_exports(
        &self,
        nlri: &crate::domain::FlowSpecNlri,
        exports: std::result::Result<Vec<PeerExport>, String>,
    ) {
        self.flowspec_export_overrides
            .lock()
            .unwrap()
            .insert(nlri.compute_hash(), exports);
    }

    pub async fn announced_count(&self) -> usize {
        self.rules.read().await.len()
    }

    pub fn mutation_calls(&self) -> usize {
        self.mutations.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn record_mutation(&self) {
        self.mutations
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// The owner's lease deadline passed: the daemon withdraws everything it added.
    pub async fn expire_lease(&self, owner: &str) {
        self.leases.lock().unwrap().live.remove(owner);
        self.blackholes.write().await.retain(|r| r.owner() != owner);
        self.rules.write().await.retain(|r| r.owner != owner);
    }

    /// Join the owner's live lease or start the next generation.
    fn join_lease(&self, owner: &str, lease_seconds: u32) -> LeaseGeneration {
        let mut leases = self.leases.lock().unwrap();
        let next = LeaseGeneration {
            incarnation: leases.incarnation,
            sequence: leases.sequence + 1,
        };
        let lease = leases.live.entry(owner.into()).or_insert(LeaseObservation {
            generation: next,
            remaining_ms: 0,
        });
        lease.remaining_ms = lease.remaining_ms.max(lease_seconds * 1000);
        let generation = lease.generation;
        leases.sequence = leases.sequence.max(generation.sequence);
        generation
    }

    /// A daemon restart loses every route, rule and lease; generations start over.
    pub async fn restart(&self) {
        {
            let mut leases = self.leases.lock().unwrap();
            leases.live.clear();
            leases.incarnation += 1;
        }
        self.blackholes.write().await.clear();
        self.rules.write().await.clear();
    }

    fn owner_mismatch(operation: &str, held_owner: Option<&str>) -> PrefixdError {
        PrefixdError::InjectionOwnerMismatch {
            reason: match held_owner {
                Some("") => InjectionRefusalReason::KeyUnowned,
                Some(_) => InjectionRefusalReason::OwnerMismatch,
                None => InjectionRefusalReason::Unspecified,
            },
            message: format!("mock refused {operation}; nothing changed"),
        }
    }
}

impl FlowSpecAnnouncer for MockAnnouncer {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        Some(self)
    }
    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        Some(self)
    }
    fn blackhole(&self) -> Option<&dyn BlackholeSpeaker> {
        Some(self)
    }
    fn injection_leases(&self) -> Option<&dyn InjectionLeases> {
        Some(self)
    }
    fn export_observer(&self) -> Option<&dyn ExportObserver> {
        Some(self)
    }
    fn flowspec_export_observer(&self) -> Option<&dyn ExportObserver> {
        Some(self)
    }
    fn match_support(&self) -> FlowSpecMatchSupport {
        if self.no_match_support {
            FlowSpecMatchSupport::default()
        } else {
            FlowSpecMatchSupport::ALL
        }
    }
}

#[async_trait]
impl FlowSpecWriter for MockAnnouncer {
    fn register_scope(&self, scope: Option<&crate::domain::VpnFlowSpecIdentity>) -> Result<()> {
        if self.no_vpn_support {
            super::announcer::require_global_scope("mock", scope)
        } else {
            Ok(())
        }
    }

    async fn announce(&self, rule: &FlowSpecRule, auth: crate::bgp::AddAuth<'_>) -> Result<()> {
        self.record_mutation();
        self.validate_flowspec_key(&rule.nlri)?;
        super::announcer::validate_add_scope(rule)?;
        for action in &rule.actions {
            action
                .validate()
                .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))?;
        }
        let mut rules = self.rules.write().await;
        auth.ensure()?;
        let hash = rule.nlri_hash();
        if !rule.owner.is_empty()
            || rules
                .iter()
                .any(|r| r.nlri_hash() == hash && !r.owner.is_empty())
        {
            return Err(Self::owner_mismatch(
                "AddFlowSpec",
                rules
                    .iter()
                    .find(|r| r.nlri_hash() == hash)
                    .map(|r| r.owner.as_str()),
            ));
        }

        // Remove existing rule with same NLRI if present
        rules.retain(|r| r.nlri_hash() != hash);
        rules.push(rule.clone());

        tracing::debug!(nlri_hash = %hash, "mock: announced flowspec rule");
        Ok(())
    }
    async fn announce_leased(
        &self,
        rule: &FlowSpecRule,
        lease_seconds: u32,
        auth: crate::bgp::AddAuth<'_>,
    ) -> Result<LeaseGeneration> {
        self.record_mutation();
        self.validate_flowspec_key(&rule.nlri)?;
        super::announcer::validate_add_scope(rule)?;
        for action in &rule.actions {
            action
                .validate()
                .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))?;
        }
        let mut rules = self.rules.write().await;
        auth.ensure()?;
        let hash = rule.nlri_hash();
        if rule.owner.is_empty()
            || rules
                .iter()
                .any(|r| r.nlri_hash() == hash && r.owner != rule.owner)
        {
            return Err(Self::owner_mismatch(
                "AddLeasedFlowSpec",
                rules
                    .iter()
                    .find(|r| r.nlri_hash() == hash)
                    .map(|r| r.owner.as_str()),
            ));
        }
        let generation = self.join_lease(&rule.owner, lease_seconds);
        rules.retain(|r| r.nlri_hash() != hash);
        rules.push(rule.clone());
        Ok(generation)
    }
    async fn withdraw(&self, rule: &FlowSpecRule, turn: &crate::fence::Turn) -> Result<()> {
        self.record_mutation();
        self.validate_flowspec_key(&rule.nlri)?;
        let mut rules = self.rules.write().await;
        turn.ensure()?;
        let hash = rule.nlri_hash();
        if rules
            .iter()
            .any(|r| r.nlri_hash() == hash && r.owner != rule.owner)
        {
            return Err(Self::owner_mismatch(
                "DeleteFlowSpec",
                rules
                    .iter()
                    .find(|r| r.nlri_hash() == hash)
                    .map(|r| r.owner.as_str()),
            ));
        }
        let before = rules.len();
        rules.retain(|r| r.nlri_hash() != hash);

        if rules.len() < before {
            tracing::debug!(nlri_hash = %hash, "mock: withdrew flowspec rule");
        }
        Ok(())
    }
}
#[async_trait]
impl FlowSpecReader for MockAnnouncer {
    async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
        let rules = self.rules.read().await;
        for rule in rules.iter() {
            for action in &rule.actions {
                action
                    .validate()
                    .map_err(|error| PrefixdError::Internal(format!("mock: {error}")))?;
            }
        }
        Ok(rules.clone())
    }
}
/// The daemon's upsert, reporting the outcome against the previous local route.
fn upsert_blackhole(routes: &mut Vec<BlackholeRoute>, route: &BlackholeRoute) -> AddOutcome {
    let outcome = match routes.iter().find(|r| r.prefix() == route.prefix()) {
        None => AddOutcome::Created,
        Some(old) if old == route => AddOutcome::Unchanged,
        Some(_) => AddOutcome::Replaced,
    };
    routes.retain(|r| r.prefix() != route.prefix());
    routes.push(route.clone());
    outcome
}

#[async_trait]
impl BlackholeSpeaker for MockAnnouncer {
    async fn announce_blackhole(
        &self,
        route: &BlackholeRoute,
        auth: crate::bgp::AddAuth<'_>,
    ) -> Result<AddOutcome> {
        self.record_mutation();
        let mut routes = self.blackholes.write().await;
        auth.ensure()?;
        if !route.owner().is_empty()
            || routes
                .iter()
                .any(|r| r.prefix() == route.prefix() && !r.owner().is_empty())
        {
            return Err(Self::owner_mismatch(
                "AddPath",
                routes
                    .iter()
                    .find(|r| r.prefix() == route.prefix())
                    .map(|r| r.owner()),
            ));
        }
        Ok(upsert_blackhole(&mut routes, route))
    }
    async fn announce_leased_blackhole(
        &self,
        route: &BlackholeRoute,
        lease_seconds: u32,
        auth: crate::bgp::AddAuth<'_>,
    ) -> Result<(LeaseGeneration, AddOutcome)> {
        self.record_mutation();
        let mut routes = self.blackholes.write().await;
        auth.ensure()?;
        if route.owner().is_empty()
            || routes
                .iter()
                .any(|r| r.prefix() == route.prefix() && r.owner() != route.owner())
        {
            return Err(Self::owner_mismatch(
                "AddLeasedPath",
                routes
                    .iter()
                    .find(|r| r.prefix() == route.prefix())
                    .map(|r| r.owner()),
            ));
        }
        let generation = self.join_lease(route.owner(), lease_seconds);
        Ok((generation, upsert_blackhole(&mut routes, route)))
    }
    async fn withdraw_blackhole(
        &self,
        prefix: &ipnet::IpNet,
        owner: &str,
        turn: &crate::fence::Turn,
    ) -> Result<()> {
        self.record_mutation();
        super::require_host_route(prefix)?;
        let mut routes = self.blackholes.write().await;
        turn.ensure()?;
        if routes
            .iter()
            .any(|r| r.prefix() == *prefix && r.owner() != owner)
        {
            return Err(Self::owner_mismatch(
                "DeletePath",
                routes
                    .iter()
                    .find(|r| r.prefix() == *prefix)
                    .map(|r| r.owner()),
            ));
        }
        routes.retain(|r| r.prefix() != *prefix);
        Ok(())
    }
    async fn list_blackholes(&self) -> Result<BlackholeInventory> {
        Ok(BlackholeInventory {
            routes: self.blackholes.read().await.clone(),
            ..Default::default()
        })
    }
    async fn read_blackhole(&self, route: &BlackholeRoute) -> Result<BlackholeRouteRead> {
        super::require_host_route(&route.prefix())?;
        let routes = self.blackholes.read().await;
        let matching: Vec<_> = routes
            .iter()
            .filter(|found| found.prefix() == route.prefix())
            .collect();
        Ok(match matching.as_slice() {
            [] => BlackholeRouteRead::Absent,
            [found] if *found == route => BlackholeRouteRead::Same,
            [found] if found.owner() != route.owner() => BlackholeRouteRead::Foreign,
            [_] => BlackholeRouteRead::Changed,
            _ => BlackholeRouteRead::Ambiguous,
        })
    }
}
#[async_trait]
impl InjectionLeases for MockAnnouncer {
    async fn incarnation(&self) -> Result<u64> {
        Ok(self.leases.lock().unwrap().incarnation)
    }

    async fn observe_lease(&self, owner: &str) -> Result<Option<LeaseObservation>> {
        Ok(self.leases.lock().unwrap().live.get(owner).copied())
    }
    async fn renew_lease(
        &self,
        owner: &str,
        generation: LeaseGeneration,
        lease_seconds: u32,
    ) -> Result<bool> {
        self.record_mutation();
        let mut leases = self.leases.lock().unwrap();
        let Some(lease) = leases
            .live
            .get_mut(owner)
            .filter(|row| row.generation == generation)
        else {
            return Ok(false);
        };
        lease.remaining_ms = lease_seconds * 1000;
        Ok(true)
    }
}
/// Synthetic: a held route is committed to every Established mock peer.
#[async_trait]
impl ExportObserver for MockAnnouncer {
    async fn flowspec_exports(
        &self,
        nlri: &crate::domain::FlowSpecNlri,
    ) -> Result<Option<Vec<PeerExport>>> {
        if self.stall_exports.load(std::sync::atomic::Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if let Some(exports) = self
            .flowspec_export_overrides
            .lock()
            .unwrap()
            .get(&nlri.compute_hash())
        {
            return exports.clone().map(Some).map_err(PrefixdError::Internal);
        }
        if !self
            .rules
            .read()
            .await
            .iter()
            .any(|rule| rule.nlri_hash() == nlri.compute_hash())
        {
            return Ok(None);
        }
        Ok(Some(
            self.peers
                .lock()
                .unwrap()
                .iter()
                .filter(|peer| !peer.address.starts_with("interface:"))
                .map(|peer| PeerExport {
                    peer_address: peer.address.clone(),
                    disposition: if peer.state.is_established() {
                        ExportDisposition::Committed
                    } else {
                        ExportDisposition::NotEstablished
                    },
                    reason: if peer.state.is_established() {
                        String::new()
                    } else {
                        "not_established".into()
                    },
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                })
                .collect(),
        ))
    }

    async fn blackhole_exports(&self, prefix: &ipnet::IpNet) -> Result<Option<Vec<PeerExport>>> {
        if self.stall_exports.load(std::sync::atomic::Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if let Some(exports) = self.export_overrides.lock().unwrap().get(prefix) {
            return exports.clone().map(Some).map_err(PrefixdError::Internal);
        }
        if !self
            .blackholes
            .read()
            .await
            .iter()
            .any(|route| route.prefix() == *prefix)
        {
            return Ok(None);
        }
        Ok(Some(
            self.peers
                .lock()
                .unwrap()
                .iter()
                .filter(|peer| !peer.address.starts_with("interface:"))
                .map(|peer| PeerExport {
                    peer_address: peer.address.clone(),
                    disposition: if peer.state.is_established() {
                        ExportDisposition::Committed
                    } else {
                        ExportDisposition::NotEstablished
                    },
                    reason: if peer.state.is_established() {
                        String::new()
                    } else {
                        "not_established".into()
                    },
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                })
                .collect(),
        ))
    }
}
#[async_trait]
impl PeerObserver for MockAnnouncer {
    async fn doctor_peers(&self) -> Result<super::DoctorPeers> {
        let mut sessions = self.session_status().await?;
        for peer in &mut sessions {
            peer.name.clone_from(&peer.address);
        }
        Ok(super::DoctorPeers {
            sessions,
            ..Default::default()
        })
    }

    async fn session_status(&self) -> Result<Vec<PeerStatus>> {
        #[cfg(test)]
        if let Some((clock, advance)) = self.peer_clock_advance.lock().unwrap().take() {
            clock.advance(advance);
        }
        #[cfg(test)]
        {
            use std::sync::atomic::Ordering::SeqCst;
            self.session_reads.fetch_add(1, SeqCst);
            if self.stall_sessions.swap(false, SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.fail_sessions.load(SeqCst) {
                return Err(PrefixdError::Internal("seeded".into()));
            }
        }
        Ok(self.peers.lock().unwrap().clone())
    }
}

/// Test speaker with injectable faults: `fail_adds` covers blackhole and FlowSpec
/// adds, and the other blackhole faults leave FlowSpec alone.
#[cfg(test)]
#[derive(Default)]
pub struct ReadHook(std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(test)]
impl std::fmt::Debug for ReadHook {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ReadHook")
    }
}

#[cfg(test)]
impl ReadHook {
    pub fn set(&self, hook: impl FnOnce() + Send + 'static) {
        *self.0.lock().unwrap() = Some(Box::new(hook));
    }

    fn run(&self) {
        if let Some(hook) = self.0.lock().unwrap().take() {
            hook();
        }
    }
}

#[cfg(test)]
#[derive(Debug, Default)]
pub struct FaultyBlackholes {
    pub inner: MockAnnouncer,
    /// Every blackhole read fails, as an aborted or partial walk does.
    pub fail_reads: std::sync::atomic::AtomicBool,
    /// Every blackhole read accepts the request and never answers.
    pub mute_reads: std::sync::atomic::AtomicBool,
    /// The next plain or leased blackhole add waits for `release_add`.
    pub block_adds: std::sync::atomic::AtomicBool,
    pub add_entered: tokio::sync::Notify,
    pub release_add: tokio::sync::Notify,
    /// Every FlowSpec read fails.
    pub fail_flowspec_reads: std::sync::atomic::AtomicBool,
    pub fail_flowspec_deletes: std::sync::atomic::AtomicBool,
    /// A silent speaker consumes the durable call's entire budget.
    pub mute_flowspec_deletes: std::sync::atomic::AtomicBool,
    pub block_deletes: std::sync::atomic::AtomicBool,
    pub delete_entered: tokio::sync::Notify,
    pub release_delete: tokio::sync::Notify,
    /// Every add fails without changing the speaker.
    pub fail_adds: std::sync::atomic::AtomicBool,
    /// A route to insert immediately before an add, simulating a writer racing admission.
    pub before_add: std::sync::Mutex<Option<BlackholeRoute>>,
    /// 1: a delete is rejected before removal; 2: removed, then the reply is lost.
    pub withdraw_fault: std::sync::atomic::AtomicUsize,
    /// 1-based blackhole delete call to reject before removal; 0 disables.
    pub fail_delete_at: std::sync::atomic::AtomicUsize,
    /// Well-formed local routes that are not prefixd-shaped.
    pub unrecognized: std::sync::Mutex<Vec<super::UnrecognizedRoute>>,
    /// Leased rows reported with no lease time left.
    pub expired: std::sync::Mutex<Vec<BlackholeRoute>>,
    pub adds: std::sync::atomic::AtomicUsize,
    pub deletes: std::sync::atomic::AtomicUsize,
    /// Leased adds, counted apart from `adds` (plain `AddPath`).
    pub leased_adds: std::sync::atomic::AtomicUsize,
    /// The owner every delete passed, in order.
    pub delete_owners: std::sync::Mutex<Vec<String>>,
    /// The prefix every blackhole delete passed, in order.
    pub blackhole_delete_prefixes: std::sync::Mutex<Vec<String>>,
    /// `lease_seconds` of every leased add and renewal, in order.
    pub lease_seconds: std::sync::Mutex<Vec<u32>>,
    /// Every renewal fails with a transport error.
    pub fail_renewals: std::sync::atomic::AtomicBool,
    /// A renewal stays in flight until the test releases it.
    pub block_renewals: std::sync::atomic::AtomicBool,
    pub renewal_entered: tokio::sync::Notify,
    pub release_renewal: tokio::sync::Notify,
    pub renewals: std::sync::atomic::AtomicUsize,
    /// Plain `AddFlowSpec` and leased FlowSpec adds, counted apart.
    pub flowspec_adds: std::sync::atomic::AtomicUsize,
    pub leased_flowspec_adds: std::sync::atomic::AtomicUsize,
    /// The owner every FlowSpec delete passed, in order.
    pub flowspec_delete_owners: std::sync::Mutex<Vec<String>>,
    /// The destination prefix every FlowSpec delete passed, in order.
    pub flowspec_delete_prefixes: std::sync::Mutex<Vec<String>>,
    /// The next FlowSpec add waits for `release_flowspec_add`.
    pub block_flowspec_adds: std::sync::atomic::AtomicBool,
    pub flowspec_add_entered: tokio::sync::Notify,
    pub release_flowspec_add: tokio::sync::Notify,
    /// The next FlowSpec inventory read waits for `release_flowspec_read`.
    pub block_flowspec_read: std::sync::atomic::AtomicBool,
    pub flowspec_read_entered: tokio::sync::Notify,
    pub release_flowspec_read: tokio::sync::Notify,
    /// Destination prefix passed to each `matches_nlri`, in order.
    pub matches_nlri_prefixes: std::sync::Mutex<Vec<String>>,
    /// Hold a leased add reply after the speaker applied the operation.
    pub delay_lease_reply: std::sync::atomic::AtomicBool,
    pub lease_applied: tokio::sync::Notify,
    pub release_lease_reply: tokio::sync::Notify,
    /// Lost and taken back once the next mutation applied, before its reply.
    pub flicker_before_reply:
        std::sync::Mutex<Option<std::sync::Arc<crate::fence::ControllerFence>>>,
    /// Runs once before the next FlowSpec inventory snapshot.
    pub before_flowspec_read: ReadHook,
    /// Runs once before the next blackhole inventory snapshot.
    pub before_blackhole_read: ReadHook,
    /// Pause the next blackhole inventory read after its snapshot is built.
    pub block_blackhole_read: std::sync::atomic::AtomicBool,
    pub blackhole_read_entered: tokio::sync::Notify,
    pub release_blackhole_read: tokio::sync::Notify,
    /// Every exact-prefix local blackhole read fails.
    pub fail_key_read: std::sync::atomic::AtomicBool,
    /// The next exact-prefix read waits for `release_key_read`.
    pub block_key_read: std::sync::atomic::AtomicBool,
    pub key_read_entered: tokio::sync::Notify,
    pub release_key_read: tokio::sync::Notify,
    /// Runs once before the next exact-prefix read.
    pub before_key_read: ReadHook,
    /// Exact-prefix reads attempted and their prefixes.
    pub key_reads: std::sync::atomic::AtomicUsize,
    pub key_read_prefixes: std::sync::Mutex<Vec<String>>,
    /// Force the next exact-prefix read result instead of consulting the RIB.
    pub key_read_result: std::sync::Mutex<Option<BlackholeRouteRead>>,
    /// Simulated per-page delays for each exact-prefix read.
    pub key_read_page_delays: std::sync::Mutex<Vec<std::time::Duration>>,
    /// Fail exact-prefix reads for these prefixes only.
    pub key_read_error_prefixes: std::sync::Mutex<Vec<String>>,
    /// Delete calls that reached the speaker, before its own turn check.
    pub delete_attempts: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl FaultyBlackholes {
    async fn leased_reply<T>(&self, result: Result<T>) -> Result<T> {
        if self
            .delay_lease_reply
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.lease_applied.notify_one();
            self.release_lease_reply.notified().await;
        }
        self.reply(result)
    }

    async fn pause_flowspec_add(&self) {
        if self
            .block_flowspec_adds
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.flowspec_add_entered.notify_one();
            self.release_flowspec_add.notified().await;
        }
    }
    async fn pause_add(&self) {
        if self
            .block_adds
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.add_entered.notify_one();
            self.release_add.notified().await;
        }
    }

    async fn pause_delete(&self) {
        if self
            .block_deletes
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.delete_entered.notify_one();
            self.release_delete.notified().await;
        }
    }

    fn reply<T>(&self, result: Result<T>) -> Result<T> {
        if let Some(fence) = self.flicker_before_reply.lock().unwrap().take() {
            fence.set(false);
            fence.set(true);
        }
        result
    }

    /// Every FlowSpec and blackhole add this fake was asked for, of any kind.
    pub fn all_adds(&self) -> usize {
        use std::sync::atomic::Ordering::SeqCst;
        [
            &self.adds,
            &self.leased_adds,
            &self.flowspec_adds,
            &self.leased_flowspec_adds,
        ]
        .iter()
        .map(|count| count.load(SeqCst))
        .sum()
    }

    pub fn all_deletes(&self) -> usize {
        self.deletes.load(std::sync::atomic::Ordering::SeqCst)
            + self.flowspec_delete_owners.lock().unwrap().len()
    }

    async fn inject_before_add(&self) {
        let route = self.before_add.lock().unwrap().take();
        if let Some(route) = route {
            let mut routes = self.inner.blackholes.write().await;
            upsert_blackhole(&mut routes, &route);
        }
    }

    pub async fn routes(&self) -> Vec<BlackholeRoute> {
        self.inner.list_blackholes().await.unwrap().routes
    }
}

#[cfg(test)]
impl FlowSpecAnnouncer for FaultyBlackholes {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        Some(self)
    }
    fn blackhole(&self) -> Option<&dyn BlackholeSpeaker> {
        Some(self)
    }
    fn injection_leases(&self) -> Option<&dyn InjectionLeases> {
        Some(self)
    }
    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        self.inner.peer_observer()
    }
    fn export_observer(&self) -> Option<&dyn ExportObserver> {
        self.inner.export_observer()
    }
    fn match_support(&self) -> FlowSpecMatchSupport {
        self.inner.match_support()
    }
}

#[cfg(test)]
#[async_trait]
impl InjectionLeases for FaultyBlackholes {
    async fn incarnation(&self) -> Result<u64> {
        self.inner.incarnation().await
    }

    async fn observe_lease(&self, owner: &str) -> Result<Option<LeaseObservation>> {
        self.inner.observe_lease(owner).await
    }
    async fn renew_lease(
        &self,
        owner: &str,
        generation: LeaseGeneration,
        lease_seconds: u32,
    ) -> Result<bool> {
        use std::sync::atomic::Ordering::SeqCst;
        self.renewals.fetch_add(1, SeqCst);
        if self.block_renewals.load(SeqCst) {
            self.renewal_entered.notify_one();
            self.release_renewal.notified().await;
            return Ok(true);
        }
        self.lease_seconds.lock().unwrap().push(lease_seconds);
        if self.fail_renewals.load(SeqCst) {
            return Err(PrefixdError::BgpAnnouncementFailed(
                "renewal transport failed".into(),
            ));
        }
        self.inner
            .renew_lease(owner, generation, lease_seconds)
            .await
    }
}

#[cfg(test)]
#[async_trait]
impl FlowSpecWriter for FaultyBlackholes {
    fn register_scope(&self, scope: Option<&crate::domain::VpnFlowSpecIdentity>) -> Result<()> {
        self.inner.register_scope(scope)
    }
    fn matches_nlri(
        &self,
        left: &crate::domain::FlowSpecNlri,
        right: &crate::domain::FlowSpecNlri,
    ) -> Result<bool> {
        self.matches_nlri_prefixes
            .lock()
            .unwrap()
            .push(left.dst_prefix.clone());
        self.inner.matches_nlri(left, right)
    }

    async fn announce(&self, rule: &FlowSpecRule, auth: crate::bgp::AddAuth<'_>) -> Result<()> {
        auth.ensure()?;
        use std::sync::atomic::Ordering::SeqCst;
        self.flowspec_adds.fetch_add(1, SeqCst);
        self.pause_flowspec_add().await;
        if self.fail_adds.load(SeqCst) {
            return Err(PrefixdError::BgpAnnouncementFailed("add failed".into()));
        }
        self.reply(self.inner.announce(rule, auth).await)
    }
    async fn announce_leased(
        &self,
        rule: &FlowSpecRule,
        lease_seconds: u32,
        auth: crate::bgp::AddAuth<'_>,
    ) -> Result<LeaseGeneration> {
        auth.ensure()?;
        use std::sync::atomic::Ordering::SeqCst;
        self.leased_flowspec_adds.fetch_add(1, SeqCst);
        self.lease_seconds.lock().unwrap().push(lease_seconds);
        self.pause_flowspec_add().await;
        if self.fail_adds.load(SeqCst) {
            // As UNIMPLEMENTED from a rolled-back daemon: nothing is created.
            return Err(PrefixdError::BgpAnnouncementFailed(
                "AddLeasedFlowSpec RPC failed: Unimplemented".into(),
            ));
        }
        self.leased_reply(self.inner.announce_leased(rule, lease_seconds, auth).await)
            .await
    }
    async fn withdraw(&self, rule: &FlowSpecRule, turn: &crate::fence::Turn) -> Result<()> {
        turn.ensure()?;
        self.flowspec_delete_owners
            .lock()
            .unwrap()
            .push(rule.owner.clone());
        self.flowspec_delete_prefixes
            .lock()
            .unwrap()
            .push(rule.nlri.dst_prefix.clone());
        if self
            .mute_flowspec_deletes
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return tokio::time::timeout(
                std::time::Duration::from_secs(30),
                std::future::pending(),
            )
            .await
            .map_err(|_| PrefixdError::BgpWithdrawalFailed("delete timed out".into()));
        }
        if self
            .fail_flowspec_deletes
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(PrefixdError::BgpWithdrawalFailed("delete failed".into()));
        }
        self.pause_delete().await;
        use std::sync::atomic::Ordering::SeqCst;
        let fault = self.withdraw_fault.load(SeqCst);
        if fault == 2 {
            self.inner.withdraw(rule, turn).await?;
        }
        if fault != 0 {
            return Err(PrefixdError::BgpWithdrawalFailed(
                "delete outcome unknown".into(),
            ));
        }
        self.reply(self.inner.withdraw(rule, turn).await)
    }
}

#[cfg(test)]
#[async_trait]
impl FlowSpecReader for FaultyBlackholes {
    async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
        if self
            .fail_flowspec_reads
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::error::PrefixdError::BgpAnnouncementFailed(
                "FlowSpec read failed".into(),
            ));
        }
        self.before_flowspec_read.run();
        if self
            .block_flowspec_read
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.flowspec_read_entered.notify_one();
            self.release_flowspec_read.notified().await;
        }
        self.inner.list_active().await
    }
}

#[cfg(test)]
#[async_trait]
impl BlackholeSpeaker for FaultyBlackholes {
    async fn announce_blackhole(
        &self,
        route: &BlackholeRoute,
        auth: crate::bgp::AddAuth<'_>,
    ) -> Result<AddOutcome> {
        auth.ensure()?;
        use std::sync::atomic::Ordering::SeqCst;
        self.adds.fetch_add(1, SeqCst);
        if self.fail_adds.load(SeqCst) {
            return Err(crate::error::PrefixdError::BgpAnnouncementFailed(
                "add failed".into(),
            ));
        }
        self.inject_before_add().await;
        self.pause_add().await;
        self.reply(self.inner.announce_blackhole(route, auth).await)
    }
    async fn announce_leased_blackhole(
        &self,
        route: &BlackholeRoute,
        lease_seconds: u32,
        auth: crate::bgp::AddAuth<'_>,
    ) -> Result<(LeaseGeneration, AddOutcome)> {
        auth.ensure()?;
        use std::sync::atomic::Ordering::SeqCst;
        self.leased_adds.fetch_add(1, SeqCst);
        self.lease_seconds.lock().unwrap().push(lease_seconds);
        if self.fail_adds.load(SeqCst) {
            // As UNIMPLEMENTED from a rolled-back daemon: nothing is created.
            return Err(crate::error::PrefixdError::BgpAnnouncementFailed(
                "AddLeasedPath RPC failed: Unimplemented".into(),
            ));
        }
        self.inject_before_add().await;
        self.pause_add().await;
        self.leased_reply(
            self.inner
                .announce_leased_blackhole(route, lease_seconds, auth)
                .await,
        )
        .await
    }
    async fn withdraw_blackhole(
        &self,
        prefix: &ipnet::IpNet,
        owner: &str,
        turn: &crate::fence::Turn,
    ) -> Result<()> {
        use std::sync::atomic::Ordering::SeqCst;
        self.delete_attempts.fetch_add(1, SeqCst);
        turn.ensure()?;
        let delete = self.deletes.fetch_add(1, SeqCst) + 1;
        self.delete_owners.lock().unwrap().push(owner.into());
        self.blackhole_delete_prefixes
            .lock()
            .unwrap()
            .push(prefix.to_string());
        if self.fail_delete_at.load(SeqCst) == delete {
            return Err(crate::error::PrefixdError::BgpWithdrawalFailed(
                "delete failed".into(),
            ));
        }
        self.pause_delete().await;
        let fault = self.withdraw_fault.load(SeqCst);
        if fault == 2 {
            self.inner.withdraw_blackhole(prefix, owner, turn).await?;
        }
        if fault != 0 {
            return Err(crate::error::PrefixdError::BgpWithdrawalFailed(
                "delete outcome unknown".into(),
            ));
        }
        self.reply(self.inner.withdraw_blackhole(prefix, owner, turn).await)
    }
    async fn list_blackholes(&self) -> Result<BlackholeInventory> {
        if self.mute_reads.load(std::sync::atomic::Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.fail_reads.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::error::PrefixdError::BgpAnnouncementFailed(
                "ABORTED: speaker's view changed during the read".into(),
            ));
        }
        self.before_blackhole_read.run();
        let mut inventory = self.inner.list_blackholes().await?;
        inventory.unrecognized = self.unrecognized.lock().unwrap().clone();
        inventory.expired = self.expired.lock().unwrap().clone();
        if self
            .block_blackhole_read
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.blackhole_read_entered.notify_one();
            self.release_blackhole_read.notified().await;
        }
        Ok(inventory)
    }

    async fn read_blackhole(&self, route: &BlackholeRoute) -> Result<BlackholeRouteRead> {
        use std::sync::atomic::Ordering::SeqCst;
        self.key_reads.fetch_add(1, SeqCst);
        self.key_read_prefixes
            .lock()
            .unwrap()
            .push(route.prefix().to_string());
        self.before_key_read.run();
        if self.block_key_read.swap(false, SeqCst) {
            self.key_read_entered.notify_one();
            self.release_key_read.notified().await;
        }
        let delays = self.key_read_page_delays.lock().unwrap().clone();
        for delay in delays {
            tokio::time::sleep(delay).await;
        }
        if self.fail_key_read.load(SeqCst)
            || self
                .key_read_error_prefixes
                .lock()
                .unwrap()
                .iter()
                .any(|prefix| prefix == &route.prefix().to_string())
        {
            return Err(crate::error::PrefixdError::BgpAnnouncementFailed(
                "exact local route read failed".into(),
            ));
        }
        if let Some(result) = self.key_read_result.lock().unwrap().take() {
            return Ok(result);
        }
        if self
            .expired
            .lock()
            .unwrap()
            .iter()
            .any(|found| found.prefix() == route.prefix())
        {
            return Ok(BlackholeRouteRead::Expired);
        }
        if self
            .unrecognized
            .lock()
            .unwrap()
            .iter()
            .any(|found| found.prefix == route.prefix())
        {
            return Ok(BlackholeRouteRead::Changed);
        }
        self.inner.read_blackhole(route).await
    }
}

/// Test speaker that accepts the request and never answers a FlowSpec mutation.
/// The caller's interactive deadline ends the wait.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct MuteFlowSpec {
    /// Attempts started by `announce`.
    pub adds: std::sync::atomic::AtomicUsize,
    /// Attempts started by `withdraw`.
    pub deletes: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl MuteFlowSpec {
    async fn mute(&self, attempts: &std::sync::atomic::AtomicUsize) -> Result<()> {
        attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::future::pending().await
    }
}

#[cfg(test)]
#[async_trait]
impl crate::bgp::FlowSpecWriter for MuteFlowSpec {
    async fn announce(&self, _rule: &FlowSpecRule, auth: crate::bgp::AddAuth<'_>) -> Result<()> {
        auth.ensure()?;
        self.mute(&self.adds).await
    }
    async fn withdraw(&self, _rule: &FlowSpecRule, turn: &crate::fence::Turn) -> Result<()> {
        turn.ensure()?;
        self.mute(&self.deletes).await
    }
}

#[cfg(test)]
#[async_trait]
impl crate::bgp::FlowSpecReader for MuteFlowSpec {
    async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
        Ok(vec![])
    }
}

#[cfg(test)]
#[async_trait]
impl FlowSpecAnnouncer for MuteFlowSpec {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn reader(&self) -> Option<&dyn crate::bgp::FlowSpecReader> {
        Some(self)
    }
    fn match_support(&self) -> FlowSpecMatchSupport {
        FlowSpecMatchSupport::ALL
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{FlowSpecAction, FlowSpecNlri};

    /// The silent speaker refuses an ended turn or lifetime before it counts an
    /// attempt, as every other fake does.
    #[tokio::test(start_paused = true)]
    async fn a_mute_speaker_still_checks_its_authority() {
        use crate::bgp::{AddAuth, FlowSpecWriter};
        let rule = FlowSpecRule::new(FlowSpecNlri::default(), FlowSpecAction::discard());
        let speaker = MuteFlowSpec::default();
        let fence = std::sync::Arc::new(crate::fence::ControllerFence::new(true));
        let turn = fence.begin_turn().unwrap();
        let now = jiff::Timestamp::now();
        let clock = crate::clock::ManualClock::new(now);
        let expired = speaker.announce(&rule, AddAuth::new(&turn, now, &clock));
        assert!(expired.await.unwrap_err().to_string().contains("not sent"));
        fence.set(false);
        fence.set(true);
        let expires_at = now + jiff::SignedDuration::from_hours(1);
        let stale = speaker.announce(&rule, AddAuth::new(&turn, expires_at, &clock));
        assert!(matches!(
            stale.await,
            Err(crate::error::PrefixdError::FenceLost)
        ));
        let stale = speaker.withdraw(&rule, &turn);
        assert!(matches!(
            stale.await,
            Err(crate::error::PrefixdError::FenceLost)
        ));
        let count = |calls: &std::sync::atomic::AtomicUsize| {
            calls.load(std::sync::atomic::Ordering::SeqCst)
        };
        assert_eq!(count(&speaker.adds) + count(&speaker.deletes), 0);
    }

    #[tokio::test]
    async fn synthetic_historical_mark_cleanup_keeps_scope_owner_and_withdrawal_metadata() {
        use crate::db::{MockRepository, RepositoryTrait};
        use crate::domain::{
            ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
            MitigationStatus, VpnFlowSpecFamily, VpnFlowSpecIdentity, VpnScopeSnapshot,
            execute_withdrawal, mitigation_rule, request_withdrawal,
        };
        for (family, destination, source) in [
            (VpnFlowSpecFamily::Ipv4, "192.0.2.1/32", "198.51.100.0/24"),
            (
                VpnFlowSpecFamily::Ipv6,
                "2001:db8::1/128",
                "2001:db8:bad::/64",
            ),
        ] {
            for source_only in [false, true] {
                let repo = MockRepository::new();
                let speaker = MockAnnouncer::new();
                let global = FlowSpecRule::new(
                    FlowSpecNlri {
                        dst_prefix: destination.into(),
                        src_prefix: Some(source.into()),
                        protocol: Some(17),
                        dst_ports: vec![53],
                        ..Default::default()
                    },
                    FlowSpecAction::discard(),
                );
                speaker
                    .announce(&global, crate::fence::fixture::auth())
                    .await
                    .unwrap();
                let mut siblings = Vec::new();
                for rd in ["64500:40", "64500:41"] {
                    let mut sibling = global.clone();
                    sibling.nlri.scope = Some(VpnFlowSpecIdentity::new(family, rd).unwrap());
                    sibling.route_targets = vec!["64500:777".into()];
                    if source_only {
                        sibling.nlri.dst_prefix.clear();
                    }
                    speaker
                        .announce(&sibling, crate::fence::fixture::auth())
                        .await
                        .unwrap();
                    siblings.push(sibling);
                }
                let key = if source_only { &siblings[0] } else { &global };
                let scope = key.nlri.scope.clone().map(|identity| {
                    VpnScopeSnapshot::new("TRANSIT", identity, &key.route_targets).unwrap()
                });
                let params = ActionParams {
                    dscp: Some(46),
                    ..Default::default()
                };
                let mut historical = Mitigation::from_intent(
                    MitigationIntent {
                        event_id: uuid::Uuid::new_v4(),
                        customer_id: Some("fixture".into()),
                        service_id: None,
                        pop: "fixture".into(),
                        match_criteria: MatchCriteria {
                            scope,
                            dst_prefix: key.nlri.dst_prefix.clone(),
                            src_prefix: key.nlri.src_prefix.clone(),
                            protocol: key.nlri.protocol,
                            dst_ports: key.nlri.dst_ports.clone(),
                            ..Default::default()
                        },
                        action_type: ActionType::Mark,
                        action_params: params,
                        ttl_seconds: 60,
                        reason: "synthetic historical mark fixture".into(),

                        unban_hold_seconds: 0,
                    },
                    destination.into(),
                    AttackVector::Unknown,
                );
                historical.activate();
                historical.origin_mode = Some(crate::config::OperationMode::Enforced);
                let payload = mitigation_rule(&historical).unwrap();
                assert!(
                    speaker
                        .announce(&payload, crate::fence::fixture::auth())
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("requires a VPN destination")
                );
                let mut leased = payload.clone();
                leased.owner = "historical-owner".into();
                assert!(
                    speaker
                        .announce_leased(&leased, 60, crate::fence::fixture::auth())
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("requires a VPN destination")
                );
                historical.action_params.dscp = Some(64);
                historical.action_params.rate_bps = Some(8);
                let payload = mitigation_rule(&historical).unwrap();
                // Current admission cannot create this shape; seed it only as a cleanup invariant.
                speaker
                    .rules
                    .write()
                    .await
                    .iter_mut()
                    .find(|held| held.nlri_hash() == key.nlri_hash())
                    .unwrap()
                    .actions = payload.actions.clone();
                let mut wrong_owner = payload.clone();
                wrong_owner.owner = "foreign-owner".into();
                let error = speaker
                    .withdraw(&wrong_owner, crate::fence::fixture::turn())
                    .await
                    .unwrap_err();
                assert!(
                    matches!(error, PrefixdError::InjectionOwnerMismatch { .. }),
                    "{error:?}"
                );
                assert!(
                    speaker.list_active().await.is_err(),
                    "the invalid stored mark fails the whole read"
                );
                assert_eq!(speaker.rules.read().await.len(), 3);
                repo.insert_mitigation(&historical).await.unwrap();
                let request = request_withdrawal(
                    &repo,
                    &historical,
                    false,
                    "operator",
                    "original-actor",
                    "original-reason".into(),
                    true,
                    None,
                )
                .await
                .unwrap();
                let retried = request_withdrawal(
                    &repo,
                    &historical,
                    false,
                    "operator",
                    "retry-actor",
                    "retry-reason".into(),
                    true,
                    None,
                )
                .await
                .unwrap();
                assert_eq!(retried.operation_id, request.operation_id);
                assert_eq!(retried.actor, "original-actor");
                assert_eq!(retried.reason, "original-reason");
                assert_eq!(retried.rule_json, request.rule_json);
                let finished = execute_withdrawal(
                    &repo,
                    &speaker,
                    false,
                    &retried,
                    None,
                    crate::bgp::RetryPolicy::Durable,
                    crate::fence::fixture::turn(),
                )
                .await
                .unwrap();
                assert_eq!(finished.status, MitigationStatus::Withdrawn);
                let held = speaker.list_active().await.unwrap();
                assert_eq!(held.len(), 2);
                assert!(held.iter().all(|held| held.nlri_hash() != key.nlri_hash()));
                for sibling in std::iter::once(&global)
                    .chain(&siblings)
                    .filter(|rule| rule.nlri_hash() != key.nlri_hash())
                {
                    assert!(
                        held.iter()
                            .any(|held| held.nlri_hash() == sibling.nlri_hash())
                    );
                }
                assert!(
                    repo.pending_withdrawals(Some("fixture"))
                        .await
                        .unwrap()
                        .is_empty()
                );
            }
        }
    }

    fn vpn_mark_rule(prefix: &str, dscp: u8, owner: &str) -> FlowSpecRule {
        FlowSpecRule::new(
            FlowSpecNlri {
                scope: Some(
                    crate::domain::VpnFlowSpecIdentity::new(
                        crate::domain::VpnFlowSpecFamily::Ipv4,
                        "64500:40",
                    )
                    .unwrap(),
                ),
                dst_prefix: prefix.into(),
                ..Default::default()
            },
            FlowSpecAction::mark(dscp),
        )
        .with_owner(owner)
        .with_route_targets(vec!["64500:777".into()])
    }

    #[tokio::test]
    async fn vpn_mark_dscp_range_is_checked_on_add_leased_and_read() {
        let valid = MockAnnouncer::new();
        let unleased = vpn_mark_rule("192.0.2.1/32", 63, "");
        valid
            .announce(&unleased, crate::fence::fixture::auth())
            .await
            .unwrap();
        let leased = vpn_mark_rule("192.0.2.2/32", 63, "controller-owner");
        valid
            .announce_leased(&leased, 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        let active = valid.list_active().await.unwrap();
        assert_eq!(active.len(), 2);
        assert!(active.iter().all(|rule| rule.actions[0].dscp == Some(63)));

        for dscp in [64, 255] {
            let speaker = MockAnnouncer::new();
            let normal = vpn_mark_rule("192.0.2.1/32", dscp, "");
            let error = speaker
                .announce(&normal, crate::fence::fixture::auth())
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains(&format!("DSCP {dscp}")),
                "{error}"
            );
            let leased = vpn_mark_rule("192.0.2.2/32", dscp, "controller-owner");
            let error = speaker
                .announce_leased(&leased, 60, crate::fence::fixture::auth())
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains(&format!("DSCP {dscp}")),
                "{error}"
            );
            assert!(speaker.rules.read().await.is_empty());

            let sibling = vpn_mark_rule("192.0.2.3/32", 63, "");
            speaker
                .announce(&sibling, crate::fence::fixture::auth())
                .await
                .unwrap();
            speaker.rules.write().await.push(normal);
            let error = speaker.list_active().await.unwrap_err();
            assert!(
                error.to_string().contains(&format!("DSCP {dscp}")),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn invalid_mark_payload_refuses_add_but_keeps_exact_key_cleanup() {
        let speaker = MockAnnouncer::new();
        let global = FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: "192.0.2.1/32".into(),
                ..Default::default()
            },
            FlowSpecAction::discard(),
        );
        speaker
            .announce(&global, crate::fence::fixture::auth())
            .await
            .unwrap();
        let mut scoped = global.clone();
        scoped.nlri.scope = Some(
            crate::domain::VpnFlowSpecIdentity::new(
                crate::domain::VpnFlowSpecFamily::Ipv4,
                "64500:40",
            )
            .unwrap(),
        );
        scoped.route_targets = vec!["64500:777".into()];
        scoped.actions = vec![FlowSpecAction::mark(46)];
        speaker
            .announce(&scoped, crate::fence::fixture::auth())
            .await
            .unwrap();
        scoped.actions[0].dscp = None;
        assert!(
            speaker
                .announce(&scoped, crate::fence::fixture::auth())
                .await
                .is_err()
        );
        assert_eq!(speaker.list_active().await.unwrap().len(), 2);
        speaker
            .withdraw(&scoped, crate::fence::fixture::turn())
            .await
            .unwrap();
        let retained = speaker.list_active().await.unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].nlri_hash(), global.nlri_hash());
    }

    #[tokio::test]
    async fn vpn_keys_and_attributes_are_isolated_and_unsupported_scope_cannot_mutate() {
        use crate::domain::{VpnFlowSpecFamily, VpnFlowSpecIdentity};
        let speaker = MockAnnouncer::new();
        let global = FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: "192.0.2.1/32".into(),
                ..Default::default()
            },
            FlowSpecAction::discard(),
        );
        speaker
            .announce(&global, crate::fence::fixture::auth())
            .await
            .unwrap();
        let mut scoped = Vec::new();
        for rd in ["64500:40", "64500:41"] {
            let mut rule = global.clone();
            rule.nlri.scope = Some(VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, rd).unwrap());
            rule.route_targets = vec!["64500:777".into()];
            assert!(!speaker.matches_nlri(&global.nlri, &rule.nlri).unwrap());
            speaker
                .announce(&rule, crate::fence::fixture::auth())
                .await
                .unwrap();
            scoped.push(rule);
        }
        assert_eq!(speaker.list_active().await.unwrap().len(), 3);
        let mut replacement = scoped[0].clone();
        replacement.route_targets = vec!["64500:778".into()];
        speaker
            .announce(&replacement, crate::fence::fixture::auth())
            .await
            .unwrap();
        assert_eq!(speaker.list_active().await.unwrap().len(), 3);
        speaker
            .withdraw(&replacement, crate::fence::fixture::turn())
            .await
            .unwrap();
        let remaining = speaker.list_active().await.unwrap();
        assert_eq!(remaining.len(), 2);
        assert!(
            remaining
                .iter()
                .any(|rule| rule.nlri_hash() == global.nlri_hash())
        );
        assert!(
            remaining
                .iter()
                .any(|rule| rule.nlri_hash() == scoped[1].nlri_hash())
        );
        let unsupported = MockAnnouncer::without_vpn_support();
        assert!(matches!(
            unsupported
                .announce(&scoped[0], crate::fence::fixture::auth())
                .await,
            Err(PrefixdError::UnsupportedFlowSpecScope { .. })
        ));
        assert!(unsupported.list_active().await.unwrap().is_empty());
        let mut invalid = scoped[0].clone();
        invalid.route_targets.clear();
        assert!(
            speaker
                .announce(&invalid, crate::fence::fixture::auth())
                .await
                .is_err()
        );
        assert_eq!(speaker.list_active().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn test_mock_announce_withdraw() {
        let announcer = MockAnnouncer::new();

        let rule = FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: "203.0.113.10/32".to_string(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            FlowSpecAction::police(5_000_000),
        );

        announcer
            .announce(&rule, crate::fence::fixture::auth())
            .await
            .unwrap();
        assert_eq!(announcer.announced_count().await, 1);

        announcer
            .withdraw(&rule, crate::fence::fixture::turn())
            .await
            .unwrap();
        assert_eq!(announcer.announced_count().await, 0);
    }

    #[tokio::test]
    async fn mock_blackhole_upserts_by_prefix_and_withdraws_idempotently() {
        let announcer = MockAnnouncer::new();
        let speaker = announcer.blackhole().unwrap();
        let prefix: ipnet::IpNet = "2001:db8::1/128".parse().unwrap();
        let next_hop = "2001:db8::66".parse().unwrap();
        for extra in [vec![], vec![64512 << 16 | 1]] {
            let route = BlackholeRoute::new(prefix, next_hop, extra, vec![]).unwrap();
            speaker
                .announce_blackhole(&route, crate::fence::fixture::auth())
                .await
                .unwrap();
            assert_eq!(speaker.list_blackholes().await.unwrap().routes, [route]);
        }
        for _ in 0..2 {
            speaker
                .withdraw_blackhole(&prefix, "", crate::fence::fixture::turn())
                .await
                .unwrap();
        }
        assert!(speaker.list_blackholes().await.unwrap() == BlackholeInventory::default());
        assert!(
            speaker
                .withdraw_blackhole(
                    &"2001:db8::/64".parse().unwrap(),
                    "",
                    crate::fence::fixture::turn()
                )
                .await
                .is_err()
        );
        assert_eq!(announcer.announced_count().await, 0);
    }
}
