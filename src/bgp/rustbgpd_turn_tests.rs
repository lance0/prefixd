//! Every mutation checks its controller turn, and an add its expiry, right
//! before each send, against a real tonic channel and server in memory.

use super::*;
use crate::bgp::announcer::{Attempts, Stop};
use crate::clock::ManualClock;
use crate::domain::{FlowSpecNlri, VpnFlowSpecFamily, VpnFlowSpecIdentity};
use crate::fence::ControllerFence;
use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};
use tokio::sync::Notify;
use tonic::{Response, Status};

const OWNER: &str = "prefixd.test.0123456789abcdef";
/// Longer than any wait here needs, shorter than the 30 s attempt deadline.
const WATCHDOG: Duration = Duration::from_secs(10);

/// A handshake: the server reports that it is inside, then waits to be let go.
#[derive(Clone, Default)]
struct Gate {
    closed: Arc<AtomicBool>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl Gate {
    async fn pass(&self) {
        if self.closed.load(SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
    }

    fn close(&self) {
        self.closed.store(true, SeqCst);
    }

    fn open(&self) {
        self.closed.store(false, SeqCst);
        self.release.notify_one();
    }
}

/// Records every mutation that arrives, before it answers.
#[derive(Clone, Default)]
struct Daemon {
    sent: Arc<Mutex<Vec<String>>>,
    /// Told once a mutation was recorded.
    received: Arc<Notify>,
    errors: Arc<Mutex<VecDeque<Status>>>,
    replied: Arc<AtomicUsize>,
    reply: Gate,
}

impl Daemon {
    async fn mutate(&self, operation: &str, key: String) -> std::result::Result<(), Status> {
        self.sent.lock().unwrap().push(format!("{operation} {key}"));
        self.received.notify_one();
        self.reply.pass().await;
        self.replied.fetch_add(1, SeqCst);
        match self.errors.lock().unwrap().pop_front() {
            Some(status) => Err(status),
            None => Ok(()),
        }
    }

    fn sent(&self) -> Vec<String> {
        self.sent.lock().unwrap().clone()
    }
}

fn key(components: &[pb::FlowSpecComponent]) -> String {
    components[0].prefix.clone()
}

#[tonic::async_trait]
impl pb::injection_service_server::InjectionService for Daemon {
    async fn add_flow_spec(
        &self,
        request: Request<pb::AddFlowSpecRequest>,
    ) -> std::result::Result<Response<pb::AddFlowSpecResponse>, Status> {
        self.mutate("AddFlowSpec", key(&request.get_ref().components))
            .await?;
        Ok(Response::new(pb::AddFlowSpecResponse { outcome: 1 }))
    }

    async fn add_leased_flow_spec(
        &self,
        request: Request<pb::AddLeasedFlowSpecRequest>,
    ) -> std::result::Result<Response<pb::AddLeasedFlowSpecResponse>, Status> {
        let rule = request.into_inner().rule.unwrap();
        self.mutate("AddLeasedFlowSpec", key(&rule.components))
            .await?;
        Ok(Response::new(pb::AddLeasedFlowSpecResponse {
            result: Some(pb::AddFlowSpecResponse { outcome: 1 }),
            generation: generation(),
        }))
    }

    async fn delete_flow_spec(
        &self,
        request: Request<pb::DeleteFlowSpecRequest>,
    ) -> std::result::Result<Response<pb::DeleteFlowSpecResponse>, Status> {
        self.mutate("DeleteFlowSpec", key(&request.get_ref().components))
            .await?;
        Ok(Response::new(pb::DeleteFlowSpecResponse { outcome: 1 }))
    }

    async fn add_path(
        &self,
        request: Request<pb::AddPathRequest>,
    ) -> std::result::Result<Response<pb::AddPathResponse>, Status> {
        self.mutate("AddPath", request.into_inner().prefix).await?;
        Ok(Response::new(pb::AddPathResponse { outcome: 1 }))
    }

    async fn add_leased_path(
        &self,
        request: Request<pb::AddLeasedPathRequest>,
    ) -> std::result::Result<Response<pb::AddLeasedPathResponse>, Status> {
        let path = request.into_inner().path.unwrap();
        self.mutate("AddLeasedPath", path.prefix).await?;
        Ok(Response::new(pb::AddLeasedPathResponse {
            result: Some(pb::AddPathResponse { outcome: 1 }),
            generation: generation(),
        }))
    }

    async fn delete_path(
        &self,
        request: Request<pb::DeletePathRequest>,
    ) -> std::result::Result<Response<pb::DeletePathResponse>, Status> {
        self.mutate("DeletePath", request.into_inner().prefix)
            .await?;
        Ok(Response::new(pb::DeletePathResponse { outcome: 1 }))
    }
}

fn generation() -> Option<pb::LeaseGeneration> {
    Some(pb::LeaseGeneration {
        incarnation: 1,
        sequence: 1,
    })
}

struct Server(tokio::task::JoinHandle<()>);

impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type Connections = tokio::sync::mpsc::UnboundedSender<std::io::Result<tokio::io::DuplexStream>>;

/// The daemon without a socket. A paused clock moves only when no task can run.
/// In memory that means every byte was delivered and handled; over a socket one
/// could still be on its way when a timer fires.
fn listen(daemon: &Daemon) -> (Connections, Server) {
    let (connections, mut accepted) = tokio::sync::mpsc::unbounded_channel();
    let incoming = futures_util::stream::poll_fn(move |context| accepted.poll_recv(context));
    let server = tonic::transport::Server::builder()
        .add_service(pb::injection_service_server::InjectionServiceServer::new(
            daemon.clone(),
        ))
        .serve_with_incoming(incoming);
    (
        connections,
        Server(tokio::spawn(async move { server.await.unwrap() })),
    )
}

fn dial(
    connections: &Connections,
) -> std::io::Result<hyper_util::rt::TokioIo<tokio::io::DuplexStream>> {
    let (client, server) = tokio::io::duplex(1 << 16);
    connections
        .send(Ok(server))
        .map_err(|_| std::io::ErrorKind::ConnectionRefused)?;
    Ok(hyper_util::rt::TokioIo::new(client))
}

async fn speaker(daemon: &Daemon) -> (RustBgpdAnnouncer, Server) {
    let (connections, server) = listen(daemon);
    let channel = Endpoint::from_static("http://speaker.invalid")
        .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
            std::future::ready(dial(&connections))
        }))
        .await
        .unwrap();
    (RustBgpdAnnouncer::new(channel, None), server)
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Add,
    AddLeased,
    Delete,
    AddPath,
    AddLeasedPath,
    DeletePath,
}

const OPS: [Op; 6] = [
    Op::Add,
    Op::AddLeased,
    Op::Delete,
    Op::AddPath,
    Op::AddLeasedPath,
    Op::DeletePath,
];

impl Op {
    fn is_add(self) -> bool {
        !matches!(self, Self::Delete | Self::DeletePath)
    }
}

/// One controller, the mitigation's expiry and the clock both are judged by.
struct Scene {
    fence: Arc<ControllerFence>,
    turn: Turn,
    clock: ManualClock,
    expires_at: chrono::DateTime<chrono::Utc>,
}

impl Scene {
    /// A mitigation with `lifetime` left.
    fn new(lifetime: Duration) -> Self {
        let now = chrono::Utc::now();
        let fence = Arc::new(ControllerFence::new(true));
        Self {
            turn: fence.begin_turn().unwrap(),
            fence,
            clock: ManualClock::new(now),
            expires_at: now + lifetime,
        }
    }

    fn lose(&self, regained: bool) {
        self.fence.set(false);
        self.fence.set(regained);
    }

    async fn run(
        &self,
        speaker: &RustBgpdAnnouncer,
        op: Op,
        bounded: bool,
        scope: Option<&VpnFlowSpecIdentity>,
    ) -> Result<()> {
        let auth = AddAuth::new(&self.turn, self.expires_at, &self.clock);
        let mut rule = FlowSpecRule::new(
            FlowSpecNlri {
                scope: scope.cloned(),
                dst_prefix: "192.0.2.1/32".into(),
                ..Default::default()
            },
            FlowSpecAction::discard(),
        );
        if scope.is_some() {
            rule = rule.with_route_targets(vec!["64500:777".into()]);
        }
        let leased = rule.clone().with_owner(OWNER);
        let route = BlackholeRoute::new(
            "192.0.2.1/32".parse().unwrap(),
            "192.0.2.66".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap();
        let prefix = route.prefix();
        let turn = &self.turn;
        match (op, bounded) {
            (Op::Add, false) => speaker.announce(&rule, auth).await,
            (Op::Add, true) => speaker.announce_bounded(&rule, auth).await,
            (Op::AddLeased, false) => speaker.announce_leased(&leased, 60, auth).await.map(drop),
            (Op::AddLeased, true) => speaker
                .announce_leased_bounded(&leased, 60, auth)
                .await
                .map(drop),
            (Op::Delete, false) => speaker.withdraw(&rule, turn).await,
            (Op::Delete, true) => speaker.withdraw_bounded(&rule, turn).await,
            (Op::AddPath, false) => speaker.announce_blackhole(&route, auth).await.map(drop),
            (Op::AddPath, true) => speaker
                .announce_blackhole_bounded(&route, auth)
                .await
                .map(drop),
            (Op::AddLeasedPath, false) => speaker
                .announce_leased_blackhole(&route.with_owner(OWNER), 60, auth)
                .await
                .map(drop),
            (Op::AddLeasedPath, true) => speaker
                .announce_leased_blackhole_bounded(&route.with_owner(OWNER), 60, auth)
                .await
                .map(drop),
            (Op::DeletePath, false) => speaker.withdraw_blackhole(&prefix, "", turn).await,
            (Op::DeletePath, true) => speaker.withdraw_blackhole_bounded(&prefix, "", turn).await,
        }
    }
}

/// How the authority for a mutation ends, and the control where it does not.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Live,
    AtExpiry,
    PastExpiry,
    Lost,
    Regained,
}

const ENDS: [End; 5] = [
    End::Live,
    End::AtExpiry,
    End::PastExpiry,
    End::Lost,
    End::Regained,
];

impl End {
    fn apply(self, scene: &Scene) {
        let moment = chrono::TimeDelta::milliseconds(1);
        match self {
            // As late as the timers of a loaded test machine allow.
            Self::Live => scene
                .clock
                .set(scene.expires_at - chrono::TimeDelta::seconds(20)),
            Self::AtExpiry => scene.clock.set(scene.expires_at),
            Self::PastExpiry => scene.clock.set(scene.expires_at + moment),
            Self::Lost => scene.lose(false),
            Self::Regained => scene.lose(true),
        }
    }

    /// A delete has no expiry.
    fn stops(self, op: Op) -> bool {
        match self {
            Self::Live => false,
            Self::AtExpiry | Self::PastExpiry => op.is_add(),
            Self::Lost | Self::Regained => true,
        }
    }
}

fn vpn() -> VpnFlowSpecIdentity {
    VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, "64500:40").unwrap()
}

/// Virtual time when the test has paused it, so it costs nothing to wait.
async fn within<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(WATCHDOG, work)
        .await
        .expect("the handshake did not finish")
}

/// No mutation can start without authority, under either policy.
#[tokio::test]
async fn no_mutation_starts_without_a_live_turn_and_lifetime() {
    let daemon = Daemon::default();
    let (speaker, _server) = speaker(&daemon).await;
    for op in OPS {
        for bounded in [false, true] {
            for end in ENDS {
                let case = format!("{op:?}, bounded {bounded}, {end:?}");
                let scene = Scene::new(Duration::from_secs(600));
                end.apply(&scene);
                daemon.sent.lock().unwrap().clear();
                let result = within(scene.run(&speaker, op, bounded, None)).await;
                assert_eq!(result.is_err(), end.stops(op), "{case}: {result:?}");
                assert_eq!(daemon.sent().len(), usize::from(!end.stops(op)), "{case}");
                if matches!(end, End::Lost | End::Regained) {
                    assert!(matches!(result, Err(PrefixdError::FenceLost)), "{case}");
                }
            }
        }
    }
}

/// Connection setup costs two seconds. The slow VPN add gets only the remainder.
#[tokio::test(start_paused = true)]
async fn a_bounded_mutation_shares_one_deadline_with_connection_setup() {
    let daemon = Daemon::default();
    let (speaker, entered, open, _server) = queued_channel(&daemon).await;
    let scope = vpn();
    let scene = Scene::new(Duration::from_secs(600));
    daemon.reply.close();
    let started = tokio::time::Instant::now();
    let call = scene.run(&speaker, Op::Add, true, Some(&scope));
    let connect = async {
        entered.notified().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        open.send(()).unwrap();
        daemon.reply.entered.notified().await;
    };
    let (result, ()) = within(async { tokio::join!(call, connect) }).await;
    assert!(result.is_err());
    assert_eq!(daemon.sent().len(), 1, "the mutation was sent and held");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= GUARDED_RPC_DEADLINE
            && elapsed <= GUARDED_RPC_DEADLINE + Duration::from_millis(2),
        "{elapsed:?}"
    );
    tokio::time::resume();
}

/// The first attempt fails and may have landed. During the backoff the turn or
/// the mitigation ends: no second attempt, and the first error is kept.
#[tokio::test]
async fn nothing_is_retried_once_the_authority_ended_during_a_backoff() {
    for op in OPS {
        for end in ENDS {
            let case = format!("{op:?}, {end:?}");
            let daemon = Daemon::default();
            let (speaker, _server) = speaker(&daemon).await;
            daemon
                .errors
                .lock()
                .unwrap()
                .push_back(Status::unavailable("restarting"));
            let scene = Scene::new(Duration::from_secs(600));
            tokio::time::pause();
            let started = tokio::time::Instant::now();
            let call = scene.run(&speaker, op, false, None);
            // In memory, this timer can fire only once the reply was handled and
            // the call itself waits: 50 ms into its 100 ms backoff.
            let end_during_backoff = async {
                daemon.received.notified().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert_eq!(daemon.replied.load(SeqCst), 1, "{case}");
                end.apply(&scene);
            };
            let (result, ()) = within(async { tokio::join!(call, end_during_backoff) }).await;
            let elapsed = started.elapsed();
            tokio::time::resume();
            if end.stops(op) {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("Unavailable"), "{case}: {error}");
                assert_eq!(daemon.sent().len(), 1, "{case}");
                // A lost turn ends the wait at once. A stepped clock is read
                // at its end.
                let lost = matches!(end, End::Lost | End::Regained);
                let most = Duration::from_millis(if lost { 52 } else { 102 });
                assert!(elapsed <= most, "{case}: {elapsed:?}");
            } else {
                result.unwrap();
                assert_eq!(daemon.sent().len(), 2, "{case}");
            }
        }
    }
}

/// A lifetime that ends inside the backoff ends the wait, not the next attempt.
#[tokio::test]
async fn a_backoff_never_outlives_the_mitigation() {
    let daemon = Daemon::default();
    let (speaker, _server) = speaker(&daemon).await;
    daemon
        .errors
        .lock()
        .unwrap()
        .push_back(Status::unavailable("restarting"));
    let scene = Scene::new(Duration::from_millis(60));
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let error = within(scene.run(&speaker, Op::Add, false, None))
        .await
        .unwrap_err()
        .to_string();
    let elapsed = started.elapsed();
    tokio::time::resume();
    assert!(error.contains("Unavailable"), "{error}");
    assert_eq!(daemon.sent().len(), 1);
    assert!(elapsed <= Duration::from_millis(62), "{elapsed:?}");
}

/// An owner mismatch proves that its own attempt changed nothing. After an
/// attempt with an unknown outcome it proves nothing about the call.
#[tokio::test]
async fn a_later_owner_mismatch_never_hides_an_ambiguous_attempt() {
    for op in OPS {
        for ambiguous in [false, true] {
            let daemon = Daemon::default();
            let (speaker, _server) = speaker(&daemon).await;
            let mismatch = Status::failed_precondition("held by another owner");
            let before = ambiguous.then(|| Status::unavailable("restarting"));
            daemon
                .errors
                .lock()
                .unwrap()
                .extend(before.into_iter().chain([mismatch]));
            let scene = Scene::new(Duration::from_secs(600));
            let error = within(scene.run(&speaker, op, false, None))
                .await
                .unwrap_err();
            assert_eq!(
                matches!(error, PrefixdError::InjectionOwnerMismatch { .. }),
                !ambiguous,
                "{op:?}, ambiguous {ambiguous}: {error}"
            );
            assert_eq!(daemon.sent().len(), 1 + usize::from(ambiguous), "{op:?}");
        }
    }
}

#[tokio::test]
async fn background_budget_releases_queued_withdrawal_after_late_refusal() {
    let _guard = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let daemon = Daemon::default();
    daemon.reply.close();
    daemon
        .errors
        .lock()
        .unwrap()
        .push_back(Status::unavailable("late"));
    let (speaker, _server) = speaker(&daemon).await;
    tokio::time::pause();
    crate::api::handlers::wedged_speaker_tests::queued_withdrawal(
        Arc::new(speaker),
        &daemon.reply.entered,
        async {
            tokio::time::advance(Duration::from_millis(29_950)).await;
            daemon.reply.open();
        },
    )
    .await;
    assert_eq!(daemon.sent().len(), 1);
}

#[tokio::test]
async fn background_budget_covers_all_rustbgpd_mutations() {
    for op in OPS {
        let daemon = Daemon::default();
        let (speaker, _server) = speaker(&daemon).await;
        let scene = Scene::new(Duration::from_secs(600));
        tokio::time::pause();
        let logs = crate::test_support::CapturedLogs::default();
        let _capture = crate::test_support::capture(
            tracing_subscriber::fmt().with_writer(logs.clone()).finish(),
        );
        daemon
            .errors
            .lock()
            .unwrap()
            .push_back(Status::unavailable("fast"));
        let start = tokio::time::Instant::now();
        within(scene.run(&speaker, op, false, None)).await.unwrap();
        assert_eq!(daemon.sent().len(), 2, "{op:?}");
        assert!(
            (Duration::from_millis(100)..=Duration::from_millis(102)).contains(&start.elapsed())
        );
        assert_eq!(logs.text().matches("retrying rustbgpd RPC").count(), 1);
        logs.clear();
        for ms in [5000, 15000, 25000, 29950] {
            daemon.reply.close();
            if ms == 29950 {
                daemon
                    .errors
                    .lock()
                    .unwrap()
                    .push_back(Status::deadline_exceeded("late"));
            }
            let count = daemon.sent().len();
            let start = tokio::time::Instant::now();
            let (result, ()) = tokio::join!(scene.run(&speaker, op, false, None), async {
                within(daemon.reply.entered.notified()).await;
                tokio::time::advance(Duration::from_millis(ms)).await;
                daemon.reply.open();
            });
            let elapsed = start.elapsed();
            assert_eq!(daemon.sent().len(), count + 1, "{op:?}: {ms}");
            if ms == 29950 {
                assert!(result.unwrap_err().to_string().contains("DeadlineExceeded"));
                assert!(!logs.text().contains("retrying rustbgpd RPC"), "{op:?}");
                assert_eq!(elapsed, Duration::from_millis(ms), "{op:?}");
            } else {
                result.unwrap();
                assert_eq!(elapsed, Duration::from_millis(ms));
            }
        }
        tokio::time::resume();
    }
}

#[tokio::test]
async fn background_budget_clips_rustbgpd_retry_without_losing_ambiguity() {
    let (speaker, _server) = speaker(&Daemon::default()).await;
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let mut budgets = Vec::new();
    let result: Result<()> = speaker
        .mutation_call(
            "AddFlowSpec",
            RetryPolicy::Durable,
            Mutation::Add(crate::fence::fixture::auth()),
            |left| {
                budgets.push(left);
                let first = budgets.len() == 1;
                async move {
                    if first {
                        tokio::time::advance(Duration::from_secs(20)).await;
                        Err(Status::unavailable("first"))
                    } else {
                        std::future::pending().await
                    }
                }
            },
        )
        .await;
    let error = result.unwrap_err();
    assert!(error.to_string().contains("Unavailable"), "{error}");
    // Pausing after connect can leave the timer wheel between millisecond ticks.
    assert_eq!(budgets.len(), 2);
    assert_eq!(budgets[0], Duration::from_secs(30));
    assert!((Duration::from_millis(9899)..=Duration::from_millis(9900)).contains(&budgets[1]));
    assert!((Duration::from_secs(30)..=Duration::from_millis(30_001)).contains(&start.elapsed()));
}

/// With a live turn and lifetime the policies are unchanged: three attempts
/// 100 and 200 ms apart, one under a bounded policy,
/// and no retry of a status that says why it refused.
#[tokio::test]
async fn live_authority_keeps_the_retry_policy() {
    let scope = vpn();
    for (op, bounded, status, scope, attempts, waited) in [
        (Op::Add, false, Code::Unavailable, Some(&scope), 3, 300),
        (Op::Delete, false, Code::Unavailable, None, 3, 300),
        (
            Op::AddLeasedPath,
            false,
            Code::DeadlineExceeded,
            None,
            3,
            300,
        ),
        (Op::Add, true, Code::Unavailable, Some(&scope), 1, 0),
        (Op::DeletePath, true, Code::Unavailable, None, 1, 0),
        (Op::Add, false, Code::InvalidArgument, None, 1, 0),
        (Op::AddPath, false, Code::Cancelled, None, 1, 0),
    ] {
        let case = format!("{op:?}, bounded {bounded}, {status:?}");
        let daemon = Daemon::default();
        let (speaker, _server) = speaker(&daemon).await;
        daemon
            .errors
            .lock()
            .unwrap()
            .extend((0..5).map(|_| Status::new(status, "refused")));
        let scene = Scene::new(Duration::from_secs(600));
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        within(scene.run(&speaker, op, bounded, scope))
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        tokio::time::resume();
        assert_eq!(daemon.sent().len(), attempts, "{case}");
        let waited = Duration::from_millis(waited);
        assert!(
            elapsed >= waited && elapsed <= waited + Duration::from_millis(5),
            "{case}: {elapsed:?}"
        );
    }
}

/// The daemon applies the mutation and holds its reply, so canceling is not
/// proof that nothing was sent. The turn or the mitigation ends, then the
/// success arrives: it must not be reported as one, and nothing is retried.
#[tokio::test]
async fn a_reply_after_the_authority_ended_confirms_nothing() {
    for op in OPS {
        for end in ENDS {
            let case = format!("{op:?}, {end:?}");
            let daemon = Daemon::default();
            let (speaker, _server) = speaker(&daemon).await;
            let scene = Scene::new(Duration::from_secs(600));
            daemon.reply.close();
            let mut call = Box::pin(scene.run(&speaker, op, false, None));
            within(async {
                tokio::select! {
                    result = &mut call => panic!("{case}: answered early: {result:?}"),
                    () = daemon.reply.entered.notified() => {}
                }
            })
            .await;
            // The call is not polled here, so the success and the end of its
            // authority are both ready when it runs again.
            daemon.reply.open();
            within(async {
                while daemon.replied.load(SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            end.apply(&scene);
            let result = within(call).await;
            if end.stops(op) {
                let error = result.unwrap_err();
                assert!(
                    matches!(
                        (&error, op.is_add()),
                        (PrefixdError::BgpAnnouncementFailed(_), true)
                            | (PrefixdError::BgpWithdrawalFailed(_), false)
                    ),
                    "{case}: {error:?}"
                );
                assert!(error.to_string().contains("unconfirmed"), "{case}: {error}");
            } else {
                result.unwrap();
            }
            assert_eq!(daemon.sent().len(), 1, "{case}");
        }
    }
}

/// A channel whose first connection is held, with a request already queued in
/// it. `open` lets the connection through.
async fn queued_channel(
    daemon: &Daemon,
) -> (
    RustBgpdAnnouncer,
    Arc<Notify>,
    tokio::sync::oneshot::Sender<()>,
    Server,
) {
    let (connections, server) = listen(daemon);
    let entered = Arc::new(Notify::new());
    let (open, opened) = tokio::sync::oneshot::channel::<()>();
    let opened = Arc::new(Mutex::new(Some(opened)));
    let connecting = entered.clone();
    let channel = Endpoint::from_static("http://speaker.invalid").connect_with_connector_lazy(
        tower::service_fn(move |_: tonic::transport::Uri| {
            let (connecting, opened) = (connecting.clone(), opened.lock().unwrap().take());
            let connections = connections.clone();
            async move {
                connecting.notify_one();
                if let Some(opened) = opened {
                    let _ = opened.await;
                }
                dial(&connections)
            }
        }),
    );
    (RustBgpdAnnouncer::new(channel, None), entered, open, server)
}

/// The request sits in the channel while its connection is still being made.
/// When the mitigation expires or the turn ends, the call ends then, not at
/// its 30 s deadline, and the channel never sends it: a later request on the
/// same channel is the only one the daemon receives.
#[tokio::test]
async fn a_queued_request_is_abandoned_with_its_authority() {
    for (op, end) in [
        (Op::Add, End::PastExpiry),
        (Op::Add, End::Regained),
        (Op::Delete, End::Regained),
        (Op::AddLeasedPath, End::PastExpiry),
        (Op::AddPath, End::Lost),
        (Op::DeletePath, End::Lost),
    ] {
        let case = format!("{op:?}, {end:?}");
        let daemon = Daemon::default();
        let (speaker, entered, open, _server) = queued_channel(&daemon).await;
        let scene = Scene::new(Duration::from_secs(1));
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let call = scene.run(&speaker, op, false, None);
        let interrupt = async {
            entered.notified().await;
            // The lifetime needs no step: its own timer ends the call.
            if end != End::PastExpiry {
                end.apply(&scene);
            }
        };
        let (result, ()) = within(async { tokio::join!(call, interrupt) }).await;
        let elapsed = started.elapsed();
        tokio::time::resume();
        let error = result.unwrap_err().to_string();
        assert!(error.contains("unconfirmed"), "{case}: {error}");
        // Ended by its own authority, long before any policy deadline.
        assert!(
            elapsed <= Duration::from_millis(1002),
            "{case}: {elapsed:?}"
        );

        open.send(()).unwrap();
        let sentinel = FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: "198.51.100.1/32".into(),
                ..Default::default()
            },
            FlowSpecAction::discard(),
        );
        within(speaker.announce(&sentinel, crate::fence::fixture::auth()))
            .await
            .unwrap();
        assert_eq!(daemon.sent(), ["AddFlowSpec 198.51.100.1/32"], "{case}");
    }
}

/// The control: let through while its authority is live, the queued request
/// reaches the daemon exactly once.
#[tokio::test]
async fn a_queued_request_with_live_authority_is_sent_once() {
    for op in OPS {
        let daemon = Daemon::default();
        let (speaker, entered, open, _server) = queued_channel(&daemon).await;
        let scene = Scene::new(Duration::from_secs(600));
        let call = scene.run(&speaker, op, false, None);
        let release = async {
            entered.notified().await;
            assert!(daemon.sent().is_empty());
            open.send(()).unwrap();
        };
        let (result, ()) = within(async { tokio::join!(call, release) }).await;
        result.unwrap();
        assert_eq!(daemon.sent().len(), 1, "{op:?}");
    }
}

/// The lifetime's boundary is closed, and a clock stepping back extends nothing.
#[tokio::test(start_paused = true)]
async fn an_add_lifetime_is_exclusive_and_never_grows() {
    let second = Duration::from_secs(1);
    let now = tokio::time::Instant::now();
    let policy_end = now + 30 * second;
    let scene = Scene::new(second);
    let add = Mutation::Add(AddAuth::new(&scene.turn, scene.expires_at, &scene.clock));
    let check = |mutation, end| Attempts::new(mutation).check(end);
    assert_eq!(check(add, policy_end), Ok(now + second));
    let moment = chrono::TimeDelta::milliseconds(1);
    scene.clock.set(scene.expires_at - moment);
    assert_eq!(check(add, policy_end), Ok(now + Duration::from_millis(1)));
    scene.clock.set(scene.expires_at);
    assert_eq!(check(add, policy_end), Err(Stop::Expired));
    let delete = Mutation::Delete(&scene.turn);
    assert_eq!(check(delete, policy_end), Ok(policy_end));
    assert_eq!(check(delete, now), Err(Stop::Budget));

    // A lifetime of centuries does not overflow an `Instant`.
    let forever = AddAuth::new(
        &scene.turn,
        chrono::DateTime::<chrono::Utc>::MAX_UTC,
        &scene.clock,
    );
    assert_eq!(check(Mutation::Add(forever), policy_end), Ok(policy_end));

    // One second left when the call starts; then the clock steps back an hour.
    scene
        .clock
        .set(scene.expires_at - chrono::TimeDelta::seconds(1));
    let mut attempts = Attempts::new(add);
    attempts.prepare(policy_end, async {}).await.unwrap();
    scene.clock.advance(-chrono::TimeDelta::hours(1));
    let stop = attempts
        .prepare(policy_end, std::future::pending::<()>())
        .await;
    assert_eq!(stop, Err(Stop::Expired));
    assert!(now.elapsed() <= second + Duration::from_millis(2));

    // Also when the first attempt had less time than the mitigation: 40 s left,
    // 20 s spent under a 30 s budget, and only 20 s more after the step.
    let scene = Scene::new(40 * second);
    let add = Mutation::Add(AddAuth::new(&scene.turn, scene.expires_at, &scene.clock));
    let mut attempts = Attempts::new(add);
    let start = tokio::time::Instant::now();
    let first = attempts.prepare(start + 30 * second, tokio::time::sleep(20 * second));
    first.await.unwrap();
    scene.clock.advance(-chrono::TimeDelta::hours(1));
    let retry = attempts.prepare(start + 50 * second, std::future::pending::<()>());
    assert_eq!(retry.await, Err(Stop::Expired));
    let elapsed = start.elapsed();
    assert!(elapsed >= 40 * second, "{elapsed:?}");
    assert!(
        elapsed <= 40 * second + Duration::from_millis(2),
        "{elapsed:?}"
    );
}
