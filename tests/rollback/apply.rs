//! Exercise the actual CLI and PostgreSQL commit boundary, not a simulated
//! Result from the rollback implementation.
use super::*;
use jiff_sqlx::ToSqlx;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy)]
enum Interrupt {
    BothRestarts,
    SourceBeforeCommit,
    LostAcknowledgment,
}

// Relay only the disposable target fixture. Use PostgreSQL's CommandComplete
// frames as barriers so an interrupted COMMIT is known to have landed on T.
async fn interrupted(f: &Fixture, point: Interrupt) -> CliOutput {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "postgres://postgres:postgres@{}/postgres?sslmode=disable",
        listener.local_addr().unwrap()
    );
    let relay = async {
        let (mut cli, _) = listener.accept().await.unwrap();
        let address = f
            .t_url
            .split_once('@')
            .unwrap()
            .1
            .split_once('/')
            .unwrap()
            .0;
        let mut server = TcpStream::connect(address).await.unwrap();
        cli.set_nodelay(true).unwrap();
        server.set_nodelay(true).unwrap();
        let (mut incoming, mut downstream) = cli.split();
        let (mut replies, mut upstream) = server.split();
        let responses = async {
            let mut alters = 0;
            let mut frame = Vec::new();
            loop {
                let kind = replies.read_u8().await.unwrap();
                let size = replies.read_u32().await.unwrap();
                assert!((4..=16_777_216).contains(&size));
                frame.resize(size as usize - 4, 0);
                replies.read_exact(&mut frame).await.unwrap();
                if kind == b'C' {
                    if frame == b"ALTER SEQUENCE\0" {
                        alters += 1;
                    }
                    match point {
                        Interrupt::BothRestarts if alters == 2 => return,
                        Interrupt::SourceBeforeCommit if frame == b"INSERT 0 1\0" => {
                            assert_eq!(alters, 2);
                            let terminated: Vec<bool> = sqlx::query_scalar(
                                "SELECT pg_terminate_backend(pid,5000) FROM pg_locks WHERE locktype='advisory' AND objsubid=1 AND granted AND ((classid::bigint << 32) | objid::bigint)=$1")
                                .bind(LOCK_KEY).fetch_all(&f.s).await.unwrap();
                            assert_eq!(terminated, [true]);
                            downstream.write_u8(kind).await.unwrap();
                            downstream.write_u32(size).await.unwrap();
                            downstream.write_all(&frame).await.unwrap();
                            // Forward all remaining replies. Only the source has failed.
                            tokio::io::copy(&mut replies, &mut downstream)
                                .await
                                .unwrap();
                            return;
                        }
                        Interrupt::LostAcknowledgment if frame == b"COMMIT\0" => {
                            assert_eq!(alters, 2);
                            return;
                        }
                        _ => {}
                    }
                }
                downstream.write_u8(kind).await.unwrap();
                downstream.write_u32(size).await.unwrap();
                downstream.write_all(&frame).await.unwrap();
            }
        };
        tokio::select! {
            () = responses => {},
            result = tokio::io::copy(&mut incoming,&mut upstream) => {
                assert!(matches!(point, Interrupt::SourceBeforeCommit), "premature disconnect: {result:?}");
            }
        }
    };
    let (output, ()) = tokio::join!(
        run_cli(
            Some(&f.s_url),
            Some(&url),
            "json",
            &["rollback", "--commit"],
            &[]
        ),
        relay
    );
    output
}

#[tokio::test]
async fn rollback_commit_boundary() {
    let case = async {
        let f = Fixture::start().await;
        seed_canaries(&f).await;
        // Make the aborted transaction exercise a deadline, password copy
        // and revocation in addition to all three purges and both counters.
        let at = jiff::Timestamp::now();
        let target = routes::live(
            Uuid::from_u128(712),
            EDGE_POP,
            "203.0.113.100/32",
            at,
            at + jiff::SignedDuration::from_hours(1),
        );
        routes::insert_target(&f.t, &target).await;
        let mut source = target;
        source.expires_at = at - jiff::SignedDuration::from_secs(1);
        routes::insert_source(&f.s, &source).await;
        sqlx::query("UPDATE public.operators SET password_hash='CANARY-old-verifier'")
            .execute(&f.t)
            .await
            .unwrap();
        sqlx::query("UPDATE public.api_tokens SET revoked_at=now(), revoked_by='admin'")
            .execute(&f.s)
            .await
            .unwrap();
        let before = f.snapshot_all().await;
        for point in [Interrupt::BothRestarts, Interrupt::SourceBeforeCommit] {
            let out = interrupted(&f, point).await;
            assert_blocked_output(&out, "rollback database operation failed");
            assert_eq!(before, f.snapshot_all().await);
        }
        // A non-unique expression index forces a real server error specifically
        // on the receipt row. Every preceding write must roll back with it.
        sqlx::query("CREATE INDEX refuse_receipt ON public.audit_log (((details_json || 'CANARY-error')::integer)) WHERE action='rollback.apply'")
            .execute(&f.t).await.unwrap();
        let failure = f.commit(1).await;
        assert_blocker(&failure, "rollback database operation failed");
        assert!(!failure.to_string().contains("CANARY"));
        sqlx::query("DROP INDEX public.refuse_receipt")
            .execute(&f.t)
            .await
            .unwrap();
        let output = interrupted(&f, Interrupt::LostAcknowledgment).await;
        let unknown = assert_blocked_output(&output, "rollback commit outcome unknown");
        assert!(unknown["receipt_id"].is_null());
        assert_eq!(unknown["result"], "rollback commit outcome unknown");
        let advice = unknown["next_action"].as_str().unwrap();
        assert!(
            advice.contains("repeat prefixdctl rollback --commit")
                || advice.contains("Repeat prefixdctl rollback --commit")
        );
        assert!(!advice.contains("verify") && !advice.contains("start"));
        assert_eq!(before.0, snapshot(&f.s).await);
        let committed = f.snapshot_all().await;
        assert_ne!(before.1, committed.1);
        let applied: bool = sqlx::query_scalar(
            "SELECT
            (SELECT expires_at <= created_at FROM public.mitigations WHERE mitigation_id=$1)
            AND (SELECT password_hash=$2 FROM public.operators WHERE operator_id=$3)
            AND (SELECT revoked_by='prefixdctl' AND revoked_at IS NOT NULL FROM public.api_tokens)",
        )
        .bind(source.mitigation_id)
        .bind(ADMIN_PASSWORD_HASH)
        .bind(fixed_uuid(ADMIN_ID))
        .fetch_one(&f.t)
        .await
        .unwrap();
        assert!(applied);
        let receipts: Vec<Uuid> = sqlx::query_scalar(
            "SELECT audit_id FROM public.audit_log WHERE action='rollback.apply'",
        )
        .fetch_all(&f.t)
        .await
        .unwrap();
        assert_eq!(receipts.len(), 1);
        for _ in 0..2 {
            let repeated = f.commit(0).await;
            assert_eq!(repeated["result"], "already applied; 0 changes");
            assert_eq!(repeated["receipt_id"], receipts[0].to_string());
            assert_eq!(committed, f.snapshot_all().await);
        }
        sqlx::query("UPDATE public.audit_log SET details_json=jsonb_set(details_json::jsonb,'{counts,sessions_deleted}','17')::text WHERE action='rollback.apply'")
            .execute(&f.t).await.unwrap();
        assert_blocker(&f.commit(1).await, "rollback receipt missing or invalid");
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("commit boundary deadline");
}

#[tokio::test]
async fn rollback_first_diversion_after_restore() {
    use prefixd::db::{Repository, RepositoryTrait};
    use prefixd::scrubber::{DiversionStatus, ScrubberProfile};

    tokio::time::timeout(Duration::from_secs(120), async {
        let f = Fixture::start().await;
        let at = Timestamp::now();
        let drained = routes::diversion(
            Uuid::from_u128(608),
            EDGE_POP,
            101,
            DiversionStatus::Withdrawn,
            at,
            45,
        );
        routes::insert_diversion(&f.s, &drained, 101).await;
        let applied = f.commit(0).await;
        assert_eq!(
            applied["sequence_floors"]["scrubber_admission_revision"],
            102
        );
        f.verify(0).await;
        let fresh = routes::diversion(
            Uuid::from_u128(609),
            EDGE_POP,
            1,
            DiversionStatus::Pending,
            at,
            45,
        );
        let profile = ScrubberProfile {
            id: fresh.profile.id.clone(),
            revision: fresh.profile.revision.clone(),
            scope: fresh.profile.scope.clone(),
            ipv4_target: fresh.rule.target,
            ipv6_target: None,
            redirect_route_target: None,
            destinations: vec!["203.0.113.0/24".parse().unwrap()],
            router_peers: fresh.profile.router_peers.clone(),
            policy_binding: fresh.profile.policy_binding.clone(),
            qualification_receipt: fresh.profile.qualification_receipt.clone(),
            readiness_url: "https://127.0.0.1:1/readiness".into(),
            readiness_token_env: "READINESS_TOKEN".into(),
            max_ttl_seconds: 1800,
            max_active: 10,
            max_new_per_minute: 20,
            reserved_targets: vec![],
            return_leg: None,
        };
        let quotas = serde_json::from_str("{}").unwrap();
        let saved = Repository::new(f.t.clone())
            .admit_diversion(&fresh, &profile, &quotas, None)
            .await
            .unwrap();
        assert_eq!(saved.rule.revision, 102);
    })
    .await
    .expect("first admission deadline");
}

#[tokio::test]
async fn rollback_retired_pop_fences() {
    let case = async {
        let f = Fixture::start().await;
        let at = jiff::Timestamp::now();
        let mut west = routes::live(
            Uuid::from_u128(713),
            WEST_POP,
            "203.0.113.101/32",
            at,
            at + jiff::SignedDuration::from_hours(1),
        );
        let edge_key = fence_lock_key(&controller_owner(EDGE_POP, fixed_uuid(EDGE_TARGET_ID)));
        let west_key = fence_lock_key(&controller_owner(WEST_POP, fixed_uuid(WEST_TARGET_ID)));
        let verify = |format| {
            f.cli(
                Some(&f.s_url),
                Some(&f.t_url),
                format,
                &["rollback", "verify"],
                &[],
            )
        };

        routes::insert_source(&f.s, &west).await;
        routes::insert_target(&f.t, &west).await;
        f.commit(0).await;
        let edge = hold_advisory_lock(&f.t_url, edge_key).await;
        let blocked = assert_blocked_output(&verify("json").await, "rollback verification pending");
        let advice = blocked["next_action"].as_str().unwrap();
        assert!(advice.contains("controllers") && advice.contains(WEST_POP));
        assert!(!advice.contains("--commit") && !advice.contains(EDGE_POP));
        assert_eq!(blocked["warnings"], serde_json::json!([]));
        edge.close().await.unwrap();

        // Even a completed forced expiry still names this POP in the receipt.
        f.reset().await;
        let mut due = west.clone();
        due.expires_at = at;
        routes::insert_source(&f.s, &due).await;
        routes::insert_target(&f.t, &west).await;
        f.commit(0).await;
        let mut expiry = WithdrawalRequest::new(
            &west,
            true,
            "system",
            "scheduler",
            "TTL expired".into(),
            true,
        )
        .unwrap();
        expiry.target_id = Some(fixed_uuid(WEST_TARGET_ID));
        expiry.completed_at = Some(at);
        routes::insert_withdrawal(&f.t, &expiry).await;
        sqlx::query("UPDATE public.mitigations SET status='expired', withdrawn_at=$1, updated_at=$1 WHERE mitigation_id=$2")
            .bind(at.to_sqlx()).bind(west.mitigation_id).execute(&f.t).await.unwrap();
        f.verify(0).await;
        let edge = hold_advisory_lock(&f.t_url, edge_key).await;
        let blocked = assert_blocked_output(&verify("json").await, "rollback verification pending");
        assert!(blocked["next_action"].as_str().unwrap().contains(WEST_POP));
        edge.close().await.unwrap();

        f.reset().await;
        use prefixd::scrubber::DiversionStatus;
        let diversion =
            |status| routes::diversion(Uuid::from_u128(714), WEST_POP, 32, status, at, 102);
        let restored = diversion(DiversionStatus::Active);
        routes::insert_diversion(&f.s, &diversion(DiversionStatus::Withdrawn), 32).await;
        routes::insert_diversion(&f.t, &restored, 32).await;
        f.commit(0).await;
        let edge = hold_advisory_lock(&f.t_url, edge_key).await;
        let blocked = assert_blocked_output(&verify("json").await, "rollback verification pending");
        assert!(blocked["next_action"].as_str().unwrap().contains(WEST_POP));
        edge.close().await.unwrap();

        // The diversion was west's only work. Draining it does not retire west.
        routes::drain_diversion(&f, restored).await;
        f.verify(0).await;
        let edge = hold_advisory_lock(&f.t_url, edge_key).await;
        let blocked = assert_blocked_output(&verify("json").await, "rollback verification pending");
        assert!(blocked["next_action"].as_str().unwrap().contains(WEST_POP));
        assert_eq!(blocked["warnings"], serde_json::json!([]));
        edge.close().await.unwrap();

        f.reset().await;
        west.status = MitigationStatus::Expired;
        west.expires_at = at;
        west.withdrawn_at = Some(at);
        west.updated_at = at;
        routes::insert_source(&f.s, &west).await;
        routes::insert_target(&f.t, &west).await;
        f.commit(0).await;
        let edge = hold_advisory_lock(&f.t_url, edge_key).await;
        let output = verify("json").await;
        assert_eq!(output.code, 0, "{output:?}");
        let verified = parse_json(&output);
        assert_eq!(verified["result"], "rollback verified");
        assert_eq!(
            verified["warnings"],
            serde_json::json!([{"pop":WEST_POP,"message":"no active controller"}])
        );
        let table = verify("table").await;
        assert_eq!(table.code, 0, "{table:?}");
        assert!(
            table
                .stdout
                .contains("warning: POP west: no active controller")
        );
        let source = hold_advisory_lock(&f.s_url, west_key).await;
        assert_blocked_output(&verify("json").await, "controller fence held");
        source.close().await.unwrap();
        edge.close().await.unwrap();

        f.reset().await;
        for pool in [&f.s, &f.t] {
            sqlx::query("DELETE FROM public.speaker_pop_bindings")
                .execute(pool)
                .await
                .unwrap();
        }
        f.commit(0).await;
        let unrelated = hold_advisory_lock(&f.t_url, edge_key).await;
        let blocked = assert_blocked_output(&verify("json").await, "rollback verification pending");
        assert!(
            blocked["next_action"]
                .as_str()
                .unwrap()
                .contains("No POP is registered")
        );
        unrelated.close().await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("retired POP verification deadline");
}

#[tokio::test]
async fn rollback_commit_race_and_verify_gate() {
    let case = async {
        let f = Fixture::start().await;
        let premature = f.verify(1).await;
        assert_blocker(&premature, "rollback receipt missing or invalid");
        assert!(
            premature["next_action"]
                .as_str()
                .unwrap()
                .contains("rollback --commit")
        );
        let mut writer = f.t.begin().await.unwrap();
        sqlx::query("LOCK TABLE public.events IN ROW EXCLUSIVE MODE")
            .execute(&mut *writer)
            .await
            .unwrap();
        let competitor = async {
            sqlx::raw_sql("SET LOCAL statement_timeout='5s'; DO $$ BEGIN LOOP
                EXIT WHEN EXISTS (SELECT FROM pg_locks WHERE NOT granted AND relation='public.events'::regclass
                AND mode='ShareRowExclusiveLock' AND pg_backend_pid()=ANY(pg_blocking_pids(pid)));
                END LOOP; END $$").execute(&mut *writer).await.unwrap();
            let out = run_cli(
                Some(&f.s_url),
                Some(&f.t_url),
                "json",
                &["rollback", "--commit"],
                &[],
            )
            .await;
            assert_blocked_output(&out, "migration or rollback lock busy");
            writer.rollback().await.unwrap();
        };
        let (result, ()) = tokio::join!(f.commit(0), competitor);
        assert_eq!(result["result"], "rollback applied");
        let no_fence = f
            .cli(
                Some(&f.s_url),
                Some(&f.t_url),
                "json",
                &["rollback", "verify"],
                &[],
            )
            .await;
        let pending = assert_blocked_output(&no_fence, "rollback verification pending");
        let advice = pending["next_action"].as_str().unwrap();
        assert!(advice.contains("At least one registered POP"));
        assert!(advice.contains(EDGE_POP) && advice.contains(WEST_POP));
        assert!(!advice.contains("--commit"));
        let table = f
            .cli(
                Some(&f.s_url),
                Some(&f.t_url),
                "table",
                &["--token-file", "/does/not/exist", "rollback", "--commit"],
                &[],
            )
            .await;
        assert_eq!(table.code, 0, "{table:?}");
        assert!(table.stdout.contains("already applied; 0 changes"));
        assert_eq!(f.verify(0).await["result"], "rollback verified");
        sqlx::query("INSERT INTO public.audit_log(audit_id,timestamp,actor_type,action,details_json) VALUES(gen_random_uuid(),now(),'system','activity','{}')").execute(&f.t).await.unwrap();
        assert_blocker(&f.commit(1).await, "rollback state differs from receipt");
        assert_eq!(f.verify(0).await["result"], "rollback verified");
        sqlx::query("SELECT nextval('public.oidc_sign_in_order')")
            .execute(&f.s)
            .await
            .unwrap();
        assert_blocker(&f.verify(1).await, "rollback state differs from receipt");
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("commit and verify deadline");
}
