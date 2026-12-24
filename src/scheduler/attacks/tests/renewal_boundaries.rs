//! Controlled time at the database decision and the lifecycle queue.
use super::renewal_lease::leased;
use super::renewal_races::{AT_COMMIT, block, lock_control};
use super::renewal_ticks::scheduler;
use super::*;
use crate::db::turn_tests::postgres;
use crate::observability::metrics::{ATTACK_RENEWAL_FAILURES, METRICS_TEST_LOCK};
use crate::scheduler::renewal::renew_due;
use sqlx::postgres::PgPoolOptions;
/// A stream of xorshift numbers; the seed is in the failure message.
struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
    fn pick<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }
}

/// One victim, one to four bans of two sources with their own TTL, then one check
/// at an instant on or one microsecond beside a boundary of the decision.
async fn boundary(db: &Db, seed: u64) -> Vec<(usize, Timestamp, Option<Timestamp>)> {
    let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let start: Timestamp = "2026-12-20T00:00:00.123457Z".parse().unwrap();
    let ttls = [r.pick(&[30u32, 31, 61, 120]), r.pick(&[30u32, 33, 90, 121])];
    let age = r.pick(&[125u32, 130, 150, 7200]);
    let life = r.pick(&[None, None, Some(125u32), Some(151)]);
    let yaml = format!(
        "playbooks:
  - name: am
    match: {{vector: udp_flood, source: alertmanager}}
    steps: [{{action: police, rate_bps: 5000000, ttl_seconds: {}}}]
  - name: rest
    match: {{vector: udp_flood}}
    steps: [{{action: police, rate_bps: 5000000, ttl_seconds: {}}}]",
        ttls[1], ttls[0]
    );
    let clock = Arc::new(ManualClock::new(start));
    let w = World::in_dir_playbooks(db, clock.clone(), ".".into(), &yaml, |s| {
        s.timers.open_attack_max_age_seconds.police = age;
        s.guardrails.max_lifetime_seconds = life;
    });
    let freeze = async |at: Timestamp| {
        clock.set(at);
        if let Db::Postgres(pool) = db {
            sqlx::query("UPDATE frozen.at SET t = $1")
                .bind(at.to_sqlx())
                .execute(pool)
                .await
                .unwrap();
        }
    };
    let mut at = start;
    let mut received = Vec::new();
    for n in 0..1 + r.below(4) {
        freeze(at).await;
        let mut body = ban(&format!("b{n}"));
        let from_am = r.below(2) == 1;
        if from_am {
            body["source"] = json!("alertmanager");
        }
        let (status, answer) = w.event(body).await;
        if status == StatusCode::ACCEPTED {
            received.push(at);
        } else {
            // A later ban can itself exceed the lifetime (seed 43).
            assert_eq!(
                answer["code"], "lifetime_cap_exceeded",
                "seed {seed}: {answer}"
            );
        }
        // Sometimes two reports at the same instant.
        at += SignedDuration::from_micros(r.pick(&[0, 1, 999_999, 7_000_001, 14_500_000]));
    }
    let rules = w.rules().await;
    assert_eq!(rules.len(), 1, "seed {seed}");
    let rule = &rules[0];
    let mut marks = vec![rule.expires_at];
    let secs = |s: u32| SignedDuration::from_secs(s.into());
    for ttl in ttls {
        marks.push(rule.expires_at - SignedDuration::from_millis(i64::from(ttl) * 500));
    }
    for got in &received {
        marks.push(*got + secs(age) - secs(30));
        marks.push(*got + secs(age));
    }
    if let Some(life) = life {
        marks.push(rule.created_at + secs(life) - secs(30));
    }
    marks.retain(|mark| *mark >= at);
    marks.push(at);
    let check = r.pick(&marks) + SignedDuration::from_micros(r.pick(&[-1, 0, 1, 1_000_003]));
    let mut results = Vec::with_capacity(3);
    for step in [0, 1, 20_000_000] {
        freeze(check + SignedDuration::from_micros(step)).await;
        let n = renew_due(&w.state, &w.turn()).await.unwrap();
        let after = w.rules().await.remove(0);
        results.push((n, after.expires_at, (n != 0).then_some(after.updated_at)));
    }
    results
}

/// Only connections to this disposable test database see the injected clock.
async fn frozen_pool(pool: &PgPool) -> PgPool {
    Db::sql(
        pool,
        "CREATE SCHEMA frozen; CREATE TABLE frozen.at (t timestamptz NOT NULL);
        INSERT INTO frozen.at VALUES (now());
        CREATE FUNCTION frozen.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE AS
        'SELECT t FROM frozen.at'",
    )
    .await;
    let options = pool
        .connect_options()
        .as_ref()
        .clone()
        .options([("search_path", "frozen,pg_catalog,public")]);
    PgPoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .unwrap()
}

#[tokio::test]
async fn both_stores_decide_the_same_at_seeded_boundaries() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let db = Db::Postgres(frozen_pool(&pool).await);
    let mut moved = 0;
    for seed in (1..=15).chain([43]) {
        reset(&pool).await;
        let sql = boundary(&db, seed).await;
        let mock = boundary(&Db::mock(), seed).await;
        assert_eq!(sql, mock, "seed {seed}");
        moved += usize::from(sql.iter().any(|(n, _, _)| *n > 0));
    }
    assert!((1..16).contains(&moved));
}

#[tokio::test]
async fn a_deadline_that_passes_during_the_control_wait_stays() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let frozen = frozen_pool(&pool).await;
    for offset in [-1, 0, 1] {
        reset(&pool).await;
        let w = World::new(&Db::Postgres(frozen.clone()), |_| {});
        assert_eq!(w.event(ban("due")).await.0, StatusCode::ACCEPTED);
        let before = w.rules().await;
        let expiry = before[0].expires_at;
        w.advance(70);
        sqlx::query("UPDATE frozen.at SET t = $1")
            .bind(w.clock.now().to_sqlx())
            .execute(&pool)
            .await
            .unwrap();
        let mut barrier = lock_control(&pool, &w.state.settings.pop).await;
        let result = while_waiting(
            &pool,
            "%automation_controls%FOR SHARE%",
            renew_due(&w.state, &w.turn()),
            async {
                let decision_time = expiry + SignedDuration::from_micros(offset);
                sqlx::query("UPDATE frozen.at SET t = $1")
                    .bind(decision_time.to_sqlx())
                    .execute(&mut *barrier)
                    .await
                    .unwrap();
                barrier.commit().await.unwrap();
            },
        )
        .await;
        assert_eq!(result.unwrap(), usize::from(offset < 0), "offset {offset}");
        assert_eq!(w.rules().await == before, offset >= 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_busy_lifecycle_lock_must_not_starve_renewal() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (holders, ms) in [(1, 1000), (2, 800), (20, 100), (2, 3000)] {
        let w = World::new(&Db::mock(), |_| {});
        assert_eq!(w.event(ban("busy")).await.0, StatusCode::ACCEPTED);
        let failures = ATTACK_RENEWAL_FAILURES.get();
        // Each holder rejoins immediately. Poll the whole queue before the
        // first check; the manual wall clock follows the paused runtime.
        let queue = futures_util::future::join_all((0..holders).map(|_| async {
            loop {
                let _guard = w.state.mitigation_lock.lock().await;
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
        }));
        let run = crate::scheduler::run_attack_renewals(w.state.clone());
        tokio::pin!(queue, run);
        for _ in 0..1250 {
            assert!(futures_util::poll!(queue.as_mut()).is_pending());
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            w.clock.advance(SignedDuration::from_millis(100));
            tokio::time::advance(Duration::from_millis(100)).await;
        }
        let rule = w.rules().await.remove(0);
        assert!(
            rule.is_active() && rule.expires_at > w.clock.now(),
            "{holders} × {ms} ms"
        );
        assert_eq!(
            ATTACK_RENEWAL_FAILURES.get(),
            failures,
            "{holders} × {ms} ms"
        );
    }
}

#[tokio::test]
async fn a_takeover_during_the_commit_of_the_old_controller() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let db = Db::Postgres(pool.clone());
    let a = leased(&db, now() - SignedDuration::from_secs(90));
    let b = leased(&db, now());
    b.state.fence.set(false);
    assert_eq!(a.event(ban("a")).await.0, StatusCode::ACCEPTED);
    a.advance(90);
    let before = a.rules().await;
    let keeper = b.state.lease.as_ref().unwrap();
    keeper.seed_from_active_rows(&before);
    let barrier = block(&pool, AT_COMMIT).await;
    let old = a.turn();
    let result = while_waiting(&pool, "COMMIT%", renew_due(&a.state, &old), async {
        a.state.fence.set(false);
        b.state.fence.set(true);
        // SKIP LOCKED: the second controller must not wait for the first.
        assert_eq!(renew_due(&b.state, &b.turn()).await.unwrap(), 0);
        assert_eq!(keeper.health().renew_until, Some(before[0].expires_at));
        barrier.rollback().await.unwrap();
    })
    .await;
    let after = b.rules().await;
    assert!(after[0].expires_at > before[0].expires_at, "{result:?}");
    scheduler(&b).reconcile().await.unwrap();
    assert_eq!(keeper.health().renew_until, Some(after[0].expires_at));
    a.state.fence.set(true);
    assert!(renew_due(&a.state, &old).await.is_err());
    assert_eq!(b.rules().await, after);
}

/// Start each operation on either side of the renewal's first poll. A
/// transaction already in COMMIT may finish, but no later check can extend.
#[tokio::test]
async fn a_completed_change_prevents_the_next_grant() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let db = Db::Postgres(pool.clone());
    let mut rng = Rng(0xD439_02C9);
    for round in 0..14 {
        let local = round % 2 == 0;
        let change = [
            "unban", "withdraw", "safelist", "pause", "source", "playbook", "fence",
        ][round / 2];
        if !local && matches!(change, "source" | "playbook" | "fence") {
            continue;
        }
        reset(&pool).await;
        let start = now() - SignedDuration::from_secs(90);
        let w = leased(&db, start);
        let peer = leased(&db, start);
        assert_eq!(w.event(ban("a")).await.0, StatusCode::ACCEPTED);
        w.advance(90);
        peer.advance(90);
        let before = w.rules().await.remove(0);
        let actor = if local { &w } else { &peer };
        let turn = w.turn();
        let write = renew_due(&w.state, &turn);
        let update = async {
            match change {
                "unban" => actor.event(report("a", "unban")).await,
                "withdraw" => {
                    let path = format!("/v1/mitigations/{}/withdraw", before.mitigation_id);
                    let first = actor.call("POST", &path, json!({"reason":"test"})).await;
                    if !local && first.0 == StatusCode::CONFLICT {
                        actor.call("POST", &path, json!({"reason":"test"})).await
                    } else {
                        first
                    }
                }
                "safelist" => {
                    actor
                        .call(
                            "POST",
                            "/v1/safelist",
                            json!({"prefix":VICTIM,"reason":"test"}),
                        )
                        .await
                }
                "pause" => {
                    actor
                        .call("POST", "/v1/automation/pause", json!({"reason":"test"}))
                        .await
                }
                "source" => {
                    w.state.correlation_config.write().await.sources.clear();
                    (StatusCode::OK, Value::Null)
                }
                "playbook" => {
                    w.state.playbooks.write().await.value.playbooks.clear();
                    (StatusCode::OK, Value::Null)
                }
                _ => {
                    w.state.fence.set(false);
                    (StatusCode::OK, Value::Null)
                }
            }
        };
        let (result, (status, answer)) = if rng.below(2) == 0 {
            tokio::join!(biased; write, update)
        } else {
            let (answer, result) = tokio::join!(biased; update, write);
            (result, answer)
        };
        assert!(
            status.is_success(),
            "round {round} {change}: {status} {answer}"
        );
        if change == "fence" {
            assert!(renew_due(&w.state, &turn).await.is_err());
        } else {
            assert!(result.is_ok(), "round {round} {change}: {result:?}");
            let last = w.rules().await;
            assert_eq!(
                renew_due(&w.state, &w.turn()).await.unwrap(),
                0,
                "round {round} {change}"
            );
            assert_eq!(w.rules().await, last);
            let bound = w.state.lease.as_ref().unwrap().health().renew_until;
            assert!(bound <= Some(before.expires_at.max(last[0].expires_at)));
        }
    }
}

#[tokio::test]
async fn two_checks_at_once_give_one_step() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let db = Db::Postgres(pool.clone());
    for _ in 0..4 {
        reset(&pool).await;
        let a = leased(&db, now() - SignedDuration::from_secs(90));
        let b = leased(&db, now());
        assert_eq!(a.event(ban("a")).await.0, StatusCode::ACCEPTED);
        a.advance(90);
        let (ta, tb) = (a.turn(), b.turn());
        let (x, y) = tokio::join!(renew_due(&a.state, &ta), renew_due(&b.state, &tb));
        assert_eq!(x.unwrap() + y.unwrap(), 1);
        let after = a.rules().await.remove(0);
        assert_eq!(
            after.expires_at - after.updated_at,
            SignedDuration::from_secs(120)
        );
    }
}
