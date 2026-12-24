//! ADR 045 §§4,6. Compare the two implementations after each input, and
//! check properties that a shared bug in admission or selection could violate.
use super::*;
use crate::domain::{AttackEvent, AttackPolicy, Mitigation};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug)]
enum Op {
    Ban(u64),
    Incoming(u64),
    OutgoingEnd(u64),
    SynEnd(u64),
    Pair(&'static str),
    Unban(u64),
    Fire(u64),
    MissingAnswer(u64),
    Anonymous,
    Resolve(u64),
    FailBan,
    Retry,
    Withdraw { index: usize, fail: bool },
    Sources(bool),
    Restart,
    Sweep,
}

use Op::*;

type Step = (i64, Op);

fn sequence(seed: u64) -> Vec<Step> {
    // SplitMix64: the same small ID space deliberately produces retries and replays.
    let mut state = seed;
    let mut draw = |n| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    };
    let a = draw(4);
    let b = a + 1;
    // Start crowded. Random single steps rarely leave a second sibling live
    // during a pending delete, or end an ID outside the direction selection.
    let mut steps = match seed % 8 {
        1 => vec![(1, Incoming(a)), (1, Ban(b)), (1, OutgoingEnd(a))],
        2 => vec![
            (1, Pair(FNM)),
            (1, Pair(OTHER)),
            (
                1,
                Withdraw {
                    index: draw(2) as usize,
                    fail: true,
                },
            ),
            (1, Unban(a)),
        ],
        3 => vec![
            (1, MissingAnswer(a)),
            (1, Fire(b)),
            (1, Resolve(b)),
            (1, Fire(a)),
        ],
        4 => vec![(1, Fire(a)), (1, Anonymous), (1, Resolve(a))],
        5 => vec![
            (1, Fire(a)),
            (1, Fire(b)),
            (1, Resolve(b)),
            (1, Resolve(a)),
            (1, Resolve(a)),
        ],
        6 => vec![
            (1, FailBan),
            (1, Restart),
            (3479, Retry),
            (121, Sweep),
            // Only the ID selects this UDP rule, not the SYN vector.
            (1, Ban(a)),
            (1, SynEnd(a)),
        ],
        7 => vec![
            (1, FailBan),
            (3481 + draw(119) as i64, Retry),
            (1, Ban(a)),
            (1, Ban(b)),
            // The failed operator delete ends both attacks. The first
            // attack's ID must still find the original pending request.
            (
                1,
                Withdraw {
                    index: 0,
                    fail: true,
                },
            ),
            (1, SynEnd(a)),
        ],
        _ => vec![
            (1, Ban(a)),
            (1, Unban(a)),
            (61, Sweep),
            (1, Sources(false)),
            (1, Ban(b)),
            (1, Sources(true)),
            (121, Sweep),
        ],
    };
    for _ in 0..16 {
        let id = draw(5);
        let op = match draw(20) {
            0..=3 => Ban(id),
            4..=6 => Unban(id),
            7..=10 => Fire(id),
            11..=13 => Resolve(id),
            14 => MissingAnswer(id),
            15 => Withdraw {
                index: id as usize,
                fail: draw(2) == 0,
            },
            16 => Sources(draw(2) == 0),
            17 => Restart,
            _ => Sweep,
        };
        let wait = [1, 1, 1, 1, 5, 61, 121, 3601][draw(8) as usize];
        steps.push((wait, op));
    }
    steps
}

#[derive(Default)]
struct Snapshot {
    rules: Vec<Mitigation>,
    events: Vec<AttackEvent>,
    attacks: Vec<AttackRow>,
    pending: Vec<Uuid>,
}

impl Snapshot {
    fn event(&self, id: Uuid) -> &AttackEvent {
        self.events.iter().find(|e| e.event_id == id).unwrap()
    }

    async fn read(w: &World, seen: &mut Vec<Uuid>) -> (Self, Value) {
        let repo = &w.state.repo;
        let pop = &w.state.settings.pop;
        let rules = w.rules().await;
        let mut events = repo.list_events_filtered(&everything()).await.unwrap();
        events.sort_by_key(|e| e.ingested_at);
        let ids: Vec<_> = events.iter().map(|e| e.event_id).collect();
        let mut attacks = repo
            .attacks(pop, AttackScope::Events(&ids), w.clock.now())
            .await
            .unwrap();
        attacks.sort_by_key(|a| a.ingested_at);
        let mut requests = repo.pending_withdrawals(Some(pop)).await.unwrap();
        requests.sort_by_key(|p| {
            rules
                .iter()
                .position(|r| r.mitigation_id == p.mitigation_id)
        });
        // Anchor random IDs to creation order (scope breaks sibling ties),
        // before looking at references in the answer or the stored links.
        for id in ids.into_iter().chain(rules.iter().map(|r| r.mitigation_id)) {
            if !seen.contains(&id) {
                seen.push(id);
            }
        }
        let pending = requests.iter().map(|p| p.mitigation_id).collect();
        let snapshot = Self {
            rules,
            events,
            attacks,
            pending,
        };
        let withdrawals: Vec<_> = requests
            .iter()
            .map(|p| {
                json!([
                    p.operation_id,
                    p.mitigation_id,
                    p.actor_type,
                    p.actor,
                    p.reason,
                    p.terminal_status,
                    p.detector_source,
                    p.speaker_delete_required,
                    p.rule_kind,
                    p.rule_json,
                    p.nlri_hash,
                    p.target_id
                ])
            })
            .collect();
        let attacks: Vec<_> = snapshot
            .attacks
            .iter()
            .map(|a| {
                let e = snapshot.event(a.event_id);
                // A person's withdrawal is stamped by the system clock, not the scheduler.
                let end = if a.ended_by.as_deref() == Some("withdrawal") {
                    json!(a.ended_at.is_some())
                } else {
                    json!(a.ended_at)
                };
                json!([
                    a.event_id,
                    e.external_event_id,
                    a.source,
                    a.victim_ip,
                    a.vector,
                    a.ingested_at,
                    a.attack_mode,
                    a.outcome,
                    a.outcome_reason,
                    a.rules_refused,
                    a.ended_by,
                    end,
                    a.rules_linked,
                    a.rules_live,
                    a.live_until,
                    e.outcome.outcome_mitigation_ids
                ])
            })
            .collect();
        let mut view = json!({"rules": snapshot.rules, "pending": withdrawals, "attacks": attacks});
        normalize(&mut view, seen);
        (snapshot, view)
    }

    fn check_end(
        &self,
        before: &Self,
        policy: &AttackPolicy,
        now: Timestamp,
        (source, own, family): (&str, &str, Option<&str>),
        answer: &Value,
    ) -> anyhow::Result<()> {
        // ADR 045 section 3: the exact ID, or for a detector also its vector family.
        for old in before.attacks.iter().filter(|a| a.ended_by.is_none()) {
            let new = self.attacks.iter().find(|a| a.event_id == old.event_id);
            if new.is_some_and(|a| a.ended_by.as_deref() == Some("unban")) {
                let id = before.event(old.event_id).external_event_id.as_deref();
                anyhow::ensure!(
                    old.source == source
                        && (id == Some(own) || family.is_some_and(|f| old.vector.starts_with(f))),
                    "ended an attack that the unban does not select"
                );
            }
        }
        for old in &before.rules {
            let id = old.mitigation_id;
            let new = self.rules.iter().find(|r| r.mitigation_id == id).unwrap();
            let touched =
                old != new || (!before.pending.contains(&id) && self.pending.contains(&id));
            let held = self.attacks.iter().any(|a| {
                a.ended_by.is_none()
                    && policy.due_end(a, now).is_none()
                    && self
                        .event(a.event_id)
                        .outcome
                        .outcome_mitigation_ids
                        .contains(&id)
            });
            if touched && !before.pending.contains(&id) {
                anyhow::ensure!(!held, "withdrew a needed rule");
                anyhow::ensure!(
                    before.event(old.triggering_event_id).source == source,
                    "changed another source's rule"
                );
            }
            if answer["kept_mitigation_ids"]
                .as_array()
                .is_some_and(|ids| ids.contains(&json!(id)))
            {
                anyhow::ensure!(!touched, "changed a kept rule");
                let ended = self
                    .attacks
                    .iter()
                    .any(|a| a.event_id == new.last_event_id && a.ended_by.is_some());
                anyhow::ensure!(held || !ended, "kept without a holder or unfinished writer");
            }
        }
        Ok(())
    }
}

struct Run<'a> {
    db: &'a Db,
    dir: tempfile::TempDir,
    w: World,
    router: axum::Router,
    before: Snapshot,
    seen: Vec<Uuid>,
    decisions: BTreeMap<(&'static str, u64), Value>,
    hold: u32,
    on: bool,
    deletes: usize,
}

fn world(db: &Db, clock: Arc<ManualClock>, dir: &tempfile::TempDir, hold: u32, on: bool) -> World {
    World::in_dir(db, clock, dir.path().into(), |s| {
        roomy(s);
        s.safelist.prefixes.clear();
        s.timers.unban_hold_seconds = hold;
        s.timers.open_attack_max_age_seconds.police = 3600;
        s.timers.open_attack_max_age_seconds.discard = 3600;
        if !on {
            s.correlation = correlation(&[]);
        }
    })
}

impl<'a> Run<'a> {
    fn new(db: &'a Db, clock: Arc<ManualClock>, hold: u32) -> Self {
        let dir = config_dir();
        write_sources(&dir, &[FNM, OTHER]);
        let w = world(db, clock, &dir, hold, true);
        Self {
            db,
            dir,
            router: crate::api::create_test_router(w.state.clone()),
            w,
            hold,
            on: true,
            before: Snapshot::default(),
            seen: vec![],
            decisions: BTreeMap::new(),
            deletes: 0,
        }
    }

    async fn apply(&mut self, op: Op) -> (StatusCode, Value) {
        let w = &self.w;
        let call = |method, path, body| World::request(self.router.clone(), method, path, body);
        let event = |body| call("POST", "/v1/events", body);
        match op {
            Ban(id) => event(ban(&id.to_string())).await,
            Incoming(id) | OutgoingEnd(id) => {
                let incoming = matches!(op, Incoming(_));
                let mut body = report(&id.to_string(), if incoming { "ban" } else { "unban" });
                body["direction"] = json!(if incoming { "incoming" } else { "outgoing" });
                event(body).await
            }
            Pair(source) => {
                let mut body = pair("siblings");
                body["source"] = json!(source);
                event(body).await
            }
            Unban(id) | SynEnd(id) => {
                let mut body = report(&id.to_string(), "unban");
                if matches!(op, SynEnd(_)) {
                    body["vector"] = json!("syn_flood");
                }
                event(body).await
            }
            Anonymous => {
                let mut body = from(OTHER, "", "ban");
                body["event_id"] = Value::Null;
                event(body).await
            }
            Fire(id) | MissingAnswer(id) | Resolve(id) => {
                let missing = matches!(op, MissingAnswer(_));
                let status = if matches!(op, Resolve(_)) {
                    "resolved"
                } else {
                    "firing"
                };
                self.db.fail_answers_if(missing, true).await;
                let result = call(
                    "POST",
                    ALERTS,
                    alertmanager(&id.to_string(), status, VICTIM),
                )
                .await;
                self.db.fail_answers_if(missing, false).await;
                result
            }
            FailBan | Retry => {
                let fail = matches!(op, FailBan);
                self.db.fail_bans_if(fail, true).await;
                let result = event(ban_for("retry", "203.0.113.31")).await;
                self.db.fail_bans_if(fail, false).await;
                result
            }
            Withdraw { index, fail } => {
                let mut live = self.before.rules.iter().filter(|r| r.is_active());
                let Some(rule) = live.nth(index % live.clone().count().max(1)) else {
                    return (StatusCode::NO_CONTENT, Value::Null);
                };
                let path = format!("/v1/mitigations/{}/withdraw", rule.mitigation_id);
                w.deletes(fail);
                let result = World::request(
                    self.router.clone(),
                    "POST",
                    &path,
                    json!({"reason": "operator"}),
                )
                .await;
                w.deletes(false);
                result
            }
            Sources(on) => {
                let path = "/v1/config/correlation";
                let (_, current) = call("GET", path, Value::Null).await;
                let config = if on {
                    correlation(&[FNM, OTHER])
                } else {
                    correlation(&[])
                };
                let body = json!({"revision": current["revision"], "config": config});
                let result = call("PUT", path, body).await;
                if result.0.is_success() {
                    self.on = on;
                }
                result
            }
            Restart => {
                self.deletes += w.speaker.all_deletes();
                self.w = world(self.db, w.clock.clone(), &self.dir, self.hold, self.on);
                self.router = crate::api::create_test_router(self.w.state.clone());
                (StatusCode::NO_CONTENT, Value::Null)
            }
            Sweep => {
                let result = w.try_sweep().await;
                w.settle().await;
                (StatusCode::NO_CONTENT, json!(result.is_ok()))
            }
        }
    }

    async fn step(&mut self, op: Op) -> anyhow::Result<Value> {
        let (status, mut answer) = self.apply(op).await;
        let (after, mut view) = Snapshot::read(&self.w, &mut self.seen).await;
        let now = self.w.clock.now();
        match op {
            FailBan => anyhow::ensure!(status.is_server_error(), "expected failed admission"),
            Retry => {
                if let Some(first) = self
                    .before
                    .attacks
                    .iter()
                    .find(|a| a.victim_ip == "203.0.113.31")
                {
                    let limit = first.ingested_at + SignedDuration::from_secs(3600);
                    if now + SignedDuration::from_secs(120) > limit {
                        anyhow::ensure!(
                            status == StatusCode::UNPROCESSABLE_ENTITY
                                && answer["code"] == "attack_age_exceeded"
                                && self.before.rules == after.rules,
                            "late retry: {status} {answer}"
                        );
                    } else {
                        anyhow::ensure!(
                            status == StatusCode::ACCEPTED
                                && after
                                    .rules
                                    .iter()
                                    .any(|r| r.triggering_event_id == first.event_id
                                        && r.expires_at == now + SignedDuration::from_secs(120)),
                            "in-budget retry: {status} {answer}"
                        );
                    }
                }
            }
            Sources(_) => anyhow::ensure!(status.is_success(), "source update: {status} {answer}"),
            Unban(id) | OutgoingEnd(id) | SynEnd(id) | Resolve(id) if status.is_success() => {
                let (source, end) = if matches!(op, Resolve(_)) {
                    (OTHER, &answer["results"][0])
                } else {
                    (FNM, &answer)
                };
                if end["code"].is_null() && end["status"] != "error" {
                    let policy = AttackPolicy::new(
                        &self.w.state.settings,
                        &*self.w.state.correlation_config.read().await,
                    );
                    let key = (source, id);
                    if let Some(first) = self.decisions.get(&key) {
                        if !first.is_null() {
                            for field in [
                                "status",
                                "mitigation_id",
                                "mitigation_ids",
                                "kept_mitigation_ids",
                            ] {
                                anyhow::ensure!(
                                    first[field] == end[field],
                                    "replay changed {field}: {first} => {end}"
                                );
                            }
                        }
                    } else {
                        let own = match op {
                            // The fingerprint and `startsAt` of `alertmanager`.
                            Resolve(_) => format!("{id}:2026-12-22T00:00:00.000000000Z"),
                            _ => id.to_string(),
                        };
                        let family = match op {
                            Resolve(_) => None,
                            SynEnd(_) => Some("syn"),
                            _ => Some("udp"),
                        };
                        let unban = (source, own.as_str(), family);
                        after.check_end(&self.before, &policy, now, unban, end)?;
                        self.decisions.insert(
                            key,
                            if policy.sources.is_empty() {
                                Value::Null
                            } else {
                                end.clone()
                            },
                        );
                    }
                }
            }
            _ => {}
        }
        self.before = after;
        // Each process signs revisions with its own key and stamps loads
        // with wall time. Compare the HTTP status and published config.
        if matches!(op, Sources(_)) {
            answer = answer["config"].take();
        }
        normalize(&mut answer, &mut self.seen);
        if let Some(at) = answer.get_mut("requested_at") {
            // WithdrawalRequest::new uses wall time even with a manual clock.
            *at = json!(at.is_string());
        }
        if let Some(ids) = answer
            .get_mut("kept_mitigation_ids")
            .and_then(Value::as_array_mut)
        {
            ids.sort_by_key(Value::to_string);
        }
        view["answer"] = json!([status.as_u16(), answer]);
        view["deletes"] = json!(self.deletes + self.w.speaker.all_deletes());
        Ok(view)
    }
}

async fn compare(
    pool: &PgPool,
    start: Timestamp,
    hold: u32,
    steps: &mut Vec<Step>,
) -> anyhow::Result<()> {
    reset(pool).await;
    let clock = Arc::new(ManualClock::new(start));
    let (sql, mock) = (Db::Postgres(pool.clone()), Db::mock());
    let mut postgres = Run::new(&sql, clock.clone(), hold);
    let mut memory = Run::new(&mock, clock.clone(), hold);
    for (i, &(wait, op)) in steps.iter().enumerate() {
        clock.advance(SignedDuration::from_secs(wait));
        let (left, right) = tokio::join!(postgres.step(op), memory.step(op));
        let failure = match (left, right) {
            (Ok(left), Ok(right)) if left == right => continue,
            (Ok(left), Ok(right)) => {
                let field = left
                    .as_object()
                    .unwrap()
                    .keys()
                    .find(|k| left[*k] != right[*k])
                    .unwrap();
                anyhow::anyhow!(
                    "{field}: PostgreSQL {}, memory {}",
                    left[field],
                    right[field]
                )
            }
            (Err(error), _) => error.context("PostgreSQL"),
            (_, Err(error)) => error.context("memory"),
        };
        steps.truncate(i + 1);
        return Err(failure);
    }
    Ok(())
}

#[tokio::test]
async fn compare_attack_stores() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let seeds = std::env::var("PREFIXD_ATTACK_SEEDS").map_or(8, |s| s.parse::<u64>().unwrap());
    assert!(seeds > 0);
    let (_container, pool) = crate::db::turn_tests::postgres().await;
    let begun = std::time::Instant::now();
    for seed in 1..=seeds {
        let start = now();
        let hold = if seed % 8 == 0 { 60 } else { 0 };
        let mut steps = sequence(seed);
        if let Err(mut error) = compare(&pool, start, hold, &mut steps).await {
            let mut i = 0;
            while i < steps.len() {
                let removed = steps.remove(i);
                if let Err(smaller) = compare(&pool, start, hold, &mut steps).await {
                    error = smaller;
                    i = 0;
                } else {
                    steps.insert(i, removed);
                    i += 1;
                }
            }
            panic!("seed {seed}, hold {hold}s, (+seconds, input): {steps:?}\n{error:#}");
        }
    }
    println!(
        "{seeds} seeds in {:?} after PostgreSQL startup",
        begun.elapsed()
    );
}
