//! ADR 045, slice 1. Every scenario runs on the mock and on PostgreSQL through
//! the HTTP routes, with a manual clock.
use super::*;
use crate::alerting::{Alert, AlertEventType};
use crate::bgp::FaultyBlackholes;
use crate::clock::{Clock as _, ManualClock};
use crate::config::{BgpMode, Inventory, OperationMode, Playbooks, Settings};
use crate::db::turn_tests::{lock_waiter, while_waiting};
use crate::db::{ListParams, MitigationListParams, MockRepository, Repository, RepositoryTrait};
use crate::domain::EventOutcome;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::sync::atomic::Ordering::SeqCst;
use tower::ServiceExt as _;
use uuid::Uuid;

mod age;
mod crossings;
mod diverted;
mod ending;
mod ending_life;
mod ending_races;
mod match_guards;
mod parallel_plans;
mod provider_change;
mod provider_repair;
mod provider_status;
mod providers;
use ending::*;
use ending_races::changing_rules_do_not_silence_other_attacks;
mod hold;
mod renewal;
mod renewal_boundaries;
mod renewal_lease;
mod renewal_load;
mod renewal_races;
mod renewal_selection;
mod renewal_stalls;
mod renewal_ticks;
mod rules;
mod safelist;
mod unban;
use age::*;
use rules::*;
use unban::*;

const VICTIM: &str = "203.0.113.10";
const FNM: &str = "fastnetmon";
const PLAYBOOKS: &str = "
playbooks:
  - name: flood
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
  - name: pair
    match: {vector: udp_amplification}
    steps:
      - ttl_seconds: 300
        rules:
          - {match: {src_ports: [53]}, action: discard}
          - {match: {fragment: non_first}, action: police, rate_bps: 20000000}
";

enum Db {
    Mock(Arc<MockRepository>),
    Postgres(PgPool),
}

impl Db {
    fn mock() -> Self {
        Self::Mock(Arc::new(MockRepository::new()))
    }

    fn repo(&self) -> Arc<dyn RepositoryTrait> {
        match self {
            Self::Mock(repo) => repo.clone(),
            Self::Postgres(pool) => Arc::new(Repository::new(pool.clone())),
        }
    }

    async fn sql(pool: &PgPool, sql: &'static str) {
        sqlx::raw_sql(sql).execute(pool).await.unwrap();
    }

    /// Every write of a ban's answer fails.
    async fn fail_answers(&self, on: bool) {
        match self {
            Self::Mock(repo) => repo.fail_event_outcomes.store(on, SeqCst),
            Self::Postgres(pool) if on => {
                Self::sql(
                    pool,
                    "CREATE OR REPLACE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS
                         $$ BEGIN RAISE EXCEPTION 'seeded'; END $$;
                     CREATE TRIGGER no_answer BEFORE UPDATE OF outcome ON events FOR EACH ROW
                         WHEN (NEW.outcome IS NOT NULL AND NEW.outcome <> 'not_recorded')
                         EXECUTE FUNCTION refuse()",
                )
                .await;
            }
            Self::Postgres(pool) => Self::sql(pool, "DROP TRIGGER no_answer ON events").await,
        }
    }

    /// Every ban fails with a server error before it creates a rule.
    async fn fail_bans(&self, on: bool) {
        match self {
            Self::Mock(repo) => repo.fail_safelist.store(on, SeqCst),
            Self::Postgres(pool) if on => {
                Self::sql(pool, "ALTER TABLE safelist RENAME TO safelist_gone").await;
            }
            Self::Postgres(pool) => {
                Self::sql(pool, "ALTER TABLE safelist_gone RENAME TO safelist").await;
            }
        }
    }

    /// Store or delete an entry without ending an attack, as when another POP
    /// stores the ban at the same moment.
    async fn exempt(&self, prefix: &str, on: bool) {
        match self {
            Self::Mock(repo) => {
                let mut list = repo.safelist.lock().unwrap();
                list.retain(|entry| entry.prefix != prefix);
                if on {
                    list.push(entry(prefix));
                }
            }
            Self::Postgres(pool) => {
                let sql = if on {
                    "INSERT INTO safelist (prefix, added_at, added_by) VALUES ($1, now(), 'test')"
                } else {
                    "DELETE FROM safelist WHERE prefix = $1"
                };
                sqlx::query(sql).bind(prefix).execute(pool).await.unwrap();
            }
        }
    }
}

fn entry(prefix: &str) -> crate::db::SafelistEntry {
    crate::db::SafelistEntry {
        prefix: prefix.into(),
        added_at: now(),
        added_by: "test".into(),
        reason: None,
        expires_at: None,
    }
}

struct World {
    state: Arc<AppState>,
    clock: Arc<ManualClock>,
    speaker: Arc<FaultyBlackholes>,
}

/// In microseconds, as PostgreSQL stores it.
fn now() -> Timestamp {
    jiff::Timestamp::from_microsecond(Timestamp::now().as_microsecond()).unwrap()
}

fn settings() -> Settings {
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.http.auth.mode = crate::config::AuthMode::None;
    settings.guardrails.allow_fragment_match = true;
    settings.correlation = correlation(&[FNM, "alertmanager"]);
    settings
}

fn correlation(on: &[&str]) -> CorrelationConfig {
    let sources: serde_json::Map<_, _> = on
        .iter()
        .map(|name| {
            let source = json!({"weight": 1.0, "type": "detector", "reports_end": true});
            (name.to_string(), source)
        })
        .collect();
    serde_json::from_value(json!({"enabled": false, "sources": sources})).unwrap()
}

impl World {
    fn new(db: &Db, tweak: impl FnOnce(&mut Settings)) -> Self {
        Self::at(db, Arc::new(ManualClock::new(now())), tweak)
    }

    fn at(db: &Db, clock: Arc<ManualClock>, tweak: impl FnOnce(&mut Settings)) -> Self {
        Self::in_dir(db, clock, ".".into(), tweak)
    }

    /// The default clock and fixtures, with another set of playbooks.
    fn with_playbooks(db: &Db, playbooks: &str, tweak: impl FnOnce(&mut Settings)) -> Self {
        Self::in_dir_playbooks(
            db,
            Arc::new(ManualClock::new(now())),
            ".".into(),
            playbooks,
            tweak,
        )
    }

    fn in_dir(
        db: &Db,
        clock: Arc<ManualClock>,
        dir: std::path::PathBuf,
        tweak: impl FnOnce(&mut Settings),
    ) -> Self {
        Self::in_dir_playbooks(db, clock, dir, PLAYBOOKS, tweak)
    }

    fn in_dir_playbooks(
        db: &Db,
        clock: Arc<ManualClock>,
        dir: std::path::PathBuf,
        playbooks: &str,
        tweak: impl FnOnce(&mut Settings),
    ) -> Self {
        let mut settings = settings();
        tweak(&mut settings);
        let inventory: Inventory =
            crate::config::parse_yaml(include_str!("../../../configs/inventory.yaml")).unwrap();
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = AppState::new(
            settings,
            Inventory::new(inventory.customers),
            Playbooks::from_yaml(playbooks).unwrap(),
            db.repo(),
            speaker.clone(),
            dir,
        )
        .unwrap()
        .with_clock(clock.clone())
        .unwrap();
        Self {
            state,
            clock,
            speaker,
        }
    }

    async fn call(&self, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        Self::request(
            crate::api::create_test_router(self.state.clone()),
            method,
            path,
            body,
        )
        .await
    }

    async fn request(
        router: axum::Router,
        method: &str,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn event(&self, body: Value) -> (StatusCode, Value) {
        self.call("POST", "/v1/events", body).await
    }

    fn advance(&self, seconds: i64) {
        self.clock.advance(SignedDuration::from_secs(seconds));
    }

    /// The one-second expiry check.
    async fn sweep(&self) {
        self.try_sweep().await.unwrap();
    }

    async fn try_sweep(&self) -> anyhow::Result<()> {
        crate::scheduler::ReconciliationLoop::new(
            self.state.repo.clone(),
            self.state.announcer.clone(),
            30,
            self.state.is_dry_run(),
            self.state.fence.clone(),
        )
        .with_app_state(self.state.clone())
        .expire_mitigations()
        .await
    }

    fn turn(&self) -> Turn {
        self.state.fence.begin_turn().unwrap()
    }

    /// A pass and the write that follows it.
    async fn pass(&self, window: &mut AttackWindow) {
        let ends = pass(&self.state, &self.turn(), window).await;
        if let Err(error) = store_ends(&self.state, &self.turn(), ends).await {
            println!("ends not stored: {error}");
        }
    }

    /// Without any alert.
    async fn settle(&self) {
        self.pass(&mut AttackWindow::default()).await;
    }

    async fn open(&self) -> Vec<AttackRow> {
        let pop = &self.state.settings.pop;
        let all = AttackScope::OpenAfter(Timestamp::UNIX_EPOCH);
        let now = self.clock.now();
        self.state.repo.attacks(pop, all, now).await.unwrap()
    }

    /// What is stored for the attack of this ban, ended or not.
    async fn attack(&self, id: &str) -> Option<AttackRow> {
        self.attack_from(FNM, id).await
    }

    async fn attack_from(&self, source: &str, id: &str) -> Option<AttackRow> {
        let repo = &self.state.repo;
        // Without the lock that a ban's own lookup takes.
        let mut all = everything();
        all.source = Some(source.into());
        let events = repo.list_events_filtered(&all).await.unwrap();
        let event = (events.iter())
            .find(|e| e.action == "ban" && e.external_event_id.as_deref() == Some(id))?;
        let pop = &self.state.settings.pop;
        let ids = [event.event_id];
        repo.attacks(pop, AttackScope::Events(&ids), self.clock.now())
            .await
            .unwrap()
            .pop()
    }

    async fn ended_by(&self, id: &str) -> Option<String> {
        self.attack(id).await.unwrap().ended_by
    }

    async fn rules(&self) -> Vec<crate::domain::Mitigation> {
        let params = MitigationListParams {
            limit: 100,
            ..Default::default()
        };
        let mut rules = self
            .state
            .repo
            .list_mitigations(None, None, None, None, &params)
            .await
            .unwrap();
        rules.sort_by_key(|rule| (rule.created_at, rule.scope_hash.clone()));
        rules
    }

    /// `attack` of each listed event, by external ID, as `state/coverage`.
    async fn listed(&self, query: &str) -> Vec<(String, String)> {
        let (status, body) = self
            .call("GET", &format!("/v1/events{query}"), Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut listed: Vec<_> = body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| {
                let attack = &event["attack"];
                let text = match (attack["state"].as_str(), attack["coverage"].as_str()) {
                    (Some(state), Some(coverage)) => format!("{state}/{coverage}"),
                    (Some(state), None) => format!("{state} by {}", attack["ended_by"]),
                    _ => "null".into(),
                };
                let id = event["external_event_id"].as_str().unwrap_or("-");
                (id.into(), text)
            })
            .collect();
        listed.sort();
        listed
    }

    fn metrics(&self) -> Vec<String> {
        let epoch = self.state.fence.epoch().ok();
        let mut lines: Vec<_> =
            crate::observability::metrics::gather_controller_metrics(&self.state, epoch)
                .lines()
                .filter(|line| line.starts_with("prefixd_open_attacks{"))
                .map(|line| {
                    let (_, rest) = line.split_once("coverage=\"").unwrap();
                    rest.replace("\",pop=\"iad1\"}", "")
                })
                .collect();
        lines.sort();
        lines
    }

    async fn attack_alerts(&self) -> Vec<Alert> {
        let alerting = self.state.alerting.read().await;
        std::mem::take(&mut *alerting.lock_notified())
            .into_iter()
            .filter(|alert| {
                matches!(
                    alert.event_type,
                    AlertEventType::AttackUnprotected | AlertEventType::AttackEnding
                )
            })
            .collect()
    }

    async fn alerts(&self) -> Vec<Alert> {
        self.attack_alerts()
            .await
            .into_iter()
            .filter(|alert| alert.event_type == AlertEventType::AttackUnprotected)
            .collect()
    }
}

/// A destination, so that alerts have a recipient. Nothing answers there.
fn alerting(settings: &mut Settings) {
    settings.alerting.destinations = vec![
        serde_json::from_value(json!({"type": "generic", "url": "http://127.0.0.1:9"})).unwrap(),
    ];
}

fn report(id: &str, action: &str) -> Value {
    json!({"source": FNM, "event_id": id, "action": action, "vector": "udp_flood",
        "timestamp": "2026-12-22T00:00:00Z", "victim_ip": VICTIM, "confidence": 0.9})
}

fn ban(id: &str) -> Value {
    report(id, "ban")
}

fn ban_for(id: &str, victim: &str) -> Value {
    let mut ban = ban(id);
    ban["victim_ip"] = json!(victim);
    ban
}

/// A ban that asks for two rules.
fn pair(id: &str) -> Value {
    let mut ban = ban(id);
    ban["vector"] = json!("udp_amplification");
    ban["top_dst_ports"] = json!([53]);
    ban
}

fn alertmanager(id: &str, status: &str, victim: &str) -> Value {
    json!({"version": "4", "status": status, "groupLabels": {}, "commonLabels": {},
        "commonAnnotations": {}, "externalURL": "https://alertmanager.example.com",
        "alerts": [{"status": status, "fingerprint": id, "startsAt": "2026-12-22T00:00:00Z",
            "labels": {"victim_ip": victim, "vector": "udp_flood", "severity": "critical"},
            "annotations": {}}]})
}

/// Number each UUID by first use, so that two runs compare equal.
fn normalize(value: &mut Value, seen: &mut Vec<Uuid>) {
    match value {
        Value::String(text) => {
            let ids: Vec<Uuid> = text
                .split(|c: char| !c.is_ascii_hexdigit() && c != '-')
                .filter_map(|word| Uuid::parse_str(word).ok())
                .collect();
            for id in ids {
                let index = seen.iter().position(|s| *s == id).unwrap_or_else(|| {
                    seen.push(id);
                    seen.len() - 1
                });
                *text = text.replace(&id.to_string(), &format!("#{index}"));
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| normalize(item, seen)),
        Value::Object(fields) => {
            // The system clock writes these. Created and expiry times follow the
            // controlled clock and must be equal.
            fields.remove("updated_at");
            for name in ["withdrawn_at", "paused_at", "resumed_at", "added_at"] {
                if let Some(at) = fields.get_mut(name) {
                    *at = json!(!at.is_null());
                }
            }
            fields.values_mut().for_each(|item| normalize(item, seen));
            // An unban lists rules of one instant in the order of their random IDs.
            if let Some(ids) = fields
                .get_mut("mitigation_ids")
                .and_then(Value::as_array_mut)
            {
                ids.sort_by_key(Value::to_string);
                let first = ids.first().cloned();
                fields.insert("mitigation_id".into(), first.into());
            }
        }
        _ => {}
    }
}

/// One scripted day of detector, operator and timer input. Returns the short
/// answers and, after every step, the answer, every rule and every speaker call.
async fn day(db: &Db, clock: Timestamp, on: bool) -> (Vec<String>, Vec<Value>) {
    let w = World::at(db, Arc::new(ManualClock::new(clock)), |settings| {
        settings.quotas.max_active_per_customer = 3;
        settings.safelist.prefixes.clear();
        settings.guardrails.detector_prefix_sources = vec!["fastnetmon-hostgroup".into()];
        alerting(settings);
        if !on {
            settings.correlation = correlation(&[]);
        }
    });
    let mut window = AttackWindow::default();
    let (mut short, mut log, mut seen) = (Vec::new(), Vec::new(), Vec::new());
    let post = "/v1/events";
    let mut outgoing = ban_for("outgoing", "203.0.113.30");
    outgoing["direction"] = json!("outgoing");
    outgoing["pps"] = json!(10);
    outgoing["outgoing_pps"] = json!(100_000);
    outgoing["bps"] = json!(10_000);
    outgoing["outgoing_bps"] = json!(100_000_000);
    let mut no_id = ban_for("", "203.0.113.31");
    no_id["event_id"] = Value::Null;
    let hostgroup: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/fastnetmon/total-hostgroup-unban.json"
    ))
    .unwrap();
    let mut unban = report("d2", "unban");
    unban["victim_ip"] = json!("203.0.113.11");
    let steps: Vec<(&str, i64, &str, &str, Value)> = vec![
        ("live", 0, "POST", post, ban("a1")),
        ("repeat", 60, "POST", post, ban("a1")),
        ("extended", 0, "POST", post, ban("a2")),
        ("unban", 10, "POST", post, report("a3", "unban")),
        ("replayed unban", 0, "POST", post, report("a3", "unban")),
        ("again", 0, "POST", post, ban("b1")),
        ("expired", 130, "POST", post, ban("b1")),
        ("fill", 0, "POST", post, ban_for("c2", "203.0.113.11")),
        ("fill again", 0, "POST", post, ban_for("c7", "203.0.113.16")),
        ("partly refused", 0, "POST", post, pair("c1")),
        (
            "mixed batch",
            0,
            "POST",
            "/v1/events/batch",
            json!({"events": [ban("c3"), ban("a1"), outgoing, pair("c4"),
                ban_for("c5", "203.0.113.12"), report("c6", "unban")]}),
        ),
        ("no id", 0, "POST", post, no_id),
        (
            "paused",
            0,
            "POST",
            "/v1/automation/pause",
            json!({"reason": "test"}),
        ),
        (
            "ban while paused",
            0,
            "POST",
            post,
            ban_for("d1", "203.0.113.13"),
        ),
        ("unban while paused", 0, "POST", post, unban),
        (
            "resume",
            0,
            "POST",
            "/v1/automation/resume",
            json!({"reason": "test"}),
        ),
        (
            "paused repeat",
            0,
            "POST",
            post,
            ban_for("d1", "203.0.113.13"),
        ),
        (
            "resolved first",
            400,
            "POST",
            "/v1/signals/alertmanager",
            alertmanager("e1", "resolved", VICTIM),
        ),
        (
            "its ban",
            0,
            "POST",
            "/v1/signals/alertmanager",
            alertmanager("e1", "firing", VICTIM),
        ),
        (
            "hostgroup end",
            0,
            "POST",
            "/v1/signals/fastnetmon",
            hostgroup,
        ),
        ("fails", 0, "POST", post, ban_for("f1", "203.0.113.14")),
        ("recovers", 0, "POST", post, ban_for("f1", "203.0.113.14")),
        (
            "safelisted",
            0,
            "POST",
            "/v1/safelist",
            json!({"prefix": "203.0.113.15/32"}),
        ),
        ("ban of it", 0, "POST", post, ban_for("g1", "203.0.113.15")),
        (
            "withdrawn",
            0,
            "POST",
            "WITHDRAW",
            json!({"reason": "test"}),
        ),
        ("after it", 0, "POST", post, ban_for("h1", VICTIM)),
        (
            "unknown customer",
            0,
            "POST",
            post,
            ban_for("i1", "198.51.100.1"),
        ),
    ];
    for (name, wait, method, path, body) in steps {
        // At least a second, so that no two rules share an instant.
        w.advance(wait + 1);
        w.sweep().await;
        w.pass(&mut window).await;
        let path = if path == "WITHDRAW" {
            let rules = w.rules().await;
            let live = rules.iter().find(|rule| rule.is_active()).unwrap();
            format!("/v1/mitigations/{}/withdraw", live.mitigation_id)
        } else {
            path.into()
        };
        db.fail_bans_if(name == "fails", true).await;
        let (status, answer) = w.call(method, &path, body).await;
        db.fail_bans_if(name == "fails", false).await;
        let items = [&answer["results"], &answer["events"]];
        let detail = match items.iter().find_map(|items| items.as_array()) {
            Some(items) => items
                .iter()
                .map(|item| item["status"].as_str().unwrap_or("?").to_string())
                .collect::<Vec<_>>()
                .join(","),
            None => ["status", "code", "state"]
                .iter()
                .find_map(|key| answer[*key].as_str())
                .unwrap_or("-")
                .to_string(),
        };
        short.push(format!("{name}: {} {detail}", status.as_u16()));
        let mut entry = json!({"step": name, "status": status.as_u16(), "answer": answer,
            "rules": w.rules().await, "announced": w.speaker.inner.announced_count().await,
            "calls": w.speaker.inner.mutation_calls()});
        normalize(&mut entry, &mut seen);
        log.push(entry);
    }
    let opened = w.state.repo.list_events_filtered(&everything()).await;
    let opened: Vec<_> = opened.unwrap().iter().map(|e| e.event_id).collect();
    let pop = &w.state.settings.pop;
    let attacks = (w.state.repo).attacks(pop, AttackScope::Events(&opened), w.clock.now());
    let attacks = attacks.await.unwrap();
    let mut ids: Vec<_> = w
        .state
        .repo
        .list_events_filtered(&everything())
        .await
        .unwrap();
    ids.retain(|event| {
        attacks
            .iter()
            .any(|attack| attack.event_id == event.event_id)
    });
    let mut ids: Vec<_> = ids
        .into_iter()
        .filter_map(|event| event.external_event_id)
        .collect();
    ids.sort();
    // Paused, outgoing-only and already ended bans never open attacks.
    let bans = [
        "a1", "a2", "b1", "c1", "c2", "c3", "c4", "c5", "c7", "f1", "g1", "h1", "i1",
    ];
    assert_eq!(ids, if on { bans.as_slice() } else { &[] });
    (short, log)
}

fn everything() -> crate::db::EventListParams {
    crate::db::EventListParams {
        pagination: ListParams {
            limit: 1000,
            ..Default::default()
        },
        query: None,
        source: None,
        vector: None,
        outcomes: None,
        ids: None,
        mitigation_id: None,
    }
}

impl Db {
    async fn fail_bans_if(&self, condition: bool, on: bool) {
        if condition {
            self.fail_bans(on).await;
        }
    }
}

/// Bar 1.
async fn the_setting_changes_no_rule_answer_or_speaker_call(on: Db, off: Db) {
    let start = now();
    let (short, with) = day(&on, start, true).await;
    if let Db::Postgres(pool) = &on {
        reset(pool).await;
    }
    let (same, without) = day(&off, start, false).await;
    assert_eq!(short, same);
    for (with, without) in with.iter().zip(&without) {
        assert_eq!(with, without);
    }
    assert_eq!(
        short,
        [
            "live: 202 accepted",
            "repeat: 409 duplicate_event",
            "extended: 202 extended",
            "unban: 202 withdrawn",
            "replayed unban: 202 withdrawn",
            "again: 202 accepted",
            "expired: 409 duplicate_event",
            "fill: 202 accepted",
            "fill again: 202 accepted",
            "partly refused: 202 accepted",
            "mixed batch: 207 rejected,rejected,outgoing_only,extended,rejected,withdrawn",
            "no id: 202 accepted",
            "paused: 200 paused",
            "ban while paused: 202 paused",
            "unban while paused: 202 withdrawn",
            "resume: 200 active",
            "paused repeat: 409 duplicate_event",
            "resolved first: 200 no_active_mitigation",
            "its ban: 200 attack_already_ended",
            "hostgroup end: 202 no_active_mitigation",
            "fails: 503 storage_unavailable",
            "recovers: 202 accepted",
            "safelisted: 201 -",
            "ban of it: 422 safelisted",
            "withdrawn: 200 withdrawn",
            "after it: 202 accepted",
            "unknown customer: 202 accepted_no_mitigation",
        ]
    );
    let partly = &with[9]["answer"]["rules"];
    assert_eq!(partly[0]["outcome"], "created");
    assert_eq!(partly[1]["code"], "quota_exceeded");
}

async fn reset(pool: &PgPool) {
    Db::sql(
        pool,
        "TRUNCATE mitigations, events, withdrawal_requests, signal_groups, safelist,
         automation_controls, corroborating_signals, audit_log, attack_ends CASCADE",
    )
    .await;
}

/// Bar 2.
async fn every_route_opens_an_attack_once_and_none_without_an_id(db: Db) {
    let sources = [FNM, "alertmanager", "sample", "hook"];
    let w = World::new(&db, |settings| {
        settings.correlation = correlation(&sources);
        settings.correlation.webhook_adapters = vec![
            serde_json::from_value(
                json!({"name": "hook", "enabled": true, "auth": {"type": "none"},
                "fields": {"victim_ip": "$.ip", "vector": "$.vector", "source_id": "$.id",
                    "action": "$.action"}}),
            )
            .unwrap(),
        ];
        assert_eq!(settings.correlation.validate_fields(), Vec::<String>::new());
        settings.quotas.max_active_per_customer = 100;
    });
    let mut host: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/fastnetmon/outgoing-host-ban.json"
    ))
    .unwrap();
    host["attack_details"]["attack_detection_threshold_direction"] = json!("incoming");
    let single = |id: Value, last: u8| {
        json!({"source": "sample", "event_id": id, "vector": "udp_flood",
            "timestamp": "2026-12-22T00:00:00Z", "victim_ip": format!("203.0.113.{last}")})
    };
    let hook = |id: Value| json!({"id": id, "ip": "203.0.113.43", "vector": "udp_flood"});
    let mut host_without = host.clone();
    host_without["attack_details"]
        .as_object_mut()
        .unwrap()
        .remove("attack_uuid");
    host_without["ip"] = json!("203.0.113.50");
    let batch = |id: Value| json!({"events": [single(id, 41)]});
    for (path, body, without) in [
        (
            "/v1/events",
            single(json!("s1"), 40),
            single(Value::Null, 51),
        ),
        ("/v1/events/batch", batch(json!("s2")), batch(Value::Null)),
        ("/v1/signals/fastnetmon", host, host_without),
        (
            "/v1/signals/alertmanager",
            alertmanager("s4", "firing", "203.0.113.42"),
            alertmanager("", "firing", "203.0.113.42"),
        ),
        (
            "/v1/signals/webhook/hook",
            hook(json!("s5")),
            hook(Value::Null),
        ),
    ] {
        let before = w.open().await.len();
        let (status, answer) = w.call("POST", path, body.clone()).await;
        assert!(status.is_success(), "{path}: {answer}");
        let opened = w.open().await;
        assert_eq!(opened.len(), before + 1, "{path}: {answer}");
        assert!(
            opened.iter().all(|a| a.coverage() == AttackCoverage::All),
            "{path}: {answer}"
        );

        let _ = w.call("POST", path, body).await;
        assert_eq!(
            w.open().await,
            opened,
            "{path}: a duplicate changed something"
        );
        for _ in 0..2 {
            let (_, answer) = w.call("POST", path, without.clone()).await;
            let same = w.open().await.len();
            assert_eq!(same, before + 1, "{path} without an ID: {answer}");
        }
    }
    // A source without the setting, and an empty ID.
    let mut other = single(json!("o1"), 60);
    other["source"] = json!("other");
    let before = w.open().await.len();
    assert_eq!(w.event(other).await.0, StatusCode::ACCEPTED);
    let _ = w.event(single(json!(""), 61)).await;
    assert_eq!(w.open().await.len(), before);
}

/// Bar 3. After each end its cause is undone at once, before any pass.
async fn each_end_survives_its_undo(db: Db) {
    let w = World::new(&db, |settings| {
        settings.quotas.max_active_per_customer = 100
    });

    // An unban ends a ban with a rule, one without and one without an answer.
    // It leaves another victim and another vector alone.
    w.event(ban("u1")).await;
    w.event(ban_for("u4", "203.0.113.11")).await;
    let mut syn = ban("syn");
    syn["vector"] = json!("syn_flood");
    w.event(syn).await;
    db.fail_answers(true).await;
    w.event(ban("u2")).await;
    db.fail_answers(false).await;
    db.fail_bans(true).await;
    w.event(ban("u3")).await;
    db.fail_bans(false).await;
    w.event(report("u-end", "unban")).await;
    for id in ["u1", "u2", "u3"] {
        assert_eq!(w.ended_by(id).await.as_deref(), Some("unban"), "{id}");
    }
    for id in ["u4", "syn"] {
        assert_eq!(w.ended_by(id).await, None, "{id}");
    }
    w.event(pair("u5")).await;
    // A repeat of the ban, a late answer to it and a new attack reopen nothing.
    w.event(ban("u1")).await;
    let (_, retry) = w.event(ban("u3")).await;
    assert_eq!(retry["status"], "attack_already_ended", "{retry}");
    assert!(w.attack("u3").await.is_none());
    w.event(ban("u6")).await;
    // Nor does a replayed unban end the attack that came after it.
    w.event(report("u-end", "unban")).await;
    assert_eq!(w.ended_by("u6").await, None);

    // The script delivers up to ten minutes late, with the first timestamp. What
    // counts is the order in which reports are stored, not their timestamps.
    let late = |id: &str, action: &str, minutes: i64| {
        let mut late = report(id, action);
        late["victim_ip"] = json!("203.0.113.60");
        late["timestamp"] = json!(w.clock.now() - SignedDuration::from_mins(minutes));
        late
    };
    w.event(late("late-1", "ban", 10)).await;
    assert_eq!(w.ended_by("late-1").await, None);
    w.event(late("late-1-end", "unban", 9)).await;
    assert_eq!(w.ended_by("late-1").await.as_deref(), Some("unban"));
    w.event(late("late-1", "ban", 10)).await;
    assert_eq!(w.ended_by("late-1").await.as_deref(), Some("unban"));
    // ADR 045 section 3: the script uses two IDs, so a ban that is first stored
    // after its unban opens an attack until the next unban.
    w.event(late("late-2-end", "unban", 1)).await;
    w.event(late("late-2", "ban", 5)).await;
    assert_eq!(w.ended_by("late-2").await, None);
    w.event(late("late-3-end", "unban", 0)).await;
    assert_eq!(w.ended_by("late-2").await.as_deref(), Some("unban"));

    // FastNetMon host JSON ends every attack on the victim, and its ban and unban
    // share the attack_uuid. The end of B, before B, ends A and stores B as ended.
    let mut host: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/fastnetmon/outgoing-host-ban.json"
    ))
    .unwrap();
    host["ip"] = json!("203.0.113.61");
    host["attack_details"]["attack_detection_threshold_direction"] = json!("incoming");
    for (id, action) in [("json-a", "ban"), ("json-b", "unban"), ("json-b", "ban")] {
        host["action"] = json!(action);
        host["attack_details"]["attack_uuid"] = json!(id);
        if action == "unban" {
            assert_eq!(w.ended_by("json-a").await, None);
        }
        let (status, answer) = w.call("POST", "/v1/signals/fastnetmon", host.clone()).await;
        assert!(status.is_success(), "{id} {action}: {answer}");
    }
    assert_eq!(w.ended_by("json-a").await.as_deref(), Some("unban"));
    assert!(w.attack("json-b").await.is_none());

    // Alertmanager ends by its exact ID only, also before the ban.
    let manager = "/v1/signals/alertmanager";
    for (id, status) in [("m1", "firing"), ("m2", "firing"), ("m1", "resolved")] {
        w.call("POST", manager, alertmanager(id, status, "203.0.113.70"))
            .await;
    }
    for (id, status) in [("m3", "resolved"), ("m3", "firing")] {
        w.call("POST", manager, alertmanager(id, status, "203.0.113.71"))
            .await;
    }
    assert!(
        w.attack_from("alertmanager", "m3:2026-12-22T00:00:00.000000000Z")
            .await
            .is_none()
    );
    for (id, ended) in [("m1", true), ("m2", false)] {
        let id = format!("{id}:2026-12-22T00:00:00.000000000Z");
        let attack = w.attack_from("alertmanager", &id).await.unwrap();
        assert_eq!(attack.ended_at.is_some(), ended, "{id}: {attack:?}");
        if !ended {
            assert!(attack.rules_live > 0);
        }
    }

    // A person withdraws one rule of a pair: the other still protects. Then both.
    let pair_rules: Vec<_> = {
        let rules = w.rules().await;
        let id = w.attack("u5").await.unwrap().event_id;
        rules
            .into_iter()
            .filter(|rule| rule.triggering_event_id == id)
            .collect()
    };
    assert_eq!(pair_rules.len(), 2);
    for (index, rule) in pair_rules.iter().enumerate() {
        let path = format!("/v1/mitigations/{}/withdraw", rule.mitigation_id);
        let (status, answer) = w.call("POST", &path, json!({"reason": "test"})).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let ended = w.ended_by("u5").await;
        assert_eq!(ended.as_deref(), (index == 1).then_some("withdrawal"));
    }
    // Undone by hand and by the detector.
    let manual = json!({"victim_ip": VICTIM, "protocol": "udp", "dst_ports": [53],
        "action": "police", "rate_bps": 1_000_000, "ttl_seconds": 600, "reason": "test"});
    let (status, answer) = w.call("POST", "/v1/mitigations", manual).await;
    assert!(status.is_success(), "{answer}");
    w.event(pair("u7")).await;
    assert_eq!(w.ended_by("u5").await.as_deref(), Some("withdrawal"));
    assert_eq!(w.ended_by("u7").await, None);
    // An expired rule ends no attack.
    w.advance(130);
    w.sweep().await;
    assert_eq!(w.ended_by("u6").await, None);

    // A safelist entry, removed at once.
    w.event(ban_for("s1", "203.0.113.80")).await;
    w.event(ban_for("s2", "203.0.113.90")).await;
    let entry = json!({"prefix": "203.0.113.80/31"});
    let (status, answer) = w.call("POST", "/v1/safelist", entry).await;
    assert!(status.is_success(), "{answer}");
    let (status, answer) = w
        .call("DELETE", "/v1/safelist/203.0.113.80/31", Value::Null)
        .await;
    assert!(status.is_success(), "{answer}");
    assert_eq!(w.ended_by("s1").await.as_deref(), Some("safelist"));
    assert_eq!(w.ended_by("s2").await, None);

    // A restart in the other mode and back, and one with the source off.
    for (tweak, end) in [
        (
            (|s: &mut Settings| s.mode = OperationMode::DryRun) as fn(&mut Settings),
            "mode",
        ),
        (|s| s.correlation = correlation(&[]), "setting"),
    ] {
        // Give each limit=1 query a unique newest receipt.
        w.advance(1);
        w.event(ban_for(end, "203.0.113.91")).await;
        let other = World::at(&db, w.clock.clone(), tweak);
        assert!(other.listed("?limit=1").await[0].1.contains(end));
        assert_eq!(w.ended_by(end).await, None);
        assert_eq!(open_attacks(&other.state).await.unwrap().rows, []);
        other.settle().await;
        assert_eq!(w.ended_by(end).await.as_deref(), Some(end));
    }

    // The maximum age counts from the receipt. A pass stores it for display.
    w.advance(1);
    w.event(ban_for("age", "203.0.113.92")).await;
    let opened = w.attack("age").await.unwrap().ingested_at;
    w.clock.set(opened + SignedDuration::from_secs(21_599));
    w.settle().await;
    assert_eq!(w.listed("?limit=1").await[0].1, "open/none");
    w.clock.set(opened + SignedDuration::from_secs(21_600));
    assert!(w.listed("?limit=1").await[0].1.contains("max_age"));
    assert_eq!(w.ended_by("age").await, None);
    w.settle().await;
    let ended = w.attack("age").await.unwrap();
    assert_eq!(ended.ended_by.as_deref(), Some("max_age"));
    assert_eq!(ended.ended_at, Some(w.clock.now()));
    assert_eq!(w.open().await, []);
}

/// An unban ends an unanswered stored attack even without a matching ID.
async fn only_a_detector_end_stops_recovery(db: Db) {
    let w = World::new(&db, |_| {});
    for (i, id) in ["different", "", "no-end"].iter().enumerate() {
        let victim = format!("203.0.113.{}", 70 + i);
        let input = ban_for(&format!("failed-{i}"), &victim);
        if i == 1 {
            db.fail_answers(true).await;
        }
        db.fail_bans(true).await;
        assert!(w.event(input.clone()).await.0.is_server_error());
        db.fail_bans(false).await;
        if i == 1 {
            db.fail_answers(false).await;
        }
        let attack = w.attack(&format!("failed-{i}")).await.unwrap();
        assert!(!attack.answered());
        if i < 2 {
            let mut end = report(id, "unban");
            end["victim_ip"] = json!(victim);
            if i == 1 {
                end["event_id"] = Value::Null;
            }
            w.advance(1);
            assert_eq!(w.event(end).await.0, StatusCode::ACCEPTED);
            // A delayed pass wins the displayed end, but cannot erase the
            // detector end that prevents another admission.
            w.state
                .repo
                .end_attacks(
                    &[(attack.event_id, AttackEnd::Setting, attack.ingested_at)],
                    None,
                )
                .await
                .unwrap();
            assert_eq!(
                w.ended_by(&format!("failed-{i}")).await.as_deref(),
                Some("setting")
            );
        } else {
            w.state
                .repo
                .end_attacks(&[(attack.event_id, AttackEnd::MaxAge, w.clock.now())], None)
                .await
                .unwrap();
        }
        let (status, answer) = w.event(input.clone()).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(answer["event_id"], json!(attack.event_id));
        if i < 2 {
            assert_eq!(answer["status"], "attack_already_ended");
            assert_eq!(w.event(input).await.1, answer);
            assert!(w.rules().await.is_empty());
            assert!(w.open().await.is_empty());
            assert!(w.listed("?attack=all,some,none,unknown").await.is_empty());
            assert_eq!(w.listed("?outcome=attack_already_ended").await.len(), i + 1);
            w.settle().await;
            assert!(w.metrics().iter().all(|line| line.ends_with(" 0")));
        } else {
            assert_eq!(answer["status"], "accepted", "{answer}");
            assert_eq!(w.rules().await.len(), 1);
        }
    }
}

/// A delayed pass can store an end after the unban, or the reverse.
/// The first instant wins, then the cause name, not insertion order.
async fn the_earliest_attack_end_wins(db: Db) {
    let w = World::new(&db, |_| {});
    for (id, delta, cause, expected) in [
        ("before", -1, AttackEnd::Setting, "setting"),
        ("after", 1, AttackEnd::Setting, "unban"),
        ("tie-first", 0, AttackEnd::Setting, "setting"),
        ("tie-last", 0, AttackEnd::Withdrawal, "unban"),
    ] {
        w.advance(10);
        assert_eq!(w.event(ban(id)).await.0, StatusCode::ACCEPTED);
        let attack = w.attack(id).await.unwrap();
        w.advance(2);
        let receipt = w.clock.now();
        let at = receipt + SignedDuration::from_secs(delta);
        let end = [(attack.event_id, cause, at)];
        if delta >= 0 {
            w.state.repo.end_attacks(&end, None).await.unwrap();
        }
        assert_eq!(w.event(report(id, "unban")).await.0, StatusCode::ACCEPTED);
        if delta < 0 {
            w.state.repo.end_attacks(&end, None).await.unwrap();
        }
        let row = w.attack(id).await.unwrap();
        assert_eq!(row.ended_by.as_deref(), Some(expected), "{id}");
        assert_eq!(row.ended_at, Some(at.min(receipt)), "{id}");
        let events = w
            .state
            .repo
            .list_events_filtered(&everything())
            .await
            .unwrap();
        let unban = events
            .iter()
            .find(|e| e.action == "unban" && e.external_event_id.as_deref() == Some(id))
            .unwrap();
        assert_eq!(unban.ingested_at, receipt, "{id}");
    }
}

/// An unban and a ban of one ID belong together only for the same address, and
/// only if the unban is not older than the ban by more than a day.
async fn an_unban_pairs_only_with_its_own_ban(db: Db) {
    let w = World::new(&db, |_| {});
    w.event(report("moved", "unban")).await;
    w.event(ban_for("moved", "203.0.113.20")).await;
    assert_eq!(w.ended_by("moved").await, None);
    // Received shortly before its ban, almost a day before, and over a day before.
    for (id, seconds, late) in [
        ("early", 0, true),
        ("old", 86_390, true),
        ("older", 86_401, false),
    ] {
        w.event(report(id, "unban")).await;
        match &db {
            Db::Mock(repo) => repo.age_events(seconds),
            Db::Postgres(pool) => {
                sqlx::query(
                    "UPDATE events SET ingested_at = ingested_at - make_interval(secs => $1)",
                )
                .bind(seconds as f64)
                .execute(pool)
                .await
                .unwrap();
            }
        }
        let (status, answer) = w.event(ban(id)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(answer["status"] == "attack_already_ended", late, "{answer}");
        assert_eq!(w.attack(id).await.is_none(), late, "{id}");
    }

    // A resolve of the same alert for another address selects no rule either.
    let manager = "/v1/signals/alertmanager";
    let resolve = async |victim: &str| {
        w.call("POST", manager, alertmanager("m", "resolved", victim))
            .await;
        let id = "m:2026-12-22T00:00:00.000000000Z";
        let attack = w.attack_from("alertmanager", id).await.unwrap();
        (attack.ended_at.is_some(), attack.rules_live)
    };
    w.call("POST", manager, alertmanager("m", "firing", "203.0.113.70"))
        .await;
    assert_eq!(resolve("203.0.113.71").await, (false, 1));
}

/// Every end also covers a ban whose answer is missing or `failed`. An answer
/// that is recorded after the undo does not open the attack again.
async fn each_end_covers_a_ban_without_an_answer(db: Db) {
    let w = World::new(&db, |settings| {
        settings.quotas.max_active_per_customer = 100
    });
    let set = async |on: bool| {
        let mut guard = w.state.correlation_config.write().await;
        let mut new = guard.value.clone();
        new.sources.get_mut(FNM).unwrap().reports_end = Some(on);
        let turned_on = sources_turned_on(&w.state, &guard.value, &new);
        assert_eq!(turned_on.len(), usize::from(on));
        end_attacks_of_sources(&w.state, &w.turn(), &turned_on, Timestamp::now())
            .await
            .unwrap();
        guard.value = new;
    };
    for (index, end) in ["safelist", "setting", "mode", "withdrawal"]
        .iter()
        .enumerate()
    {
        let victim = format!("203.0.113.{}", 100 + index);
        let id = |kind: &str| format!("{end}-{kind}");
        // With a rule but no answer, with neither, and with `failed`.
        db.fail_answers(true).await;
        w.event(ban_for(&id("linked"), &victim)).await;
        db.fail_bans(true).await;
        w.event(ban_for(&id("missing"), &victim)).await;
        db.fail_answers(false).await;
        w.event(ban_for(&id("failed"), &victim)).await;
        db.fail_bans(false).await;
        for (kind, outcome) in [
            ("linked", EventOutcome::NotRecorded),
            ("missing", EventOutcome::NotRecorded),
            ("failed", EventOutcome::Failed),
        ] {
            let attack = w.attack(&id(kind)).await.unwrap();
            assert_eq!(
                (attack.outcome, attack.ended_at),
                (outcome, None),
                "{end} {kind}"
            );
        }

        // The end and its undo.
        match *end {
            "safelist" => {
                let entry = json!({"prefix": format!("{victim}/32")});
                let (status, answer) = w.call("POST", "/v1/safelist", entry).await;
                assert!(status.is_success(), "{answer}");
                let path = format!("/v1/safelist/{victim}/32");
                let (status, answer) = w.call("DELETE", &path, Value::Null).await;
                assert!(status.is_success(), "{answer}");
            }
            "setting" => {
                set(false).await;
                set(true).await;
            }
            "mode" => {
                let other = World::at(&db, w.clock.clone(), |s| s.mode = OperationMode::DryRun);
                other.settle().await;
            }
            _ => {
                let rules = w.rules().await;
                let rule = (rules.iter())
                    .find(|rule| rule.is_active() && rule.victim_ip == victim)
                    .unwrap();
                let path = format!("/v1/mitigations/{}/withdraw", rule.mitigation_id);
                let (status, answer) = w.call("POST", &path, json!({"reason": "test"})).await;
                assert_eq!(status, StatusCode::OK, "{answer}");
            }
        }

        w.event(ban_for(&id("missing"), &victim)).await;
        w.event(ban_for(&id("failed"), &victim)).await;
        for kind in ["linked", "missing", "failed"] {
            let attack = w.attack(&id(kind)).await.unwrap();
            if kind != "linked" {
                assert!(attack.answered(), "{end} {kind}: {attack:?}");
            }
            // A person's withdrawal ends the attacks that list the rule.
            let ends = *end != "withdrawal" || kind == "linked";
            assert_eq!(
                attack.ended_by.as_deref(),
                ends.then_some(*end),
                "{end} {kind}"
            );
        }
    }
}

/// Bar 4, and the API and metric of each state.
async fn the_stored_answer_decides_the_state(db: Db) {
    let quota = |settings: &mut Settings| settings.quotas.max_active_per_customer = 3;
    let w = World::new(&db, quota);
    let mut window = AttackWindow::default();
    assert_eq!(
        w.metrics(),
        Vec::<String>::new(),
        "absent before the first read"
    );

    w.event(ban_for("full", "203.0.113.11")).await;
    w.event(ban_for("full-2", "203.0.113.12")).await;
    // The answer is lost after the rule committed, and before any rule.
    db.fail_answers(true).await;
    let (status, answer) = w.event(ban("linked")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    db.fail_answers(false).await;
    assert_eq!(w.attack("linked").await.unwrap().rules_live, 1);
    w.event(ban_for("refused", "203.0.113.13")).await;
    db.fail_bans(true).await;
    let (status, answer) = w.event(ban_for("failed", "203.0.113.14")).await;
    assert!(status.is_server_error(), "{answer}");
    db.fail_bans(false).await;

    // A ban without an answer may still run until a pass has looked.
    let none: Vec<(String, String)> = Vec::new();
    assert_eq!(w.listed("?attack=unknown").await, none);
    let expected = |states: &[(&str, &str)]| -> Vec<(String, String)> {
        states
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    };
    let states = expected(&[
        ("failed", "unknown/unknown"),
        ("full", "open/all"),
        ("full-2", "open/all"),
        ("linked", "unknown/unknown"),
        ("refused", "open/none"),
    ]);
    w.pass(&mut window).await;
    assert_eq!(w.listed("").await, states);
    let counts = ["all 2", "none 1", "some 0", "unknown 2"];
    assert_eq!(w.metrics(), counts);
    // The same after a restart.
    let again = World::at(&db, w.clock.clone(), quota);
    again.pass(&mut AttackWindow::default()).await;
    assert_eq!(again.listed("").await, states);
    assert_eq!(again.metrics(), counts);
    let filtered = again.listed("?attack=none,unknown").await;
    assert_eq!(
        filtered
            .iter()
            .map(|(id, _)| id.as_str())
            .collect::<Vec<_>>(),
        ["failed", "linked", "refused"]
    );
    let (status, answer) = w.call("GET", "/v1/events?attack=no", Value::Null).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");

    // One rule of two fits the quota.
    w.event(report("end", "unban")).await;
    let (_, answer) = w.event(pair("partial")).await;
    assert_eq!(answer["rules"][1]["code"], "quota_exceeded", "{answer}");
    let partial = w.attack("partial").await.unwrap();
    assert_eq!((partial.rules_live, partial.rules_refused), (1, 1));
    assert_eq!(
        w.listed("?attack=some").await,
        expected(&[("partial", "open/some")])
    );

    // A failed ban that a resend recovers is open from its first receipt.
    let first = w.attack("failed").await.unwrap().ingested_at;
    w.event(report("end-2", "unban")).await;
    w.event(ban_for("end-3", "203.0.113.11")).await;
    let mut end = report("end-4", "unban");
    end["victim_ip"] = json!("203.0.113.11");
    w.event(end).await;
    let (status, answer) = w.event(ban_for("failed", "203.0.113.14")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let recovered = w.attack("failed").await.unwrap();
    assert_eq!(recovered.coverage(), AttackCoverage::All);
    assert_eq!(recovered.ingested_at, first);

    // A row from before the setting is no attack, also when a resend finishes it.
    let off = World::at(&db, w.clock.clone(), |s| s.correlation = correlation(&[]));
    db.fail_bans(true).await;
    off.event(ban_for("old", "203.0.113.16")).await;
    db.fail_bans(false).await;
    w.event(ban_for("old", "203.0.113.16")).await;
    assert_eq!(w.attack("old").await, None);
}

/// A missing answer counts immediately, even while the rule is live.
async fn an_unknown_attack_alerts_before_its_rule_ends(db: Db) {
    let w = World::new(&db, alerting);
    let mut window = AttackWindow::default();
    db.fail_answers(true).await;
    w.event(ban("x1")).await;
    db.fail_answers(false).await;
    w.pass(&mut window).await;
    let alerts = w.attack_alerts().await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].event_type, AlertEventType::AttackUnprotected);
    assert!(alerts[0].message.contains("check its live rules"));
    w.advance(59);
    w.pass(&mut window).await;
    assert!(w.attack_alerts().await.is_empty());
    w.advance(1);
    w.pass(&mut window).await;
    let more = w.attack_alerts().await;
    assert_eq!(more.len(), 1);
    assert_eq!(more[0].event_type, AlertEventType::AttackEnding);
    assert_eq!(w.listed("?attack=unknown").await.len(), 1);
}

/// Bar 6, and the review before a resume.
async fn an_expired_or_withdrawing_rule_is_not_live(db: Db) {
    let w = World::new(&db, |_| {});
    w.event(ban("e1")).await;
    w.event(ban_for("w1", "203.0.113.11")).await;
    w.event(ban_for("p1", "203.0.113.12")).await;
    for id in ["e1", "w1", "p1"] {
        assert_eq!(w.attack(id).await.unwrap().coverage(), AttackCoverage::All);
    }
    w.advance(10);
    let (status, _) = w
        .call("POST", "/v1/automation/pause", json!({"reason": "test"}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let review = async || w.call("GET", "/v1/automation/review", Value::Null).await.1;
    assert_eq!(review().await["unprotected_attacks_total"], 0);

    // A pending expiry request of the controller: not a person's, so it ends no
    // attack, but the rule is on its way out.
    let rule = |victim: &str, rules: Vec<crate::domain::Mitigation>| {
        rules
            .into_iter()
            .find(|rule| rule.victim_ip == victim)
            .unwrap()
    };
    let leaving = rule("203.0.113.11", w.rules().await);
    let request = crate::domain::WithdrawalRequest::new(
        &leaving,
        false,
        "system",
        "scheduler",
        "test".into(),
        true,
    )
    .unwrap();
    w.state.repo.begin_withdrawal(&request, None).await.unwrap();
    let attack = w.attack("w1").await.unwrap();
    assert_eq!(attack.coverage(), AttackCoverage::None);
    assert_eq!((attack.ended_at, attack.rules_linked), (None, 1));

    // Past the deadline, not swept.
    let mut longer = rule("203.0.113.12", w.rules().await);
    longer.expires_at += SignedDuration::from_secs(600);
    w.state.repo.update_mitigation(&longer).await.unwrap();
    let expired = rule(VICTIM, w.rules().await);
    w.clock.set(expired.expires_at);
    assert!(rule(VICTIM, w.rules().await).is_active());
    assert_eq!(
        w.attack("e1").await.unwrap().coverage(),
        AttackCoverage::None
    );
    assert_eq!(
        w.attack("p1").await.unwrap().coverage(),
        AttackCoverage::All
    );

    let shown = review().await;
    assert_eq!(shown["unprotected_attacks_total"], 2, "{shown}");
    let lost = &shown["unprotected_attacks"][0];
    assert_eq!(lost["victim_ip"], VICTIM);
    assert_eq!(lost["source"], FNM);
    assert_eq!(lost["vector"], "udp_flood");
    assert_eq!(lost["action_type"], "police");
    assert_eq!(lost["rate_bps"], 5_000_000);
    assert_eq!(lost["match"], json!(expired.match_criteria));
    assert_eq!(lost["mitigation_id"], json!(expired.mitigation_id));
    assert_eq!(lost["rule_ended_at"], json!(expired.expires_at));

    // The source is turned off, and no pass has stored the ends yet.
    w.state.correlation_config.write().await.value = correlation(&["alertmanager"]);
    let shown = review().await;
    assert_eq!(shown["unprotected_attacks_total"], 0, "{shown}");
    assert_eq!(shown["unprotected_attacks"], json!([]));
}

/// Bar 7.
async fn another_pop_neither_ends_counts_nor_alerts(db: Db) {
    let w = World::new(&db, alerting);
    let other = World::at(&db, w.clock.clone(), |settings| {
        alerting(settings);
        settings.pop = "ams1".into();
        settings.mode = OperationMode::DryRun;
        settings.correlation = correlation(&[FNM]);
    });
    db.fail_answers(true).await;
    w.event(ban("same")).await;
    db.fail_answers(false).await;
    let before = w.attack("same").await.unwrap();
    assert_eq!(other.event(ban("same")).await.0, StatusCode::CONFLICT);
    other.pass(&mut AttackWindow::default()).await;
    assert_eq!(other.attack_alerts().await.len(), 0);
    assert_eq!(
        other.listed("").await,
        [("same".to_string(), "null".to_string())]
    );
    assert_eq!(other.listed("?attack=all,some,none,unknown").await, []);
    let epoch = other.state.fence.epoch().ok();
    let metrics = crate::observability::metrics::gather_controller_metrics(&other.state, epoch);
    for coverage in AttackCoverage::ALL {
        let line = format!(
            "prefixd_open_attacks{{coverage=\"{}\",pop=\"ams1\"}} 0",
            coverage.as_str()
        );
        assert!(metrics.contains(&line), "{line}");
    }
    other.event(report("same-end", "unban")).await;
    end_attacks_of_sources(
        &other.state,
        &other.turn(),
        &[FNM.into()].into(),
        Timestamp::now(),
    )
    .await
    .unwrap();
    assert_eq!(w.attack("same").await.unwrap(), before);
    w.pass(&mut AttackWindow::default()).await;
    assert_eq!(w.attack_alerts().await.len(), 1);

    // The safelist has no POP.
    let (status, answer) = other
        .call("POST", "/v1/safelist", json!({"prefix": VICTIM}))
        .await;
    assert!(status.is_success(), "{answer}");
    assert_eq!(w.ended_by("same").await.as_deref(), Some("safelist"));
}

/// POPs that share a database list each other's reports, so each one names the POP
/// that received it, also for an unban.
async fn every_report_names_its_pop(db: Db) {
    let w = World::new(&db, |settings| settings.pop = "iad1".into());
    let other = World::at(&db, w.clock.clone(), |s| s.pop = "ams1".into());
    let sent = [
        (&w, ban("here")),
        (&other, ban("there")),
        (&other, report("there", "unban")),
    ];
    for (receiver, body) in sent {
        let (status, answer) = receiver.event(body).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        w.advance(1);
    }
    for reader in [&w, &other] {
        let (_, body) = reader.call("GET", "/v1/events", Value::Null).await;
        let events = body["events"].as_array().unwrap();
        let said: Vec<_> = (events.iter())
            .map(|event| (event["action"].as_str(), event["pop"].as_str()))
            .collect();
        let expected = [("unban", "ams1"), ("ban", "ams1"), ("ban", "iad1")];
        assert_eq!(
            said,
            expected.map(|(action, pop)| (Some(action), Some(pop)))
        );
        for event in events {
            let path = format!("/v1/events/{}", event["event_id"].as_str().unwrap());
            let (_, detail) = reader.call("GET", &path, Value::Null).await;
            assert_eq!(detail["pop"], event["pop"], "{detail}");
        }
    }
}

/// Configuration files for a reload, without `correlation.yaml`.
fn config_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in [
        ("prefixd.yaml", serde_yaml_text(&settings())),
        (
            "inventory.yaml",
            include_str!("../../../configs/inventory.yaml").into(),
        ),
        ("playbooks.yaml", PLAYBOOKS.into()),
    ] {
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    dir
}

/// The sources that `correlation.yaml` turns on. JSON is YAML.
fn write_sources(dir: &tempfile::TempDir, sources: &[&str]) {
    let text = serde_json::to_string(&correlation(sources)).unwrap();
    std::fs::write(dir.path().join("correlation.yaml"), text).unwrap();
}

/// A reload that turns a source on reads its open attacks, and that read is stuck.
async fn a_reload_that_stores_ends_delays_no_ban(db: Db) {
    let dir = config_dir();
    let clock = Arc::new(ManualClock::new(now()));
    let w = World::in_dir(&db, clock, dir.path().into(), |_| {});
    let reload = async || w.call("POST", "/v1/config/reload", json!({})).await;
    w.event(ban("before")).await;
    write_sources(&dir, &["alertmanager"]);
    assert_eq!(reload().await.0, StatusCode::OK);
    write_sources(&dir, &[FNM, "alertmanager"]);
    let during = async {
        let ban = w.event(ban_for("during", "203.0.113.11"));
        let answer = tokio::time::timeout(Duration::from_secs(30), ban).await;
        assert_eq!(answer.expect("the ban waited").0, StatusCode::ACCEPTED);
    };
    let (status, answer) = match &db {
        Db::Mock(repo) => {
            let pause = Arc::new(crate::db::MockPause::default());
            *repo.after_attack_read.lock().unwrap() = Some(pause.clone());
            let meanwhile = async {
                pause.entered.notified().await;
                during.await;
                pause.release.notify_one();
            };
            tokio::join!(reload(), meanwhile).0
        }
        Db::Postgres(pool) => {
            let mut holder = pool.begin().await.unwrap();
            sqlx::raw_sql("LOCK TABLE attack_ends IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *holder)
                .await
                .unwrap();
            while_waiting(pool, "SELECT e.event_id, e.source%", reload(), async {
                during.await;
                holder.rollback().await.unwrap();
            })
            .await
        }
    };
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(w.ended_by("before").await.as_deref(), Some("setting"));
    assert!(w.attack("during").await.is_none(), "the source was off");
    w.event(ban_for("after", "203.0.113.12")).await;
    assert_eq!(w.ended_by("after").await, None);
}

/// While a reload stores the ends of a source, another turns it on and off again.
/// Then the attacks of that time need their ends too.
#[tokio::test]
async fn a_change_that_was_undone_starts_the_reload_over() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let Db::Mock(repo) = &db else { unreachable!() };
    for by_api in [false, true] {
        let dir = config_dir();
        write_sources(&dir, &["alertmanager"]);
        let clock = Arc::new(ManualClock::new(now()));
        let w = World::in_dir(&db, clock, dir.path().into(), |settings| {
            settings.correlation = correlation(&["alertmanager"]);
        });
        let reload = async || w.call("POST", "/v1/config/reload", json!({})).await;
        assert_eq!(reload().await.0, StatusCode::OK);
        let path = "/v1/config/correlation";
        let (_, shown) = w.call("GET", path, Value::Null).await;
        let pause = Arc::new(crate::db::MockPause::default());
        *repo.after_attack_read.lock().unwrap() = Some(pause.clone());
        let change = async {
            if by_api {
                let config = correlation(&[FNM, "alertmanager"]);
                let body = json!({"config": config, "revision": shown["revision"]});
                w.call("PUT", path, body).await
            } else {
                write_sources(&dir, &[FNM, "alertmanager"]);
                reload().await
            }
        };
        let id = format!("between-{by_api}");
        let meanwhile = async {
            pause.entered.notified().await;
            for on in [&[FNM, "alertmanager"][..], &["alertmanager"]] {
                write_sources(&dir, on);
                assert_eq!(reload().await.0, StatusCode::OK);
                if on.len() == 2 {
                    w.event(ban(&id)).await;
                }
            }
            if !by_api {
                write_sources(&dir, &[FNM, "alertmanager"]);
            }
            pause.release.notify_one();
        };
        let ((status, answer), ()) = tokio::join!(change, meanwhile);
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(w.ended_by(&id).await.as_deref(), Some("setting"));
    }
}

/// Two changes turn a source on. One saw it off, then waits until the other has
/// turned it on and a new attack was stored. It must not end that attack.
#[tokio::test]
async fn a_change_ends_no_attack_of_a_source_that_another_turned_on() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let Db::Mock(repo) = &db else { unreachable!() };
    for by_api in [false, true] {
        let dir = config_dir();
        write_sources(&dir, &[FNM, "alertmanager"]);
        let clock = Arc::new(ManualClock::new(now()));
        let w = World::in_dir(&db, clock, dir.path().into(), |_| {});
        let reload = async || w.call("POST", "/v1/config/reload", json!({})).await;
        let [before, new] = ["before", "new"].map(|name| format!("{name}-{by_api}"));
        w.event(ban(&before)).await;
        write_sources(&dir, &["alertmanager"]);
        assert_eq!(reload().await.0, StatusCode::OK);
        let path = "/v1/config/correlation";
        let (_, shown) = w.call("GET", path, Value::Null).await;
        let pause = Arc::new(crate::db::MockPause::default());
        *repo.before_attack_read.lock().unwrap() = Some(pause.clone());
        let late = async {
            if by_api {
                let config = correlation(&[FNM, "alertmanager"]);
                let body = json!({"config": config, "revision": shown["revision"]});
                w.call("PUT", path, body).await.0
            } else {
                write_sources(&dir, &[FNM, "alertmanager"]);
                reload().await.0
            }
        };
        let first = async {
            pause.entered.notified().await;
            write_sources(&dir, &[FNM, "alertmanager"]);
            assert_eq!(reload().await.0, StatusCode::OK);
            assert_eq!(w.ended_by(&before).await.as_deref(), Some("setting"));
            // The new receipt follows both changes' off_at cutoffs.
            w.clock.advance(SignedDuration::from_micros(1));
            w.event(ban(&new)).await;
            pause.release.notify_one();
        };
        let (status, ()) = tokio::join!(late, first);
        let expected = [StatusCode::OK, StatusCode::CONFLICT][usize::from(by_api)];
        assert_eq!(status, expected);
        assert!(w.attack(&new).await.is_some());
        assert_eq!(w.ended_by(&new).await, None, "by API: {by_api}");
    }
}

/// Bar 9, and a source turned on while the ends cannot be stored.
async fn a_source_turned_on_ends_its_earlier_attacks_first(db: Db) {
    let dir = config_dir();
    let write = |sources: &[&str]| write_sources(&dir, sources);
    write(&[FNM, "alertmanager"]);
    let clock = Arc::new(ManualClock::new(now()));
    let w = World::in_dir(&db, clock, dir.path().into(), |_| {});
    let path = "/v1/config/correlation";
    let current = async || w.call("GET", path, Value::Null).await.1;
    let save = async |edit: &dyn Fn(&mut Value)| {
        let shown = current().await;
        let mut config = shown["config"].clone();
        edit(&mut config);
        let body = json!({"config": config, "revision": shown["revision"]});
        w.call("PUT", path, body).await
    };

    // An unrelated save sends the setting back as it was read.
    w.event(ban("c1")).await;
    let (status, answer) = save(&|config| config["window_seconds"] = json!(600)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        current().await["config"]["sources"][FNM]["reports_end"],
        true
    );
    let file = std::fs::read_to_string(dir.path().join("correlation.yaml")).unwrap();
    assert_eq!(file.matches("reports_end: true").count(), 2, "{file}");
    assert_eq!(w.ended_by("c1").await, None);
    let (_, health) = w.call("GET", "/v1/health/detail", Value::Null).await;
    assert_eq!(
        health["open_attacks"],
        json!({"sources": {FNM: true, "alertmanager": true},
            "max_age_seconds": {"police": 21600, "discard": 3600}})
    );

    // Off and on again: ended, before any pass and whatever happens next. No save
    // waits for a running ban.
    let set =
        |on: bool| move |config: &mut Value| config["sources"][FNM]["reports_end"] = json!(on);
    let running = w.state.mitigation_lock.lock().await;
    let wait = std::time::Duration::from_secs(30);
    for on in [false, true] {
        let edit = set(on);
        let saved = tokio::time::timeout(wait, save(&edit)).await;
        assert_eq!(saved.expect("waited for the ban").0, StatusCode::OK);
        assert_eq!(w.listed("").await[0].1, "ended by \"setting\"");
    }
    drop(running);
    assert_eq!(w.ended_by("c1").await.as_deref(), Some("setting"));

    // The same by a reload.
    w.event(ban_for("c2", "203.0.113.11")).await;
    assert_eq!(w.ended_by("c2").await, None);
    write(&["alertmanager"]);
    let reload = async || w.call("POST", "/v1/config/reload", json!({})).await;
    // A reload that waits for a confirmation ends nothing.
    let inventory = dir.path().join("inventory.yaml");
    let customers = std::fs::read(&inventory).unwrap();
    std::fs::write(&inventory, "customers: []").unwrap();
    let (status, answer) = reload().await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(w.ended_by("c2").await, None);
    std::fs::write(&inventory, customers).unwrap();
    let (status, answer) = reload().await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    write(&[FNM, "alertmanager"]);
    assert_eq!(reload().await.0, StatusCode::OK);
    assert_eq!(w.ended_by("c2").await.as_deref(), Some("setting"));

    // An end that cannot be stored refuses to turn the source on, and nothing else.
    w.event(ban_for("c3", "203.0.113.12")).await;
    match &db {
        Db::Mock(repo) => repo.fail_attack_ends.store(true, SeqCst),
        Db::Postgres(pool) => fail_ends(pool, true).await,
    }
    let (status, answer) = save(&set(false)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let file = std::fs::read(dir.path().join("correlation.yaml")).unwrap();
    let (status, answer) = save(&set(true)).await;
    assert!(status.is_server_error(), "{answer}");
    assert_eq!(
        std::fs::read(dir.path().join("correlation.yaml")).unwrap(),
        file
    );
    write(&[FNM, "alertmanager"]);
    assert!(reload().await.0.is_server_error());
    assert_eq!(
        current().await["config"]["sources"][FNM]["reports_end"],
        false
    );
    std::fs::write(dir.path().join("correlation.yaml"), &file).unwrap();
    assert_eq!(reload().await.0, StatusCode::OK);
    let (status, answer) = save(&|config| config["window_seconds"] = json!(300)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    match &db {
        Db::Mock(repo) => repo.fail_attack_ends.store(false, SeqCst),
        Db::Postgres(pool) => fail_ends(pool, false).await,
    }
    assert_eq!(w.ended_by("c3").await, None);

    // The ends are stored without holding the configuration, so what changed
    // meanwhile is checked again before the file is written.
    if let Db::Postgres(pool) = &db {
        let mut holder = pool.begin().await.unwrap();
        let lock = "LOCK TABLE attack_ends IN SHARE MODE";
        sqlx::raw_sql(lock).execute(&mut *holder).await.unwrap();
        let on = set(true);
        let window = |config: &mut Value| config["window_seconds"] = json!(601);
        let (status, answer) = while_waiting(pool, "INSERT INTO attack_ends%", save(&on), async {
            assert_eq!(save(&window).await.0, StatusCode::OK);
            holder.rollback().await.unwrap();
        })
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
        assert_eq!(current().await["config"]["window_seconds"], 601);
    }
    assert_eq!(save(&set(true)).await.0, StatusCode::OK);
    w.event(ban_for("c4", "203.0.113.12")).await;
    assert_eq!(w.ended_by("c3").await.as_deref(), Some("setting"));
    assert_eq!(w.ended_by("c4").await, None);
}

fn serde_yaml_text(settings: &Settings) -> String {
    let mut value = serde_json::to_value(settings).unwrap();
    value.as_object_mut().unwrap().remove("correlation");
    value.to_string()
}

/// Every write of an attack's end fails.
async fn fail_ends(pool: &PgPool, on: bool) {
    let sql = if on {
        "CREATE OR REPLACE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'seeded'; END $$;
         CREATE TRIGGER no_end BEFORE INSERT ON attack_ends FOR EACH ROW
             EXECUTE FUNCTION refuse()"
    } else {
        "DROP TRIGGER no_end ON attack_ends"
    };
    Db::sql(pool, sql).await;
}

macro_rules! on_both {
    ($($scenario:ident),* $(,)?) => {
        mod mock {
            $(#[tokio::test]
            async fn $scenario() {
                let _metrics = crate::observability::metrics::METRICS_TEST_LOCK.lock().await;
                super::$scenario(super::Db::mock()).await;
            })*
        }

        #[tokio::test]
        async fn postgres_open_attacks() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK.lock().await;
            let (_container, pool) = crate::db::turn_tests::postgres().await;
            $(
                println!("{}", stringify!($scenario));
                reset(&pool).await;
                $scenario(Db::Postgres(pool.clone())).await;
            )*
            println!("the setting off and on");
            reset(&pool).await;
            let db = || Db::Postgres(pool.clone());
            the_setting_changes_no_rule_answer_or_speaker_call(db(), db()).await;
            println!("locked events");
            no_decision_waits_for_an_event_or_the_pass(&pool).await;
            println!("a failed end");
            reset(&pool).await;
            an_end_and_its_decision_are_stored_together(&pool).await;
            println!("a safelist entry during a ban");
            reset(&pool).await;
            an_entry_during_a_ban_ends_its_attack(&pool).await;
            println!("a commit in flight");
            a_commit_in_flight_still_orders_a_ban_and_its_end(&pool).await;
            println!("the replay lock stays held");
            reset(&pool).await;
            an_unresolved_unban_refuses_admission(&pool).await;
            println!("a locked rule");
            reset(&pool).await;
            an_unban_that_cannot_lock_its_rule_stores_nothing(&pool).await;
            println!("attacks that change during a lock wait");
            reset(&pool).await;
            the_decision_sees_what_a_lock_wait_left(&pool).await;
            println!("a backlog");
            reset(&pool).await;
            a_backlog_shrinks_and_hides_no_current_attack(&pool).await;
            println!("a flood on one address");
            a_flood_on_one_address_needs_no_new_statistics(&pool).await;
            println!("a later batch fails");
            reset(&pool).await;
            the_ends_of_a_source_are_stored_in_batches(&pool).await;
        }
    };
}

on_both!(
    every_route_opens_an_attack_once_and_none_without_an_id,
    each_end_survives_its_undo,
    only_a_detector_end_stops_recovery,
    the_earliest_attack_end_wins,
    an_unban_pairs_only_with_its_own_ban,
    each_end_covers_a_ban_without_an_answer,
    the_stored_answer_decides_the_state,
    an_unknown_attack_alerts_before_its_rule_ends,
    detail_explains_every_renewal_block,
    alternate_ipv6_owner_blocks_detail_and_warning,
    outlook_failure_skips_only_endings,
    changing_rules_do_not_silence_other_attacks,
    detail_reads_all_holders_without_a_lifecycle_lock,
    detail_and_ending_follow_the_remaining_attack_type,
    a_host_owner_change_warns_before_stop_and_recovers_under_the_new_owner,
    a_host_owner_change_keeps_unban_and_withdrawal_working,
    partial_refusal_and_ending_are_independent,
    an_expired_or_withdrawing_rule_is_not_live,
    another_pop_neither_ends_counts_nor_alerts,
    every_report_names_its_pop,
    a_source_turned_on_ends_its_earlier_attacks_first,
    a_reload_that_stores_ends_delays_no_ban,
    a_page_shows_what_its_filter_saw,
    live_rules_show_distinct_deadlines,
    live_rules_follow_shared_links_across_pages,
    live_rules_exclude_expired_before_sweep,
    live_rules_exclude_pending_before_delete,
    live_rules_include_unknown_answers,
    live_rules_include_dry_run,
    live_rules_cap_details_not_count,
    a_pass_counts_and_alerts_although_no_end_can_be_stored,
    an_unban_with_every_source_off_is_as_it_was,
    an_unban_ends_a_rule_only_with_its_last_attack,
    a_mixed_decision_is_repeated_as_it_was_stored,
    the_stored_marker_selects_the_replay,
    a_failed_delete_is_retried_and_nothing_else,
    a_pending_withdrawal_is_not_kept,
    an_unban_never_keeps_a_rule_for_its_own_ban,
    an_unban_decides_on_the_rule_of_its_own_id,
    the_end_of_an_attack_retries_a_pending_withdrawal,
    an_empty_id_ends_no_ban,
    an_unban_ends_only_attacks_of_the_last_day,
    a_new_rule_does_not_inherit_the_attacks_of_the_old_one,
    every_route_names_the_kept_rules,
    reports_that_listed_a_rule,
    a_waiting_retry_skips_an_earned_rule_that_no_longer_fits,
    an_unowned_retry_has_no_deadline_to_check,
    a_new_tracked_report_caps_its_deadline_at_the_action_age,
    a_recoverable_retry_is_accepted_at_the_limit_and_refused_one_microsecond_after,
    every_ingest_route_refuses_an_aged_recoverable_ban,
    the_shorter_discard_age_stops_a_retry_before_either_rule,
    a_retry_checks_both_rules_once_before_the_first_write,
    a_retry_extends_police_even_when_discard_would_be_too_old,
    a_retry_checks_the_discard_owner_before_adding_a_police_sibling,
    off_untracked_and_duplicate_reports_ignore_the_action_age,
);

#[tokio::test]
async fn mock_setting_changes_no_rule_answer_or_speaker_call() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    the_setting_changes_no_rule_answer_or_speaker_call(Db::mock(), Db::mock()).await;
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Held {
    Nothing,
    /// Another transaction holds every event row.
    Events,
    /// The write of a pass is stuck in COMMIT: of ends it computed, or by age.
    Pass,
    Aged,
}

/// Whatever is held, each decision gives the answer, the rules and the deadlines
/// it gives with the setting off.
async fn no_decision_waits_for_an_event_or_the_pass(pool: &PgPool) {
    let start = now();
    let mut expected = None;
    for (on, held) in [
        (false, Held::Nothing),
        (false, Held::Events),
        (true, Held::Nothing),
        (true, Held::Events),
        (true, Held::Pass),
        (true, Held::Aged),
    ] {
        let context = format!("on: {on}, held: {held:?}");
        reset(pool).await;
        let db = Db::Postgres(pool.clone());
        let w = World::at(&db, Arc::new(ManualClock::new(start)), |settings| {
            if !on {
                settings.correlation = correlation(&[]);
            }
        });
        let [unbanned, withdrawn, exempt, aged] =
            [20, 21, 22, 23].map(|last| format!("203.0.113.{last}"));
        w.event(ban_for(&aged, &aged)).await;
        w.advance(21_600);
        w.sweep().await;
        for victim in [&unbanned, &withdrawn, &exempt] {
            w.event(ban_for(victim, victim)).await;
            w.advance(1);
        }
        let rule = (w.rules().await.into_iter())
            .find(|rule| rule.victim_ip == withdrawn)
            .unwrap();
        let withdraw = format!("/v1/mitigations/{}/withdraw", rule.mitigation_id);

        let mut holder = pool.begin().await.unwrap();
        let mut storing = None;
        match held {
            Held::Nothing => {}
            Held::Events => {
                sqlx::query("SELECT 1 FROM events FOR UPDATE")
                    .execute(&mut *holder)
                    .await
                    .unwrap();
            }
            Held::Pass | Held::Aged => {
                // The server's limits would end this wait, as they cannot end a
                // wait for a standby.
                Db::sql(
                    pool,
                    "CREATE FUNCTION hold_end() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN LOOP
                         BEGIN PERFORM pg_advisory_xact_lock(743, 47); RETURN NULL;
                         EXCEPTION WHEN query_canceled OR lock_not_available THEN NULL; END;
                     END LOOP; END $$;
                     CREATE CONSTRAINT TRIGGER hold_end AFTER INSERT ON attack_ends
                         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
                         WHEN (NEW.ended_by = 'max_age') EXECUTE FUNCTION hold_end()",
                )
                .await;
                sqlx::query("SELECT pg_advisory_xact_lock(743, 47)")
                    .execute(&mut *holder)
                    .await
                    .unwrap();
                let (state, turn) = (w.state.clone(), w.turn());
                let mut ends = Vec::new();
                if held == Held::Pass {
                    let id = w.attack(&aged).await.unwrap().event_id;
                    ends.push((id, AttackEnd::MaxAge, w.clock.now()));
                }
                storing = Some(tokio::spawn(async move {
                    store_ends(&state, &turn, ends).await.unwrap();
                }));
                lock_waiter(pool, "COMMIT%").await;
            }
        }
        let end = |id: &str, victim: &str| {
            let mut unban = report(id, "unban");
            unban["victim_ip"] = json!(victim);
            unban
        };
        let (mut log, mut seen) = (Vec::new(), Vec::new());
        for (path, body) in [
            ("/v1/events", end("after", &unbanned)),
            (&withdraw, json!({"reason": "test"})),
            ("/v1/safelist", json!({"prefix": exempt})),
            ("/v1/events", ban_for("new", &aged)),
            ("/v1/events", ban_for("longer", &aged)),
            ("/v1/events", ban_for(&aged, &aged)),
        ] {
            let repeat = body["event_id"] == json!(aged);
            if repeat && held == Held::Events {
                // A repeat locks its event, with the setting on or off.
                continue;
            }
            w.advance(1);
            let (status, answer) = w.call("POST", path, body).await;
            assert_eq!(status.is_success(), !repeat, "{context}: {answer}");
            let mut entry = json!({"status": status.as_u16(), "answer": answer,
                "rules": w.rules().await, "calls": w.speaker.inner.mutation_calls()});
            normalize(&mut entry, &mut seen);
            log.push(entry);
        }
        if on {
            for (id, end) in [
                (&unbanned, "unban"),
                (&withdrawn, "withdrawal"),
                (&exempt, "safelist"),
            ] {
                assert_eq!(w.ended_by(id).await.as_deref(), Some(end), "{context}");
            }
            for id in ["new", "longer"] {
                assert_eq!(w.ended_by(id).await, None, "{context}");
            }
        }
        if let Some(storing) = &storing {
            assert!(!storing.is_finished(), "{context}: the write was not stuck");
        }
        holder.rollback().await.unwrap();
        if let Some(storing) = storing {
            storing.await.unwrap();
            assert_eq!(w.ended_by(&aged).await.as_deref(), Some("max_age"));
            Db::sql(
                pool,
                "DROP TRIGGER hold_end ON attack_ends; DROP FUNCTION hold_end()",
            )
            .await;
        }
        let expected = expected.get_or_insert_with(|| log.clone());
        assert_eq!(expected.len(), 6);
        assert_eq!(log, expected[..log.len()], "{context}");
    }
}

/// If the end cannot be stored, the unban, the withdrawal and the entry are not
/// stored either, as with any other failed write, and a repeat stores both.
async fn an_end_and_its_decision_are_stored_together(pool: &PgPool) {
    let db = Db::Postgres(pool.clone());
    let w = World::new(&db, |_| {});
    let victims = ["203.0.113.20", "203.0.113.21", "203.0.113.22"];
    for victim in victims {
        w.event(ban_for(victim, victim)).await;
    }
    let mut unban = report("end", "unban");
    unban["victim_ip"] = json!(victims[0]);
    let withdrawn = (w.rules().await.into_iter())
        .find(|rule| rule.victim_ip == victims[1])
        .unwrap();
    let withdraw = format!("/v1/mitigations/{}/withdraw", withdrawn.mitigation_id);
    for stored in [false, true] {
        if !stored {
            fail_ends(pool, true).await;
        }
        for (path, body) in [
            ("/v1/events", unban.clone()),
            (&withdraw, json!({"reason": "test"})),
            ("/v1/safelist", json!({"prefix": victims[2]})),
        ] {
            let (status, answer) = w.call("POST", path, body).await;
            assert_eq!(status.is_success(), stored, "{path}: {status} {answer}");
        }
        if !stored {
            fail_ends(pool, false).await;
        }
        assert_eq!(
            w.state.repo.is_safelisted(victims[2]).await.unwrap(),
            stored
        );
        let live = w
            .rules()
            .await
            .iter()
            .filter(|rule| rule.is_active())
            .count();
        assert_eq!(live, if stored { 1 } else { 3 });
        for victim in victims {
            assert_eq!(w.ended_by(victim).await.is_some(), stored, "{victim}");
        }
    }
}

/// Another POP adds and removes a safelist entry after a ban stored its event
/// and before it has an answer.
async fn an_entry_during_a_ban_ends_its_attack(pool: &PgPool) {
    let db = Db::Postgres(pool.clone());
    let w = World::new(&db, |_| {});
    let other = World::at(&db, w.clock.clone(), |s| s.pop = "ams1".into());
    let mut admission = pool.begin().await.unwrap();
    let lock = "SELECT pg_advisory_xact_lock(1886545528, 1903522164)";
    sqlx::query(lock).execute(&mut *admission).await.unwrap();
    let (status, answer) = while_waiting(pool, lock, w.event(ban("run")), async {
        let attack = w.attack("run").await.unwrap();
        assert_eq!(attack.outcome, EventOutcome::NotRecorded);
        let entry = json!({"prefix": format!("{VICTIM}/32")});
        let (status, answer) = other.call("POST", "/v1/safelist", entry).await;
        assert!(status.is_success(), "{answer}");
        let path = format!("/v1/safelist/{VICTIM}/32");
        let (status, answer) = other.call("DELETE", &path, Value::Null).await;
        assert!(status.is_success(), "{answer}");
        admission.rollback().await.unwrap();
    })
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let attack = w.attack("run").await.unwrap();
    assert_eq!(
        (attack.outcome, attack.rules_live),
        (EventOutcome::Mitigated, 1)
    );
    assert_eq!(attack.ended_by.as_deref(), Some("safelist"));
}

/// A request that gives up on its COMMIT lets the lifecycle lock go. The ban and
/// its end still see each other, whichever came first. The second request goes
/// to a successor of the controller, whose lifecycle lock is free at once.
async fn a_commit_in_flight_still_orders_a_ban_and_its_end(pool: &PgPool) {
    for (first, second) in [("unban", "ban"), ("ban", "unban")] {
        reset(pool).await;
        let db = Db::Postgres(pool.clone());
        let w = World::new(&db, |_| {});
        Db::sql(
            pool,
            "CREATE FUNCTION hold_commit() RETURNS trigger LANGUAGE plpgsql AS
                 $$ BEGIN PERFORM pg_advisory_xact_lock(743, 45); RETURN NULL; END $$;
             CREATE CONSTRAINT TRIGGER hold_commit AFTER INSERT ON events
                 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_commit()",
        )
        .await;
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(743, 45)")
            .execute(&mut *holder)
            .await
            .unwrap();
        {
            let gave_up = w.event(report("same", first));
            tokio::pin!(gave_up);
            tokio::select! {
                answer = &mut gave_up => panic!("{first} did not wait in COMMIT: {answer:?}"),
                _ = lock_waiter(pool, "COMMIT%") => {}
            }
        }
        let successor = World::at(&db, w.clock.clone(), |_| {});
        let next = successor.event(report("same", second));
        tokio::pin!(next);
        if first == "unban" {
            tokio::select! {
                answer = &mut next => panic!("ban overtook COMMIT: {answer:?}"),
                _ = lock_waiter(pool, "%pg_advisory_xact_lock(hashtextextended%") => {}
            }
        } else {
            tokio::select! {
                answer = &mut next => panic!("unban skipped COMMIT: {answer:?}"),
                _ = second_commit(pool) => {}
            }
        }
        holder.rollback().await.unwrap();
        let (status, answer) = next.await;
        assert!(status.is_success(), "{second}: {answer}");
        // This waits for the whole unban.
        let unban = (w.state.repo).find_unban_replay("iad1", FNM, "same");
        assert!(unban.await.unwrap().is_some());
        Db::sql(
            pool,
            "DROP TRIGGER hold_commit ON events; DROP FUNCTION hold_commit()",
        )
        .await;
        if first == "unban" {
            assert_eq!(answer["status"], "attack_already_ended");
            assert!(w.attack("same").await.is_none());
            assert!(w.rules().await.is_empty());
        } else {
            assert_eq!(w.ended_by("same").await.as_deref(), Some("unban"));
        }
    }
}

/// Another writer keeps the lock of the rule. Everything the unban does before its
/// COMMIT shares five seconds from its arrival, then it answers 503 and has stored
/// nothing. This one arrived three seconds ago.
async fn an_unban_that_cannot_lock_its_rule_stores_nothing(pool: &PgPool) {
    use crate::api::handlers::{AppError, UnbanSelection, handle_unban_with_selection};
    let db = Db::Postgres(pool.clone());
    let w = World::new(&db, |_| {});
    w.event(ban("held")).await;
    let before = w.rules().await;
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM mitigations FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let start = tokio::time::Instant::now() - std::time::Duration::from_secs(3);
    let answer = handle_unban_with_selection(
        w.state.clone(),
        &crate::api::auth::SourceGrant::for_test(FNM),
        serde_json::from_value(report("held-end", "unban")).unwrap(),
        UnbanSelection::Victim,
        w.turn(),
        start,
    )
    .await;
    let elapsed = start.elapsed();
    let Err(AppError(error)) = answer else {
        panic!("the rule stayed locked");
    };
    assert_eq!(error.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    // A deadline that starts again ends 7.5 seconds after the arrival.
    assert!(elapsed < std::time::Duration::from_secs(6), "{elapsed:?}");
    holder.rollback().await.unwrap();
    let stored: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM events WHERE action = 'unban'),
                (SELECT count(*) FROM attack_ends), (SELECT count(*) FROM withdrawal_requests)",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(stored, (0, 0, 0));
    assert_eq!(w.rules().await, before);
    // The resend decides afresh.
    let (_, answer) = w.event(report("held-end", "unban")).await;
    assert_eq!(answer["status"], "withdrawn", "{answer}");
    assert_eq!(w.ended_by("held").await.as_deref(), Some("unban"));
}

/// Two writers are in COMMIT: the second did not wait for the first.
async fn second_commit(pool: &PgPool) {
    loop {
        let commits: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'COMMIT%'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if commits > 1 {
            return;
        }
        tokio::task::yield_now().await;
    }
}

/// Cancel the waiting read, then deliver the end before retrying the ban.
async fn an_unresolved_unban_refuses_admission(pool: &PgPool) {
    let db = Db::Postgres(pool.clone());
    let mut holder = pool.begin().await.unwrap();
    let key = serde_json::to_string(&("prefixd:unban", "iad1", FNM, "same")).unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(key)
        .execute(&mut *holder)
        .await
        .unwrap();
    let w = World::new(&db, |s| s.correlation = correlation(&[]));
    let request = w.event(ban("same"));
    tokio::pin!(request);
    let pid = tokio::select! {
        answer = &mut request => panic!("ban skipped the replay lock: {answer:?}"),
        pid = lock_waiter(pool, "%pg_advisory_xact_lock(hashtextextended%") => pid,
    };
    sqlx::query("SELECT pg_cancel_backend($1)")
        .bind(pid)
        .execute(pool)
        .await
        .unwrap();
    let (status, body) = request.await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(w.listed("").await.is_empty());
    holder.rollback().await.unwrap();
    assert_eq!(
        w.event(report("same", "unban")).await.0,
        StatusCode::ACCEPTED
    );
    // A failed audit must roll back the whole answer.
    Db::sql(pool, "ALTER TABLE audit_log RENAME TO unavailable_audit").await;
    let (status, body) = w.event(ban("same")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    Db::sql(pool, "ALTER TABLE unavailable_audit RENAME TO audit_log").await;
    assert_eq!(w.listed("").await.len(), 1);
    let (status, body) = w.event(ban("same")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "attack_already_ended");
    assert!(w.rules().await.is_empty());
}

/// `count` stored attacks of FastNetMon.
async fn store_attacks(pool: &PgPool, name: &str, at: Timestamp, count: i64) {
    sqlx::query(
        "INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip,
                             vector, action, attack_mode, ban_admission_pop, outcome,
                             external_event_id)
         SELECT gen_random_uuid(), 'fastnetmon', $1, $1, '203.0.113.99', 'udp_flood', 'ban',
                'enforced', 'iad1', 'mitigated', $3 || '-' || n
         FROM generate_series(1, $2) n",
    )
    .bind(at.to_sqlx())
    .bind(count)
    .bind(name)
    .execute(pool)
    .await
    .unwrap();
}

async fn stored_ends(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM attack_ends")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A source with more open attacks than one batch is turned on. The second batch
/// fails: the first stays, the change is refused, and the next try does the rest.
async fn the_ends_of_a_source_are_stored_in_batches(pool: &PgPool) {
    let db = Db::Postgres(pool.clone());
    let w = World::new(&db, |settings| {
        settings.correlation = correlation(&["alertmanager"]);
    });
    let batch = crate::db::repository::ATTACK_END_BATCH;
    store_attacks(pool, "many", w.clock.now(), batch + 5).await;
    let mut other = ban("other");
    other["source"] = json!("alertmanager");
    w.event(other).await;
    Db::sql(
        pool,
        "CREATE FUNCTION refuse_later() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                 IF EXISTS (SELECT 1 FROM attack_ends) THEN
                     RAISE EXCEPTION 'seeded'; END IF; RETURN NULL; END $$;
             CREATE TRIGGER later BEFORE INSERT ON attack_ends FOR EACH STATEMENT
                 EXECUTE FUNCTION refuse_later()",
    )
    .await;
    let sources = [FNM.to_string()].into();
    let refused = end_attacks_of_sources(&w.state, &w.turn(), &sources, w.clock.now()).await;
    assert_eq!(stored_ends(pool).await, batch, "{refused:?}");
    assert!(refused.is_err());
    Db::sql(pool, "DROP TRIGGER later ON attack_ends").await;
    end_attacks_of_sources(&w.state, &w.turn(), &sources, w.clock.now())
        .await
        .unwrap();
    assert_eq!(stored_ends(pool).await, batch + 5);
    let attack = w.attack_from("alertmanager", "other").await.unwrap();
    assert_eq!(attack.ended_by, None);
}

/// The statistics are from a quiet time: events without an ID, or with two
/// IDs for many addresses. Then one address gets 20,000 attacks. PostgreSQL must not
/// read all of them again for each one.
async fn a_flood_on_one_address_needs_no_new_statistics(pool: &PgPool) {
    let db = Db::Postgres(pool.clone());
    let batch = crate::db::repository::ATTACK_END_BATCH;
    for id in [None, Some("id-")] {
        reset(pool).await;
        Db::sql(
            pool,
            "ALTER TABLE events SET (autovacuum_enabled = off);
             ALTER TABLE attack_ends SET (autovacuum_enabled = off)",
        )
        .await;
        sqlx::query(
            "INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip,
                                 vector, action, external_event_id)
             SELECT gen_random_uuid(), 'fastnetmon', now(), now() - interval '7 days',
                    '203.0.113.' || n, 'udp_flood', 'unban', $1 || n % 2
             FROM generate_series(1, 60) n",
        )
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
        Db::sql(pool, "ANALYZE events, attack_ends").await;
        let w = World::new(&db, |_| {});
        store_attacks(
            pool,
            "old",
            w.clock.now() - SignedDuration::from_hours(6),
            2_000,
        )
        .await;
        store_attacks(pool, "current", w.clock.now(), 20_000).await;
        let start = Instant::now();
        w.settle().await;
        let pass = start.elapsed();
        let expected = ["all 0", "none 20000", "some 0", "unknown 0"];
        assert_eq!(w.metrics(), expected, "{id:?}: {pass:?}");
        assert_eq!(stored_ends(pool).await, batch, "{id:?}: {pass:?}");
        let start = Instant::now();
        end_attacks_of_sources(&w.state, &w.turn(), &[FNM.into()].into(), w.clock.now())
            .await
            .unwrap();
        assert_eq!(stored_ends(pool).await, batch + 20_000);
        // Past the capture, so that a hosted run shows how far the limits are.
        let line = format!(
            "open attacks, statistics {id:?}: a pass over 20000 and a batch of {batch} ends {pass:?}, 20000 ends of a source {:?}\n",
            start.elapsed()
        );
        std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes()).unwrap();
        // An unban has five seconds. All those attacks are open again and list its rule.
        w.alert("own", "firing", VICTIM).await;
        Db::sql(
            pool,
            "TRUNCATE attack_ends;
             UPDATE events SET outcome_mitigation_ids = ARRAY(SELECT mitigation_id FROM mitigations)
             WHERE attack_mode IS NOT NULL",
        )
        .await;
        let start = Instant::now();
        let answer = w.alert("own", "resolved", VICTIM).await;
        assert_eq!(
            answer["status"],
            "rule_kept",
            "{id:?}: {:?}",
            start.elapsed()
        );
        let line = format!(
            "an unban of a rule that 20000 attacks list {:?}\n",
            start.elapsed()
        );
        std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes()).unwrap();
        // One without the ID of a ban ends them all and decides on their rule.
        let ended = stored_ends(pool).await;
        let start = Instant::now();
        let mut unban = ban_for("all", "203.0.113.99");
        unban["action"] = json!("unban");
        let (_, answer) = w.event(unban).await;
        let ended = stored_ends(pool).await - ended;
        let line = format!("an unban that ends {ended} attacks {:?}\n", start.elapsed());
        std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes()).unwrap();
        assert!(ended >= 20_000 && answer["status"].is_string(), "{answer}");
        Db::sql(
            pool,
            "ALTER TABLE events RESET (autovacuum_enabled);
             ALTER TABLE attack_ends RESET (autovacuum_enabled)",
        )
        .await;
    }
}

/// More attacks past their maximum age than one batch: each pass stores a batch
/// and counts the current ones. What is over a day old is over without a row.
async fn a_backlog_shrinks_and_hides_no_current_attack(pool: &PgPool) {
    let db = Db::Postgres(pool.clone());
    let w = World::new(&db, |_| {});
    let batch = crate::db::repository::ATTACK_END_BATCH;
    for (name, hours, count) in [("old", 6, batch + 5), ("older", 24, 3)] {
        let at = w.clock.now() - SignedDuration::from_hours(hours);
        store_attacks(pool, name, at, count).await;
    }
    w.event(ban("current")).await;
    for stored in [batch, batch + 5, batch + 5] {
        w.settle().await;
        assert_eq!(w.metrics(), ["all 1", "none 0", "some 0", "unknown 0"]);
        assert_eq!(stored_ends(pool).await, stored);
    }
    let stored: Vec<(String, jiff_sqlx::Timestamp)> =
        sqlx::query_as("SELECT DISTINCT ended_by, ended_at FROM attack_ends")
            .fetch_all(pool)
            .await
            .unwrap();
    assert_eq!(stored, [("max_age".to_string(), w.clock.now().to_sqlx())]);
    // A longer maximum age, up to its limit, opens none of them again.
    let longer = World::at(&db, w.clock.clone(), |settings| {
        settings.timers.open_attack_max_age_seconds.police = 86_400;
    });
    longer.settle().await;
    assert_eq!(longer.metrics(), ["all 1", "none 0", "some 0", "unknown 0"]);
}

/// The attack ends between the read of the filter and the read of the page.
async fn a_page_shows_what_its_filter_saw(db: Db) {
    let w = World::new(&db, |_| {});
    w.event(ban("p1")).await;
    w.event(ban_for("p2", "203.0.113.11")).await;
    assert_eq!(w.listed("?attack=none").await, []);
    for query in ["?attack=all", "?attack=all&limit=1", ""] {
        let listed = w.listed(query).await;
        assert_eq!(listed.len(), if query.contains("limit") { 1 } else { 2 });
        assert!(listed.iter().all(|(_, attack)| attack == "open/all"));
    }
    let Db::Postgres(pool) = &db else { return };
    // The page waits for the table; the filter's read is done by then.
    Db::sql(
        pool,
        "ALTER TABLE events RENAME TO events_stored;
         CREATE FUNCTION hold_page() RETURNS boolean LANGUAGE plpgsql AS
             $$ BEGIN PERFORM pg_advisory_xact_lock(743, 46); RETURN true; END $$;
         CREATE VIEW events AS SELECT * FROM events_stored
             WHERE position('ORDER BY ingested_at DESC, event_id DESC' IN current_query()) = 0
                OR hold_page()",
    )
    .await;
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(743, 46)")
        .execute(&mut *holder)
        .await
        .unwrap();
    let page = while_waiting(
        pool,
        "%SELECT event_id, external_event_id, source, LEAST(event_timestamp%",
        w.listed("?attack=all"),
        async {
            Db::sql(
                pool,
                "INSERT INTO attack_ends SELECT event_id, now(), 'unban' FROM events_stored",
            )
            .await;
            holder.rollback().await.unwrap();
        },
    )
    .await;
    Db::sql(
        pool,
        "DROP VIEW events; DROP FUNCTION hold_page();
         ALTER TABLE events_stored RENAME TO events",
    )
    .await;
    assert_eq!(page.len(), 2);
    assert!(
        page.iter().all(|(_, attack)| attack == "open/all"),
        "{page:?}"
    );
    assert_eq!(w.listed("?attack=all").await, []);
}

/// Nothing that is stored decides what a pass counts or tells.
async fn a_pass_counts_and_alerts_although_no_end_can_be_stored(db: Db) {
    let w = World::new(&db, |settings| {
        alerting(settings);
        settings.quotas.max_active_per_customer = 0;
    });
    w.event(ban("n1")).await;
    let mut old = ban_for("n2", "203.0.113.11");
    old["source"] = json!("alertmanager");
    w.event(old).await;
    w.state.correlation_config.write().await.value = correlation(&[FNM]);
    match &db {
        Db::Mock(repo) => repo.fail_attack_ends.store(true, SeqCst),
        Db::Postgres(pool) => fail_ends(pool, true).await,
    }
    w.pass(&mut AttackWindow::default()).await;
    match &db {
        Db::Mock(repo) => repo.fail_attack_ends.store(false, SeqCst),
        Db::Postgres(pool) => fail_ends(pool, false).await,
    }
    assert_eq!(w.metrics(), ["all 0", "none 1", "some 0", "unknown 0"]);
    let alerts = w.alerts().await;
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].message.starts_with("1 open attack at iad1"));
    let ended = async || w.attack_from("alertmanager", "n2").await.unwrap().ended_by;
    assert_eq!(ended().await, None);
    w.settle().await;
    assert_eq!(ended().await.as_deref(), Some("setting"));
}

/// Bar 8. Tokio's clock is paused, so the five minutes pass at once.
#[tokio::test(start_paused = true)]
async fn sixty_refused_reports_give_two_messages_and_a_restart_one_more() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let Db::Mock(repo) = &db else { unreachable!() };
    let refuse_all = |settings: &mut Settings| {
        alerting(settings);
        settings.quotas.max_active_per_customer = 0;
    };
    let w = World::new(&db, refuse_all);
    let mut window = AttackWindow::default();
    let mut alerts = Vec::new();
    for index in 0..60 {
        w.event(ban_for(&format!("r{index}"), &format!("203.0.113.{index}")))
            .await;
        if index % 12 == 11 {
            w.pass(&mut window).await;
            alerts.append(&mut w.alerts().await);
            tokio::time::advance(PERIOD).await;
        }
    }
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].message.starts_with("12 open attacks at iad1"));
    assert_eq!(w.metrics(), ["all 0", "none 60", "some 0", "unknown 0"]);

    // A failed read sends nothing, forgets nothing and removes the metric.
    repo.fail_attack_reads.store(true, SeqCst);
    tokio::time::advance(Duration::from_secs(300)).await;
    w.pass(&mut window).await;
    assert_eq!(w.alerts().await.len(), 0);
    assert_eq!(w.metrics(), Vec::<String>::new());
    repo.fail_attack_reads.store(false, SeqCst);
    w.pass(&mut window).await;
    alerts.append(&mut w.alerts().await);
    assert_eq!(alerts.len(), 2);
    assert!(alerts[1].message.starts_with("48 open attacks at iad1"));
    assert!(alerts[1].message.contains("\n38 more."));
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(301)).await;
        w.pass(&mut window).await;
        assert_eq!(w.alerts().await.len(), 0, "the same attacks again");
    }

    let restarted = World::at(&db, w.clock.clone(), refuse_all);
    let mut window = AttackWindow::default();
    for _ in 0..2 {
        restarted.pass(&mut window).await;
        alerts.append(&mut restarted.alerts().await);
        tokio::time::advance(Duration::from_secs(301)).await;
    }
    assert_eq!(alerts.len(), 3);
    assert!(alerts[2].message.starts_with("60 open attacks"));
    assert!(
        alerts
            .iter()
            .all(|a| a.incident_id == alerts[0].incident_id)
    );
}

/// A ban that waits for its answer holds the lifecycle lock, so the pass cannot
/// take it for one without an answer. Nor does the list say so meanwhile.
#[tokio::test]
async fn a_running_ban_is_not_unknown() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let Db::Mock(repo) = &db else { unreachable!() };
    let w = World::new(&db, alerting);
    let pause = Arc::new(crate::db::MockPause::default());
    *repo.before_event_outcome.lock().unwrap() = Some(pause.clone());
    let running = w.event(ban("run"));
    tokio::pin!(running);
    tokio::select! {
        () = pause.entered.notified() => (),
        answer = &mut running => panic!("answered before the outcome write: {answer:?}"),
    }
    let mut window = AttackWindow::default();
    let pass = w.pass(&mut window);
    tokio::pin!(pass);
    for _ in 0..1000 {
        assert!(futures_util::poll!(pass.as_mut()).is_pending());
        tokio::task::yield_now().await;
    }
    assert_eq!(
        w.listed("").await,
        [("run".to_string(), "null".to_string())]
    );
    pause.release.notify_one();
    let ((status, _), ()) = tokio::join!(running, pass);
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(
        w.listed("").await,
        [("run".to_string(), "open/all".to_string())]
    );
    assert_eq!(w.alerts().await.len(), 0);
}

/// A source is turned on while a pass reads. The pass neither shows the attack
/// that this ended as open, nor ends the one that opened since.
#[tokio::test]
async fn a_source_turned_on_during_a_pass_is_read_again() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let Db::Mock(repo) = &db else { unreachable!() };
    let w = World::new(&db, |settings| {
        alerting(settings);
        settings.quotas.max_active_per_customer = 0;
    });
    w.event(ban("before")).await;
    let set = async |on: &[&str]| {
        w.state.correlation_config.write().await.value = correlation(on);
    };
    set(&["alertmanager"]).await;
    let pause = Arc::new(crate::db::MockPause::default());
    *repo.after_attack_read.lock().unwrap() = Some(pause.clone());
    let mut window = AttackWindow::default();
    let change = async {
        pause.entered.notified().await;
        end_attacks_of_sources(&w.state, &w.turn(), &[FNM.into()].into(), Timestamp::now())
            .await
            .unwrap();
        set(&[FNM, "alertmanager"]).await;
        w.event(ban_for("after", "203.0.113.11")).await;
        pause.release.notify_one();
    };
    tokio::join!(w.pass(&mut window), change);
    assert_eq!(w.metrics(), ["all 0", "none 1", "some 0", "unknown 0"]);
    let alerts = w.alerts().await;
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].message.contains("203.0.113.11"));
    assert_eq!(w.ended_by("before").await.as_deref(), Some("setting"));
    assert_eq!(w.ended_by("after").await, None);
}

/// A pass waits for a running ban only to learn whether one without an answer
/// still runs.
#[tokio::test]
async fn a_pass_needs_no_lock_for_answered_bans() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::new(&db, |_| {});
    w.event(ban("done")).await;
    let _running = w.state.mitigation_lock.lock().await;
    tokio::time::timeout(Duration::from_secs(30), w.settle())
        .await
        .expect("the pass waited for the lifecycle lock");
    assert_eq!(w.metrics(), ["all 1", "none 0", "some 0", "unknown 0"]);
}

/// A lock timeout leaves answered counts visible but defers all alerts.
/// Unanswered bans get neither a count nor an end until the next complete read.
#[tokio::test(start_paused = true)]
async fn a_held_lock_hides_only_the_attacks_without_an_answer() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::new(&db, |settings| {
        alerting(settings);
        settings.quotas.max_active_per_customer = 0;
    });
    let mut other = ban_for("off", "203.0.113.11");
    other["source"] = json!("alertmanager");
    db.fail_answers(true).await;
    w.event(ban("no answer")).await;
    w.event(other).await;
    db.fail_answers(false).await;
    w.event(ban_for("refused", "203.0.113.12")).await;
    w.state.correlation_config.write().await.value = correlation(&[FNM]);
    let mut window = AttackWindow::default();
    let running = w.state.mitigation_lock.lock().await;
    w.pass(&mut window).await;
    drop(running);
    assert_eq!(w.metrics(), ["all 0", "none 1", "some 0"]);
    assert!(w.attack_alerts().await.is_empty());
    let ended = async || w.attack_from("alertmanager", "off").await.unwrap().ended_by;
    assert_eq!(ended().await, None);
    let listed = async || w.listed("").await;
    assert!(
        listed()
            .await
            .contains(&("no answer".into(), "null".into()))
    );

    w.pass(&mut window).await;
    assert_eq!(w.metrics(), ["all 0", "none 1", "some 0", "unknown 1"]);
    assert_eq!(ended().await.as_deref(), Some("setting"));
    assert!(
        listed()
            .await
            .contains(&("no answer".into(), "unknown/unknown".into()))
    );

    assert_eq!(w.alerts().await.len(), 1);
    // What such a pass does not know was still told before it.
    let mut window = AttackWindow::default();
    w.pass(&mut window).await;
    assert_eq!(w.alerts().await.len(), 1);
    let running = w.state.mitigation_lock.lock().await;
    w.pass(&mut window).await;
    drop(running);
    tokio::time::advance(Duration::from_secs(300)).await;
    w.pass(&mut window).await;
    assert_eq!(w.alerts().await.len(), 0);
}

/// A write stuck in COMMIT delays no later pass, and no second write joins it.
#[tokio::test]
async fn postgres_a_stuck_commit_delays_no_pass() {
    use crate::db::turn_tests::{configure_synchronous_standby, postgres_own, wait_sync_rep};
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    // Changes synchronous_standby_names for the whole server; keep its own server.
    let (_container, pool) = postgres_own().await;
    let db = Db::Postgres(pool.clone());
    let w = World::new(&db, alerting);
    let mut other = ban_for("off", "203.0.113.11");
    other["source"] = json!("alertmanager");
    w.event(other).await;
    // The answer of another ban is lost: the pass has something to tell.
    db.fail_answers(true).await;
    w.event(ban("c2")).await;
    db.fail_answers(false).await;
    let app: String = sqlx::query_scalar("SHOW application_name")
        .fetch_one(&pool)
        .await
        .unwrap();
    let set = "ALTER SYSTEM SET synchronous_standby_names = 'prefixd_missing_standby'";
    configure_synchronous_standby(&pool, set, "prefixd_missing_standby").await;

    // The end of a source that was turned off is a write that can be stuck.
    w.state.correlation_config.write().await.value = correlation(&[FNM]);
    let passes = tokio::spawn(run_open_attacks(w.state.clone()));
    let stuck = wait_sync_rep(&pool, &app).await;
    let first = w.attack_alerts().await;
    assert_eq!(first.len(), 1);
    // The next pass reads again: it clears a count that is put in its way.
    publish(&w.state, &w.turn(), |snapshot, _| snapshot.attacks = None);
    let again = async {
        while w.metrics().is_empty() {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(PERIOD * 3, again)
        .await
        .expect("a later pass waits for the stuck write");
    let waiting: Vec<i32> = sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity
         WHERE wait_event = 'SyncRep' AND datname = current_database()",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(waiting, [stuck]);
    passes.abort();
    let clear = "ALTER SYSTEM RESET synchronous_standby_names";
    configure_synchronous_standby(&pool, clear, "").await;
    w.settle().await;
    let ended = w.attack_from("alertmanager", "off").await.unwrap();
    assert_eq!(ended.ended_by.as_deref(), Some("setting"));
}
