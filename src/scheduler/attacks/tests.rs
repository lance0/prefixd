//! ADR 045, slice 1. Every scenario runs on the mock and on PostgreSQL through
//! the HTTP routes, with a manual clock.
use super::*;
use crate::alerting::{Alert, AlertEventType};
use crate::bgp::MockAnnouncer;
use crate::clock::{Clock as _, ManualClock};
use crate::config::{BgpMode, Inventory, OperationMode, Playbooks, Settings};
use crate::db::turn_tests::{lock_waiter, while_waiting};
use crate::db::{ListParams, MitigationListParams, MockRepository, Repository, RepositoryTrait};
use crate::domain::EventOutcome;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::sync::atomic::Ordering::SeqCst;
use tower::ServiceExt as _;
use uuid::Uuid;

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
}

struct World {
    state: Arc<AppState>,
    clock: Arc<ManualClock>,
    speaker: Arc<MockAnnouncer>,
}

/// In microseconds, as PostgreSQL stores it.
fn now() -> DateTime<Utc> {
    DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap()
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

    fn in_dir(
        db: &Db,
        clock: Arc<ManualClock>,
        dir: std::path::PathBuf,
        tweak: impl FnOnce(&mut Settings),
    ) -> Self {
        let mut settings = settings();
        tweak(&mut settings);
        let inventory: Inventory =
            crate::config::parse_yaml(include_str!("../../../configs/inventory.yaml")).unwrap();
        let speaker = Arc::new(MockAnnouncer::new());
        let state = AppState::new(
            settings,
            Inventory::new(inventory.customers),
            Playbooks::from_yaml(PLAYBOOKS).unwrap(),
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
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = crate::api::create_test_router(self.state.clone())
            .oneshot(request)
            .await
            .unwrap();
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
        self.clock.advance(TimeDelta::seconds(seconds));
    }

    /// The one-second expiry check.
    async fn sweep(&self) {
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
        .unwrap();
    }

    fn turn(&self) -> Turn {
        self.state.fence.begin_turn().unwrap()
    }

    async fn pass(&self, window: &mut UnprotectedWindow) {
        pass(&self.state, &self.turn(), window).await;
    }

    async fn open(&self) -> Vec<AttackRow> {
        let pop = &self.state.settings.pop;
        let now = self.clock.now();
        self.state.repo.attacks(pop, None, now).await.unwrap()
    }

    /// What is stored for the attack of this ban, ended or not.
    async fn attack(&self, id: &str) -> Option<AttackRow> {
        self.attack_from(FNM, id).await
    }

    async fn attack_from(&self, source: &str, id: &str) -> Option<AttackRow> {
        let repo = &self.state.repo;
        let event = repo
            .find_ban_event_by_external_id(source, id)
            .await
            .unwrap()?;
        let pop = &self.state.settings.pop;
        let ids = [event.event_id];
        repo.attacks(pop, Some(&ids), self.clock.now())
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

    async fn alerts(&self) -> Vec<Alert> {
        let alerting = self.state.alerting.read().await;
        std::mem::take(&mut *alerting.lock_notified())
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
async fn day(db: &Db, clock: DateTime<Utc>, on: bool) -> (Vec<String>, Vec<Value>) {
    let w = World::at(db, Arc::new(ManualClock::new(clock)), |settings| {
        settings.quotas.max_active_per_customer = 3;
        settings.safelist.prefixes.clear();
        settings.guardrails.detector_prefix_sources = vec!["fastnetmon-hostgroup".into()];
        alerting(settings);
        if !on {
            settings.correlation = correlation(&[]);
        }
    });
    let mut window = UnprotectedWindow::default();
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
            "rules": w.rules().await, "announced": w.speaker.announced_count().await,
            "calls": w.speaker.mutation_calls()});
        normalize(&mut entry, &mut seen);
        log.push(entry);
    }
    let opened = w.state.repo.list_events_filtered(&everything()).await;
    let opened: Vec<_> = opened.unwrap().iter().map(|e| e.event_id).collect();
    let pop = &w.state.settings.pop;
    let attacks = w.state.repo.attacks(pop, Some(&opened), w.clock.now());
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
    // Off records nothing. On records each ban with an ID that was not paused
    // and not outgoing only.
    let e1 = "e1:2026-12-22T00:00:00.000000000Z";
    let bans = [
        "a1", "a2", "b1", "c1", "c2", "c3", "c4", "c5", "c7", e1, "f1", "g1", "h1", "i1",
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
    let fails = match on {
        Db::Mock(_) => "fails: 500 internal_error",
        Db::Postgres(_) => "fails: 503 storage_unavailable",
    };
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
            "its ban: 200 accepted",
            "hostgroup end: 202 no_active_mitigation",
            fails,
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
         automation_controls, corroborating_signals, audit_log CASCADE",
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
    w.event(ban("u3")).await;
    w.event(ban("u6")).await;
    let recovered = w.attack("u3").await.unwrap();
    assert_eq!(recovered.outcome, EventOutcome::Mitigated);
    assert_eq!(recovered.ended_by.as_deref(), Some("unban"));
    // Nor does a replayed unban end the attack that came after it.
    w.event(report("u-end", "unban")).await;
    assert_eq!(w.ended_by("u6").await, None);

    // The script delivers up to ten minutes late, with the first timestamp. What
    // counts is the order in which reports are stored, not their timestamps.
    let late = |id: &str, action: &str, minutes: i64| {
        let mut late = report(id, action);
        late["victim_ip"] = json!("203.0.113.60");
        late["timestamp"] = json!(w.clock.now() - TimeDelta::minutes(minutes));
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
    for id in ["json-a", "json-b"] {
        let attack = w.attack(id).await.unwrap();
        assert_eq!(attack.ended_by.as_deref(), Some("unban"), "{id}");
    }
    // B still gets its rule, as before.
    assert_eq!(w.attack("json-b").await.unwrap().rules_live, 1);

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
    for (id, ended) in [("m1", true), ("m2", false), ("m3", true)] {
        let id = format!("{id}:2026-12-22T00:00:00.000000000Z");
        let attack = w.attack_from("alertmanager", &id).await.unwrap();
        assert_eq!(attack.ended_at.is_some(), ended, "{id}: {attack:?}");
        assert_eq!(
            attack.rules_live > 0,
            id.starts_with("m3") || !ended || attack.rules_live > 0
        );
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
        w.event(ban_for(end, "203.0.113.91")).await;
        let other = World::at(&db, w.clock.clone(), tweak);
        assert!(other.listed("?limit=1").await[0].1.contains(end));
        assert_eq!(open_attacks(&other.state, &other.turn()).await.unwrap(), []);
        assert_eq!(w.ended_by(end).await.as_deref(), Some(end));
    }

    // The maximum age counts from the receipt. A pass stores it for display.
    w.event(ban_for("age", "203.0.113.92")).await;
    let opened = w.attack("age").await.unwrap().ingested_at;
    w.clock.set(opened + TimeDelta::seconds(21_599));
    open_attacks(&w.state, &w.turn()).await.unwrap();
    assert_eq!(w.listed("?limit=1").await[0].1, "open/none");
    w.clock.set(opened + TimeDelta::seconds(21_600));
    assert!(w.listed("?limit=1").await[0].1.contains("max_age"));
    assert_eq!(w.ended_by("age").await, None);
    open_attacks(&w.state, &w.turn()).await.unwrap();
    let ended = w.attack("age").await.unwrap();
    assert_eq!(ended.ended_by.as_deref(), Some("max_age"));
    assert_eq!(ended.ended_at, Some(w.clock.now()));
    assert_eq!(w.open().await, []);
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
        end_attacks_of_changed_sources(&w.state, &w.turn(), &guard.value, &new)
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
                open_attacks(&other.state, &other.turn()).await.unwrap();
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
    let mut window = UnprotectedWindow::default();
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
    again.pass(&mut UnprotectedWindow::default()).await;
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

/// Bar 5: the pass that sees it first alerts, long before the rule ends. Within
/// the five quiet minutes, it still comes before the rule ends.
async fn an_unknown_attack_alerts_before_its_rule_ends(db: Db) {
    let w = World::new(&db, alerting);
    let mut window = UnprotectedWindow::default();
    db.fail_answers(true).await;
    w.event(ban("x1")).await;
    db.fail_answers(false).await;
    w.pass(&mut window).await;
    let alert = w.alerts().await.pop().unwrap();
    let until = w.attack("x1").await.unwrap().live_until.unwrap();
    assert_eq!(until, w.clock.now() + TimeDelta::seconds(120));
    let text = until.format("%Y-%m-%d %H:%M:%S UTC").to_string();
    assert!(alert.message.contains(&text), "{}", alert.message);
    assert!(alert.message.contains("a resend cannot extend it"));

    w.advance(1);
    db.fail_answers(true).await;
    w.event(ban_for("x2", "203.0.113.11")).await;
    db.fail_answers(false).await;
    let until = w.attack("x2").await.unwrap().live_until.unwrap();
    while w.clock.now() < until - TimeDelta::seconds(20) {
        w.pass(&mut window).await;
        assert_eq!(w.alerts().await.len(), 0, "waits for the summary");
        w.advance(5);
    }
    w.advance(5);
    w.pass(&mut window).await;
    assert!(w.clock.now() < until);
    let alerts = w.alerts().await;
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].message.starts_with("1 open attack at iad1"));

    // With its rule gone it is told once more, after the quiet time.
    w.advance(60);
    w.pass(&mut window).await;
    assert_eq!(w.listed("?attack=unknown").await.len(), 2);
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
    longer.expires_at += TimeDelta::seconds(600);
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

    let review = review().await;
    assert_eq!(review["unprotected_attacks_total"], 2, "{review}");
    let lost = &review["unprotected_attacks"][0];
    assert_eq!(lost["victim_ip"], VICTIM);
    assert_eq!(lost["source"], FNM);
    assert_eq!(lost["vector"], "udp_flood");
    assert_eq!(lost["action_type"], "police");
    assert_eq!(lost["rate_bps"], 5_000_000);
    assert_eq!(lost["match"], json!(expired.match_criteria));
    assert_eq!(lost["mitigation_id"], json!(expired.mitigation_id));
    assert_eq!(lost["rule_ended_at"], json!(expired.expires_at));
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
    other.pass(&mut UnprotectedWindow::default()).await;
    assert_eq!(other.alerts().await.len(), 0);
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
    end_attacks_of_changed_sources(
        &other.state,
        &other.turn(),
        &correlation(&[FNM]),
        &correlation(&[]),
    )
    .await
    .unwrap();
    assert_eq!(w.attack("same").await.unwrap(), before);
    w.pass(&mut UnprotectedWindow::default()).await;
    assert_eq!(w.alerts().await.len(), 1);

    // The safelist has no POP.
    let (status, answer) = other
        .call("POST", "/v1/safelist", json!({"prefix": VICTIM}))
        .await;
    assert!(status.is_success(), "{answer}");
    assert_eq!(w.ended_by("same").await.as_deref(), Some("safelist"));
}

/// Bar 9, and a change whose ends cannot be stored.
async fn a_changed_setting_ends_its_attacks_first(db: Db) {
    let dir = tempfile::tempdir().unwrap();
    let write = |sources: &[&str]| {
        // JSON is YAML.
        let text = serde_json::to_string(&correlation(sources)).unwrap();
        std::fs::write(dir.path().join("correlation.yaml"), text).unwrap();
    };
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

    // Only a changed `reports_end` waits for a running ban.
    let set =
        |on: bool| move |config: &mut Value| config["sources"][FNM]["reports_end"] = json!(on);
    let running = w.state.mitigation_lock.lock().await;
    let window = |config: &mut Value| config["window_seconds"] = json!(601);
    let unrelated = tokio::time::timeout(std::time::Duration::from_secs(30), save(&window)).await;
    assert_eq!(unrelated.expect("waited for the ban").0, StatusCode::OK);
    let off = set(false);
    let mut changing = Box::pin(save(&off));
    // The save is at the lock once it has let the configuration go again.
    for _ in 0..1000 {
        assert!(futures_util::poll!(changing.as_mut()).is_pending());
        tokio::task::yield_now().await;
    }
    drop(running);
    // Off and on again: ended, whatever happens next.
    assert_eq!(changing.await.0, StatusCode::OK);
    assert_eq!(save(&set(true)).await.0, StatusCode::OK);
    assert_eq!(w.ended_by("c1").await.as_deref(), Some("setting"));

    // The same by a reload.
    w.event(ban_for("c2", "203.0.113.11")).await;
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

    // An end that cannot be stored refuses the change, and only that change.
    w.event(ban_for("c3", "203.0.113.12")).await;
    match &db {
        Db::Mock(repo) => repo.fail_attack_ends.store(true, SeqCst),
        Db::Postgres(pool) => fail_ends(pool, true).await,
    }
    let file = std::fs::read(dir.path().join("correlation.yaml")).unwrap();
    let (status, answer) = save(&set(false)).await;
    assert!(status.is_server_error(), "{answer}");
    assert_eq!(
        std::fs::read(dir.path().join("correlation.yaml")).unwrap(),
        file
    );
    assert_eq!(
        current().await["config"]["sources"][FNM]["reports_end"],
        true
    );
    write(&[]);
    assert!(reload().await.0.is_server_error());
    assert_eq!(
        current().await["config"]["sources"][FNM]["reports_end"],
        true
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
         CREATE TRIGGER no_end BEFORE UPDATE OF attack_ended_at ON events FOR EACH ROW
             EXECUTE FUNCTION refuse()"
    } else {
        "DROP TRIGGER no_end ON events"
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
            println!("a failed or blocked end");
            reset(&pool).await;
            a_failed_end_never_stops_its_decision(&pool).await;
            println!("a safelist entry during a ban");
            reset(&pool).await;
            an_entry_during_a_ban_ends_its_attack(&pool).await;
            println!("a commit in flight");
            a_commit_in_flight_still_orders_a_ban_and_its_end(&pool).await;
            println!("the lock of an end stays held");
            reset(&pool).await;
            a_blocked_ban_stores_nothing_and_other_sources_never_wait(&pool).await;
        }
    };
}

on_both!(
    every_route_opens_an_attack_once_and_none_without_an_id,
    each_end_survives_its_undo,
    each_end_covers_a_ban_without_an_answer,
    the_stored_answer_decides_the_state,
    an_unknown_attack_alerts_before_its_rule_ends,
    an_expired_or_withdrawing_rule_is_not_live,
    another_pop_neither_ends_counts_nor_alerts,
    a_changed_setting_ends_its_attacks_first,
);

#[tokio::test]
async fn mock_setting_changes_no_rule_answer_or_speaker_call() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    the_setting_changes_no_rule_answer_or_speaker_call(Db::mock(), Db::mock()).await;
}

/// The unban, the withdrawal and the safelist entry commit although the end of
/// the attack fails, or although another session holds the event.
async fn a_failed_end_never_stops_its_decision(pool: &PgPool) {
    let db = Db::Postgres(pool.clone());
    for locked in [false, true] {
        reset(pool).await;
        let w = World::new(&db, |_| {});
        let victims = ["203.0.113.20", "203.0.113.21", "203.0.113.22"];
        for victim in victims {
            w.event(ban_for(victim, victim)).await;
        }
        let mut holder = pool.begin().await.unwrap();
        if locked {
            sqlx::query("SELECT 1 FROM events FOR UPDATE")
                .execute(&mut *holder)
                .await
                .unwrap();
        } else {
            fail_ends(pool, true).await;
        }
        let mut unban = report("end", "unban");
        unban["victim_ip"] = json!(victims[0]);
        let withdrawn = w
            .rules()
            .await
            .into_iter()
            .find(|rule| rule.victim_ip == victims[1])
            .unwrap();
        // The answer of the unban is its own write to its own new row.
        let (status, answer) = w.event(unban).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(answer["status"], "withdrawn", "{answer}");
        let path = format!("/v1/mitigations/{}/withdraw", withdrawn.mitigation_id);
        let (status, answer) = w.call("POST", &path, json!({"reason": "test"})).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let entry = json!({"prefix": victims[2]});
        let (status, answer) = w.call("POST", "/v1/safelist", entry).await;
        assert!(status.is_success(), "{answer}");
        assert!(w.state.repo.is_safelisted(victims[2]).await.unwrap());
        if locked {
            holder.rollback().await.unwrap();
        } else {
            fail_ends(pool, false).await;
        }
        for victim in victims {
            assert_eq!(w.ended_by(victim).await, None, "{victim}, locked: {locked}");
        }
        assert!(
            !w.rules().await.iter().any(|rule| {
                rule.is_active() && victims[..2].contains(&rule.victim_ip.as_str())
            })
        );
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
        let mut early = None;
        tokio::select! {
            // Both commits wait, so also this one can only be at its COMMIT.
            answer = &mut next => early = Some(answer),
            _ = lock_waiter(pool, "SELECT pg_advisory_xact_lock(hashtextextended(%") => {}
            _ = second_commit(pool) => {}
        }
        holder.rollback().await.unwrap();
        let (status, answer) = match early {
            Some(answer) => answer,
            None => next.await,
        };
        assert!(status.is_success(), "{second}: {answer}");
        // This waits for the whole unban.
        let unban = (w.state.repo).find_unban_replay("iad1", FNM, "same");
        assert!(unban.await.unwrap().is_some());
        Db::sql(
            pool,
            "DROP TRIGGER hold_commit ON events; DROP FUNCTION hold_commit()",
        )
        .await;
        let ended = w.ended_by("same").await;
        assert_eq!(ended.as_deref(), Some("unban"), "{first} first");
    }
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

/// While an end of the same ID holds its lock, a ban gives up after five seconds
/// with a retryable answer. A source without the setting takes no lock.
async fn a_blocked_ban_stores_nothing_and_other_sources_never_wait(pool: &PgPool) {
    let db = Db::Postgres(pool.clone());
    let on = World::new(&db, |_| {});
    let off = World::at(&db, on.clock.clone(), |s| s.correlation = correlation(&[]));
    let mut holder = pool.begin().await.unwrap();
    for id in ["on", "off"] {
        let key = serde_json::to_string(&("prefixd:unban", "iad1", FNM, id)).unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(key)
            .execute(&mut *holder)
            .await
            .unwrap();
    }
    let (status, answer) = off.event(ban("off")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let (status, answer) = on.event(ban("on")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(answer["code"], "storage_unavailable", "{answer}");
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE external_event_id = 'on'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(stored, 0);
    holder.rollback().await.unwrap();
    let (status, answer) = on.event(ban("on")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(on.ended_by("on").await, None);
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
    let mut window = UnprotectedWindow::default();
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
    let mut window = UnprotectedWindow::default();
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
    let mut window = UnprotectedWindow::default();
    let pass = w.pass(&mut window);
    tokio::pin!(pass);
    assert!(futures_util::poll!(pass.as_mut()).is_pending());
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
