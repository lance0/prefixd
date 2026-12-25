use super::Fixture;
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use prefixd::{
    bgp::GuardedRule,
    config::OperationMode,
    domain::{
        ActionParams, ActionType, AttackVector, BlackholeRule, DeferredUnban, FlowSpecNlri,
        MatchCriteria, Mitigation, MitigationIntent, MitigationStatus, VpnFlowSpecFamily,
        VpnFlowSpecIdentity, VpnScopeSnapshot, WithdrawalRequest,
    },
    scrubber::{Diversion, DiversionStatus, ProfileSnapshot, ReturnLeg, derive_return},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const EDGE_TARGET: Uuid = Uuid::from_u128(0x11111111111141118111111111111111);
const WEST_TARGET: Uuid = Uuid::from_u128(0x22222222222242228222222222222222);

const LIVE_ABSENT: &str = "source has live mitigations absent from restored live intent";
const SOURCE_PENDING: &str = "source withdrawals are pending";
const SOURCE_DEFERRED: &str = "source unbans are still deferred";
const SOURCE_DIVERSION: &str = "source diversions have not drained";
const RETIRED_LOCAL: &str = "enforced mitigation retired without speaker deletion";
const HISTORY: &str = "mitigation or withdrawal history is inconsistent";
const DIVERSION_ID: &str = "diversion identity differs";
const INVALID_DATA: &str = "invalid rollback data";

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn now() -> Timestamp {
    Timestamp::from_microsecond(Timestamp::now().as_microsecond()).expect("valid timestamp")
}

fn udp(prefix: &str, port: u16) -> MatchCriteria {
    MatchCriteria {
        dst_prefix: prefix.into(),
        protocol: Some(17),
        dst_ports: vec![port],
        ..Default::default()
    }
}

fn mitigation(
    mitigation_id: Uuid,
    criteria: MatchCriteria,
    action_type: ActionType,
    params: ActionParams,
    status: MitigationStatus,
    created_at: Timestamp,
    expires_at: Timestamp,
) -> Mitigation {
    let event = id(0x7000_0000_0000_4000_8000_0000_0000_0001);
    let victim = criteria.dst_prefix.clone();
    let mut row = Mitigation::from_intent_at(
        MitigationIntent {
            event_id: event,
            customer_id: Some("cust_rollback".into()),
            service_id: None,
            pop: "edge".into(),
            match_criteria: criteria,
            action_type,
            action_params: params,
            ttl_seconds: 0,
            unban_hold_seconds: 0,
            reason: "rollback route fixture".into(),
        },
        victim,
        AttackVector::UdpFlood,
        created_at,
    );
    row.mitigation_id = mitigation_id;
    row.status = status;
    row.created_at = created_at;
    row.updated_at = created_at;
    row.expires_at = expires_at;
    row.triggering_event_id = event;
    row.last_event_id = event;
    row.origin_mode = Some(OperationMode::Enforced);
    row
}

pub(super) fn live(
    mitigation_id: Uuid,
    pop: &str,
    prefix: &str,
    at: Timestamp,
    expires_at: Timestamp,
) -> Mitigation {
    let mut row = mitigation(
        mitigation_id,
        udp(prefix, 53),
        ActionType::Discard,
        ActionParams::default(),
        MitigationStatus::Active,
        at - SignedDuration::from_hours(3),
        expires_at,
    );
    row.pop = pop.into();
    row
}

pub(super) async fn insert_source(pool: &PgPool, row: &Mitigation) {
    let match_json = serde_json::to_string(&row.match_criteria).expect("match json");
    let action_json = serde_json::to_string(&row.action_params).expect("action json");
    let status = row.status.as_str();
    let vector = row.vector.as_str();
    let action_type = row.action_type.as_str();
    let origin_mode = row.origin_mode.map(OperationMode::as_str);
    let deferred = row.deferred_by.as_ref();
    let deferred_operation = deferred.map(|value| value.operation_id);
    let deferred_event = deferred.map(|value| value.event_id);
    let deferred_source = deferred.map(|value| value.source.as_str());
    let deferred_actor_type = deferred.map(|value| value.actor_type.as_str());
    let deferred_actor = deferred.map(|value| value.actor.as_str());
    let deferred_reason = deferred.map(|value| value.reason.as_str());
    let deferred_at = deferred.map(|value| value.deferred_at);
    sqlx::query(
        "INSERT INTO public.mitigations (mitigation_id, scope_hash, pop, customer_id,
            service_id, victim_ip, vector, match_json, action_type, action_params_json,
            status, created_at, updated_at, expires_at, withdrawn_at,
            triggering_event_id, last_event_id, escalated_from_id, reason,
            rejection_reason, acknowledged_at, acknowledged_by, signal_group_id,
            origin_mode, unban_hold_until, deferred_unban_operation_id,
            deferred_unban_event_id, deferred_unban_source, deferred_unban_actor_type,
            deferred_unban_actor, deferred_unban_reason, deferred_unban_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,
            $20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32)",
    )
    .bind(row.mitigation_id)
    .bind(row.scope_hash.as_str())
    .bind(row.pop.as_str())
    .bind(row.customer_id.as_deref())
    .bind(row.service_id.as_deref())
    .bind(row.victim_ip.as_str())
    .bind(vector)
    .bind(match_json)
    .bind(action_type)
    .bind(Some(action_json))
    .bind(status)
    .bind(row.created_at.to_sqlx())
    .bind(row.updated_at.to_sqlx())
    .bind(row.expires_at.to_sqlx())
    .bind(row.withdrawn_at.map(ToSqlx::to_sqlx))
    .bind(row.triggering_event_id)
    .bind(row.last_event_id)
    .bind(row.escalated_from_id)
    .bind(row.reason.as_str())
    .bind(row.rejection_reason.as_deref())
    .bind(row.acknowledged_at.map(ToSqlx::to_sqlx))
    .bind(row.acknowledged_by.as_deref())
    .bind(row.signal_group_id)
    .bind(origin_mode)
    .bind(row.unban_hold_requested_until.map(ToSqlx::to_sqlx))
    .bind(deferred_operation)
    .bind(deferred_event)
    .bind(deferred_source)
    .bind(deferred_actor_type)
    .bind(deferred_actor)
    .bind(deferred_reason)
    .bind(deferred_at.map(ToSqlx::to_sqlx))
    .execute(pool)
    .await
    .expect("insert source mitigation");
}

pub(super) async fn insert_target(pool: &PgPool, row: &Mitigation) {
    let match_json = serde_json::to_string(&row.match_criteria).expect("match json");
    let action_json = serde_json::to_string(&row.action_params).expect("action json");
    let status = row.status.as_str();
    let vector = row.vector.as_str();
    let origin_mode = row.origin_mode.map(OperationMode::as_str);
    sqlx::query(
        "INSERT INTO public.mitigations (mitigation_id, scope_hash, pop, customer_id,
            service_id, victim_ip, vector, match_json, action_type, action_params_json,
            status, created_at, updated_at, expires_at, withdrawn_at,
            triggering_event_id, last_event_id, escalated_from_id, reason,
            rejection_reason, acknowledged_at, acknowledged_by, signal_group_id,
            origin_mode)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,
            $20,$21,$22,$23,$24)",
    )
    .bind(row.mitigation_id)
    .bind(row.scope_hash.as_str())
    .bind(row.pop.as_str())
    .bind(row.customer_id.as_deref())
    .bind(row.service_id.as_deref())
    .bind(row.victim_ip.as_str())
    .bind(vector)
    .bind(match_json)
    .bind(row.action_type.as_str())
    .bind(Some(action_json))
    .bind(status)
    .bind(row.created_at.to_sqlx())
    .bind(row.updated_at.to_sqlx())
    .bind(row.expires_at.to_sqlx())
    .bind(row.withdrawn_at.map(ToSqlx::to_sqlx))
    .bind(row.triggering_event_id)
    .bind(row.last_event_id)
    .bind(row.escalated_from_id)
    .bind(row.reason.as_str())
    .bind(row.rejection_reason.as_deref())
    .bind(row.acknowledged_at.map(ToSqlx::to_sqlx))
    .bind(row.acknowledged_by.as_deref())
    .bind(row.signal_group_id)
    .bind(origin_mode)
    .execute(pool)
    .await
    .expect("insert target mitigation");
}

fn withdrawal(
    row: &Mitigation,
    target: Uuid,
    expired: bool,
    speaker_delete_required: bool,
) -> WithdrawalRequest {
    let mut request = WithdrawalRequest::new(
        row,
        expired,
        "operator",
        "admin",
        "rollback route fixture".into(),
        speaker_delete_required,
    )
    .expect("withdrawal route");
    request.target_id = Some(target);
    request.requested_at = row.updated_at;
    request
}

pub(super) async fn insert_withdrawal(pool: &PgPool, request: &WithdrawalRequest) {
    let detector_source = request.detector_source.as_deref();
    sqlx::query(
        "INSERT INTO public.withdrawal_requests (operation_id, mitigation_id, pop,
            target_id, mitigation_updated_at, rule_kind, nlri_hash, rule_json,
            terminal_status, speaker_delete_required, actor_type, actor, reason,
            detector_source, requested_at, completed_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
    )
    .bind(request.operation_id)
    .bind(request.mitigation_id)
    .bind(request.pop.as_str())
    .bind(request.target_id)
    .bind(request.mitigation_updated_at.to_sqlx())
    .bind(request.rule_kind.as_str())
    .bind(request.nlri_hash.as_str())
    .bind(request.rule_json.as_str())
    .bind(request.terminal_status.as_str())
    .bind(request.speaker_delete_required)
    .bind(request.actor_type.as_str())
    .bind(request.actor.as_str())
    .bind(request.reason.as_str())
    .bind(detector_source)
    .bind(request.requested_at.to_sqlx())
    .bind(request.completed_at.map(ToSqlx::to_sqlx))
    .execute(pool)
    .await
    .expect("insert withdrawal request");
}

async fn insert_event(pool: &PgPool, event_id: Uuid, source: &str, at: Timestamp) {
    sqlx::query(
        "INSERT INTO public.events (event_id, source, event_timestamp, ingested_at,
            victim_ip, vector, external_event_id)
         VALUES ($1,$2,$3,$4,'203.0.113.1','udp_flood',$1::uuid::text)",
    )
    .bind(event_id)
    .bind(source)
    .bind(at.to_sqlx())
    .bind(at.to_sqlx())
    .execute(pool)
    .await
    .expect("insert event");
}

pub(super) fn diversion(
    diversion_id: Uuid,
    pop: &str,
    admission: i64,
    status: DiversionStatus,
    at: Timestamp,
    host: u8,
) -> Diversion {
    let mut diversion = Diversion {
        id: diversion_id,
        controller_incarnation: id(0x8000_0000_0000_4000_8000_0000_0000_0001),
        controller_epoch: 7,
        pop: pop.into(),
        customer_id: "cust_rollback".into(),
        profile: ProfileSnapshot {
            id: "profile-a".into(),
            revision: "rev-1".into(),
            scope: "global".into(),
            router_peers: vec!["192.0.2.2".into()],
            policy_binding: "policy-a".into(),
            qualification_receipt: "receipt-a".into(),
            destinations: vec!["203.0.113.0/24".into()],
            redirect_route_target: None,
            return_leg: None,
        },
        rule: GuardedRule {
            nlri: FlowSpecNlri {
                dst_prefix: format!("203.0.113.{host}/32"),
                protocol: Some(6),
                dst_ports: vec![443],
                ..Default::default()
            },
            route_targets: vec![],
            target: Some("192.0.2.99".parse().expect("target")),
            redirect_route_target: None,
            owner: "prefixd.scrubber.rollback".into(),
            revision: admission as u64,
            export_community: None,
        },
        created_at: at - SignedDuration::from_mins(10),
        expires_at: at + SignedDuration::from_mins(20),
        actor: "admin".into(),
        reason: "rollback diversion fixture".into(),
        dry_run: status == DiversionStatus::Simulated,
        status,
        withdrawal_reason: None,
        withdrawal_actor: None,
        windows: vec![],
        generation: None,
        last_error: None,
        export_observation: None,
        return_rule: None,
        return_export_observation: None,
    };
    if status == DiversionStatus::Withdrawn {
        diversion.withdrawal_reason = Some("operator withdrew".into());
        diversion.withdrawal_actor = Some("admin".into());
    }
    diversion
}

pub(super) async fn insert_diversion(pool: &PgPool, diversion: &Diversion, admission: i64) {
    let victim = diversion.victim();
    let status = diversion.status.as_str();
    let snapshot = serde_json::to_string(diversion).expect("diversion json");
    sqlx::query(
        "INSERT INTO public.scrubber_diversions (id, pop, victim, customer_id,
            profile_id, profile_revision, admission_revision, status, created_at,
            snapshot_json)
         VALUES ($1,$2,$3::inet,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(diversion.id)
    .bind(diversion.pop.as_str())
    .bind(victim)
    .bind(diversion.customer_id.as_str())
    .bind(diversion.profile.id.as_str())
    .bind(diversion.profile.revision.as_str())
    .bind(admission)
    .bind(status)
    .bind(diversion.created_at.to_sqlx())
    .bind(snapshot)
    .execute(pool)
    .await
    .expect("insert diversion");
}

fn assert_counts(
    value: &Value,
    forced: i64,
    shortened: i64,
    unchanged: i64,
    pending: i64,
    absent_on_restore: i64,
) {
    for (key, expected) in [
        ("forced", forced),
        ("shortened", shortened),
        ("unchanged", unchanged),
        ("pending", pending),
        ("absent_on_restore", absent_on_restore),
    ] {
        assert_eq!(value["counts"][key], expected, "{key}: {value}");
        let total: i64 = value["per_pop"]
            .as_object()
            .unwrap()
            .values()
            .map(|pop| pop[key].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(total, expected, "per-POP {key}");
    }
}

fn assert_clear(value: &Value) {
    assert_eq!(value["blockers"], json!([]), "blockers");
    assert!(warning_pairs(value).is_empty(), "unexpected warnings");
}

fn warning_pairs(value: &Value) -> Vec<(String, Uuid)> {
    let mut pairs: Vec<(String, Uuid)> = value["may_be_withdrawn_early"]
        .as_array()
        .expect("may_be_withdrawn_early array")
        .iter()
        .map(|item| {
            (
                item["pop"].as_str().expect("warning pop").to_string(),
                Uuid::parse_str(item["id"].as_str().expect("warning id")).expect("warning id uuid"),
            )
        })
        .collect();
    pairs.sort();
    pairs
}

fn blockers_matching<'a>(value: &'a Value, message: &str) -> Vec<&'a Value> {
    value["blockers"]
        .as_array()
        .expect("blockers array")
        .iter()
        .filter(|item| {
            item["message"].as_str().is_some_and(|text| {
                text == message
                    || text.strip_prefix(message).is_some_and(|rest| {
                        rest.chars()
                            .next()
                            .is_some_and(|c| !c.is_ascii_alphabetic())
                    })
            })
        })
        .collect()
}

async fn blocked(f: &Fixture, message: &str) -> Value {
    f.blocked(message).await
}

async fn blocked_changed(f: &Fixture, message: &str, source: &Mitigation, target: &Mitigation) {
    f.reset().await;
    insert_source(&f.s, source).await;
    insert_target(&f.t, target).await;
    let _ = blocked_for(f, message, source.mitigation_id).await;
}

async fn seed_retired(
    f: &Fixture,
    mitigation_id: Uuid,
    prefix: &str,
    status: MitigationStatus,
    at: Timestamp,
    future: Timestamp,
    delete_required: bool,
) -> WithdrawalRequest {
    let completed = at - SignedDuration::from_mins(15);
    let mut target = live(mitigation_id, "edge", prefix, at, future);
    target.updated_at = at - SignedDuration::from_mins(60);
    let mut source = target.clone();
    source.status = status;
    source.withdrawn_at = (status == MitigationStatus::Withdrawn).then_some(completed);
    source.updated_at = completed;
    let mut request = withdrawal(
        &target,
        EDGE_TARGET,
        status == MitigationStatus::Expired,
        delete_required,
    );
    request.mitigation_updated_at = target.updated_at;
    request.completed_at = Some(completed);
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;
    insert_withdrawal(&f.s, &request).await;
    request
}

async fn blocked_for(f: &Fixture, message: &str, expected_id: Uuid) -> Value {
    let value = f.blocked(message).await;
    let matches = blockers_matching(&value, message);
    assert!(!matches.is_empty(), "missing blocker {message}: {value}");
    let expected = expected_id.to_string();
    assert!(
        matches
            .iter()
            .any(|item| item["id"].as_str() == Some(expected.as_str())),
        "blocker {message} should name {expected}: {matches:?}"
    );
    value
}

async fn baseline(f: &Fixture) {
    f.reset().await;
    let value = f.preview(0).await;
    assert_counts(&value, 0, 0, 0, 0, 0);
    assert_clear(&value);
}

async fn direction_and_membership(f: &Fixture) {
    let now = now();
    let future = now + SignedDuration::from_mins(30);

    f.reset().await;
    let source_only = id(101);
    insert_source(
        &f.s,
        &live(source_only, "edge", "203.0.113.10/32", now, future),
    )
    .await;
    let value = blocked_for(f, LIVE_ABSENT, source_only).await;
    assert!(!blockers_matching(&value, LIVE_ABSENT).is_empty());

    f.reset().await;
    let target_only = id(102);
    insert_target(
        &f.t,
        &live(target_only, "edge", "203.0.113.11/32", now, future),
    )
    .await;
    let _ = blocked_for(f, HISTORY, target_only).await;

    f.reset().await;
    let mut source_live = live(id(103), "edge", "203.0.113.12/32", now, future);
    source_live.expires_at = now + SignedDuration::from_mins(20);
    let mut target_terminal = source_live.clone();
    target_terminal.status = MitigationStatus::Expired;
    target_terminal.expires_at = now - SignedDuration::from_mins(5);
    insert_source(&f.s, &source_live).await;
    insert_target(&f.t, &target_terminal).await;
    let _ = blocked_for(f, LIVE_ABSENT, id(103)).await;
    f.reset().await;
    let mut changed = source_live.clone();
    changed.status = MitigationStatus::Escalated;
    insert_source(&f.s, &changed).await;
    insert_target(&f.t, &source_live).await;
    blocked_for(f, HISTORY, id(103)).await;
}

async fn terminal_and_absent(f: &Fixture) {
    let now = now();
    let at = now - SignedDuration::from_mins(30);
    f.reset().await;

    let mut withdrawn = live(id(201), "edge", "203.0.113.21/32", now, at);
    withdrawn.status = MitigationStatus::Withdrawn;
    withdrawn.withdrawn_at = Some(at);
    withdrawn.updated_at = at;
    let mut withdrawn_request = withdrawal(&withdrawn, EDGE_TARGET, false, true);
    withdrawn_request.completed_at = Some(at);

    let mut expired = live(id(202), "edge", "203.0.113.22/32", now, at);
    expired.status = MitigationStatus::Expired;
    expired.updated_at = at;
    let mut expired_request = withdrawal(&expired, EDGE_TARGET, true, true);
    expired_request.completed_at = Some(at);

    let mut rejected = live(id(203), "edge", "203.0.113.23/32", now, at);
    rejected.status = MitigationStatus::Rejected;

    insert_source(&f.s, &withdrawn).await;
    insert_source(&f.s, &expired).await;
    insert_source(&f.s, &rejected).await;
    insert_withdrawal(&f.s, &withdrawn_request).await;
    insert_withdrawal(&f.s, &expired_request).await;

    let mut matched_s = live(id(204), "edge", "203.0.113.24/32", now, at);
    matched_s.status = MitigationStatus::Withdrawn;
    matched_s.withdrawn_at = Some(at);
    matched_s.updated_at = at;
    let mut matched_request = withdrawal(&matched_s, EDGE_TARGET, false, true);
    matched_request.completed_at = Some(at);
    insert_source(&f.s, &matched_s).await;
    insert_withdrawal(&f.s, &matched_request).await;
    insert_target(&f.t, &matched_s).await;
    insert_withdrawal(&f.t, &matched_request).await;

    let value = f.preview(0).await;
    assert_counts(&value, 0, 0, 0, 0, 3);
    assert_clear(&value);
    assert_eq!(value["counts"]["withdrawals_absent_on_restore"], 2);
    sqlx::query("DELETE FROM public.withdrawal_requests WHERE operation_id=$1")
        .bind(matched_request.operation_id)
        .execute(&f.t)
        .await
        .unwrap();
    let report = blocked_for(f, HISTORY, matched_s.mitigation_id).await;
    assert_eq!(report["counts"]["withdrawals_absent_on_restore"], 2);
}

pub(super) async fn live_admission(f: &Fixture) {
    let at = now();
    let row = live(
        id(207),
        "edge",
        "203.0.113.27/32",
        at,
        at + SignedDuration::from_hours(1),
    );
    insert_target(&f.t, &row).await;
    insert_source(&f.s, &row).await;
    sqlx::query(
        "INSERT INTO public.signal_groups (group_id, victim_ip, vector, window_expires_at)
        VALUES ($1, '203.0.113.27', 'udp_flood', $2)",
    )
    .bind(id(208))
    .bind(at.to_sqlx())
    .execute(&f.s)
    .await
    .unwrap();
    assert_clear(&f.preview(0).await);
    for change in [
        "UPDATE public.mitigations SET customer_id='other'",
        "UPDATE public.mitigations SET service_id='other'",
        "UPDATE public.mitigations SET schema_version=schema_version+1",
        "UPDATE public.mitigations SET triggering_event_id=gen_random_uuid()",
        "UPDATE public.mitigations SET escalated_from_id=gen_random_uuid()",
        "UPDATE public.mitigations SET signal_group_id=(SELECT group_id FROM public.signal_groups)",
        "UPDATE public.mitigations SET rejection_reason='other'",
        "UPDATE public.mitigations SET withdrawn_at=created_at",
        "UPDATE public.mitigations SET reason='other'",
    ] {
        sqlx::query(change).execute(&f.s).await.unwrap();
        blocked_for(f, HISTORY, row.mitigation_id).await;
        sqlx::query("DELETE FROM public.mitigations")
            .execute(&f.s)
            .await
            .unwrap();
        insert_source(&f.s, &row).await;
    }
    sqlx::query("UPDATE public.mitigations SET reason=NULL")
        .execute(&f.t)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE public.mitigations SET reason='', updated_at=updated_at+interval '1 minute',
        expires_at=expires_at+interval '1 hour', last_event_id=gen_random_uuid()",
    )
    .execute(&f.s)
    .await
    .unwrap();
    let report = f.preview(0).await;
    assert_eq!(warning_pairs(&report), [("edge".into(), row.mitigation_id)]);
}

pub(super) async fn acknowledgments(f: &Fixture) {
    let at = now();
    let actor = "CANARY-acknowledger";
    for status in [
        MitigationStatus::Withdrawn,
        MitigationStatus::Expired,
        MitigationStatus::Active,
    ] {
        f.reset().await;
        let mut row = live(
            id(205),
            "edge",
            "203.0.113.25/32",
            at,
            at + SignedDuration::from_hours(1),
        );
        row.status = status;
        if !status.is_active() {
            row.updated_at = at - SignedDuration::from_mins(1);
            row.withdrawn_at = Some(row.updated_at);
        }
        insert_target(&f.t, &row).await;
        insert_source(&f.s, &row).await;

        sqlx::query("UPDATE public.mitigations SET acknowledged_by=$1")
            .bind(actor)
            .execute(&f.s)
            .await
            .unwrap();
        blocked_for(f, HISTORY, row.mitigation_id).await;

        for (db, lost) in [(&f.s, 1), (&f.t, 0)] {
            sqlx::query("UPDATE public.mitigations SET acknowledged_at=$1, acknowledged_by=$2")
                .bind(at.to_sqlx())
                .bind(actor)
                .execute(db)
                .await
                .unwrap();
            let report = f.preview(0).await;
            assert_eq!(report["counts"]["acknowledgments_lost"], lost, "{status}");
            assert!(!report.to_string().contains(actor));
            let (code, table, errors) = f.preview_table().await;
            assert_eq!(code, 0);
            let expected = lost.to_string();
            assert!(table.lines().any(|line| {
                line.split_whitespace()
                    .eq(["acknowledgments_lost", expected.as_str()])
            }));
            assert!(!table.contains(actor) && !errors.contains(actor));
        }

        for (time, by) in [
            (Some(at), Some("changed")),
            (Some(at + SignedDuration::from_micros(1)), Some(actor)),
            (None, None),
        ] {
            sqlx::query("UPDATE public.mitigations SET acknowledged_at=$1, acknowledged_by=$2")
                .bind(time.map(ToSqlx::to_sqlx))
                .bind(by)
                .execute(&f.s)
                .await
                .unwrap();
            let report = blocked_for(f, HISTORY, row.mitigation_id).await;
            assert!(!report.to_string().contains(actor));
        }
    }

    f.reset().await;
    let mut row = live(id(206), "edge", "203.0.113.26/32", at, at);
    row.status = MitigationStatus::Expired;
    row.acknowledged_at = Some(at);
    row.acknowledged_by = Some(actor.into());
    insert_source(&f.s, &row).await;
    assert_eq!(f.preview(0).await["counts"]["acknowledgments_lost"], 1);

    f.reset().await;
    row.status = MitigationStatus::Rejected;
    insert_source(&f.s, &row).await;
    row.acknowledged_at = None;
    row.acknowledged_by = None;
    insert_target(&f.t, &row).await;
    blocked_for(f, HISTORY, row.mitigation_id).await;
}

pub(super) async fn finished_history(f: &Fixture) {
    let at = now();
    let future = at + SignedDuration::from_hours(1);
    // Retired POP with no target, moved POP with its original target,
    // and old rule encodings no longer accepted for new actions.
    for (n, pop, target, legacy) in [
        (210, "retired", None, false),
        (211, "edge", Some(WEST_TARGET), false),
        (212, "edge", Some(EDGE_TARGET), true),
        (213, "edge", None, false),
        (214, "edge", Some(EDGE_TARGET), false),
    ] {
        f.reset().await;
        let mut row = live(id(n), pop, "203.0.113.23/32", at, future);
        let mut w = withdrawal(&row, EDGE_TARGET, false, true);
        w.target_id = target;
        w.completed_at = Some(at);
        row.status = MitigationStatus::Withdrawn;
        row.withdrawn_at = Some(at);
        if n == 214 {
            w.rule_json = "legacy rule".into();
        }
        for pool in [&f.s, &f.t] {
            insert_target(pool, &row).await;
            insert_withdrawal(pool, &w).await;
            if legacy {
                sqlx::query("UPDATE public.mitigations SET match_json='legacy match'")
                    .execute(pool)
                    .await
                    .unwrap();
            }
        }
        assert_clear(&f.preview(0).await);

        sqlx::query("UPDATE public.mitigations SET reason='changed'")
            .execute(&f.t)
            .await
            .unwrap();
        blocked_for(f, HISTORY, id(n)).await;
        sqlx::query("UPDATE public.mitigations SET reason=$1")
            .bind(&row.reason)
            .execute(&f.t)
            .await
            .unwrap();
        sqlx::query("UPDATE public.withdrawal_requests SET reason='changed'")
            .execute(&f.s)
            .await
            .unwrap();
        blocked_for(f, HISTORY, id(n)).await;

        sqlx::query("DELETE FROM public.withdrawal_requests")
            .execute(&f.t)
            .await
            .unwrap();
        sqlx::query("DELETE FROM public.mitigations")
            .execute(&f.t)
            .await
            .unwrap();
        let report = f.preview(0).await;
        assert_counts(&report, 0, 0, 0, 0, 1);
        assert_eq!(report["counts"]["withdrawals_absent_on_restore"], 1);

        // The same source completion now retires restored live intent.
        if legacy {
            sqlx::query("UPDATE public.mitigations SET status='active'")
                .execute(&f.s)
                .await
                .unwrap();
            sqlx::query("DELETE FROM public.withdrawal_requests")
                .execute(&f.s)
                .await
                .unwrap();
        }
        row.status = MitigationStatus::Active;
        row.withdrawn_at = None;
        insert_target(&f.t, &row).await;
        if legacy {
            sqlx::query("UPDATE public.mitigations SET match_json='legacy match'")
                .execute(&f.t)
                .await
                .unwrap();
        }
        f.blocked(INVALID_DATA).await;
    }

    f.reset().await;
    let d = diversion(id(215), "edge", 42, DiversionStatus::Withdrawn, at, 42);
    for pool in [&f.s, &f.t] {
        insert_diversion(pool, &d, 42).await;
        sqlx::query("UPDATE public.scrubber_diversions SET snapshot_json='legacy snapshot'")
            .execute(pool)
            .await
            .unwrap();
    }
    assert_clear(&f.preview(0).await);
    sqlx::query("UPDATE public.scrubber_diversions SET profile_revision='changed'")
        .execute(&f.t)
        .await
        .unwrap();
    blocked_for(f, DIVERSION_ID, d.id).await;
    sqlx::query("UPDATE public.scrubber_diversions SET status='active', profile_revision=$1")
        .bind(&d.profile.revision)
        .execute(&f.t)
        .await
        .unwrap();
    blocked_for(f, INVALID_DATA, d.id).await;
    sqlx::query("DELETE FROM public.scrubber_diversions")
        .execute(&f.t)
        .await
        .unwrap();
    assert_eq!(
        f.preview(0).await["counts"]["diversions_absent_on_restore"],
        1
    );

    // A pending request is never finished history even on a terminal row.
    f.reset().await;
    let mut row = live(id(216), "edge", "203.0.113.24/32", at, future);
    let mut pending = withdrawal(&row, EDGE_TARGET, false, true);
    pending.target_id = None;
    row.status = MitigationStatus::Expired;
    for pool in [&f.s, &f.t] {
        insert_target(pool, &row).await;
        insert_withdrawal(pool, &pending).await;
    }
    let report = blocked_for(f, INVALID_DATA, pending.operation_id).await;
    assert!(!blockers_matching(&report, SOURCE_PENDING).is_empty());
}

async fn positive_partition(f: &Fixture) {
    let now = now();
    let future = now + SignedDuration::from_mins(30);
    let created = now - SignedDuration::from_hours(3);
    f.reset().await;

    // S withdrew after the backup: completed source withdrawal matches the route.
    seed_retired(
        f,
        id(301),
        "203.0.113.31/32",
        MitigationStatus::Withdrawn,
        now,
        future,
        true,
    )
    .await;

    // S expired the rule after the backup.
    seed_retired(
        f,
        id(302),
        "203.0.113.32/32",
        MitigationStatus::Expired,
        now,
        future,
        true,
    )
    .await;

    // S live expiry is already past: forced, not treated as a survivor.
    let source_past_id = id(303);
    let mut source = live(source_past_id, "edge", "203.0.113.33/32", now, future);
    source.expires_at = now - SignedDuration::from_mins(5);
    let target = live(source_past_id, "edge", "203.0.113.33/32", now, future);
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;

    // T is already due while S is still live: also forced.
    let target_due_id = id(304);
    let mut target = live(target_due_id, "edge", "203.0.113.34/32", now, future);
    target.expires_at = now - SignedDuration::from_mins(5);
    let source = live(target_due_id, "edge", "203.0.113.34/32", now, future);
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;

    // S shortened the deadline after the backup.
    let shortened_id = id(305);
    let mut source = live(shortened_id, "edge", "203.0.113.35/32", now, future);
    source.expires_at = now + SignedDuration::from_mins(10);
    let mut target = source.clone();
    target.expires_at = future;
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;

    // T expires before S: unchanged.
    let unchanged_id = id(306);
    let mut source = live(unchanged_id, "edge", "203.0.113.36/32", now, future);
    source.expires_at = now + SignedDuration::from_mins(40);
    let mut target = source.clone();
    target.expires_at = now + SignedDuration::from_mins(20);
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;

    // Legacy escalated rows are live.
    let escalated_id = id(307);
    let mut source = live(escalated_id, "edge", "203.0.113.37/32", now, future);
    source.status = MitigationStatus::Escalated;
    source.expires_at = now + SignedDuration::from_mins(50);
    let mut target = source.clone();
    target.expires_at = now + SignedDuration::from_mins(40);
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;

    // Same victim, distinct rule: both are classified independently.
    let victim = "203.0.113.38/32";
    seed_retired(
        f,
        id(308),
        victim,
        MitigationStatus::Withdrawn,
        now,
        future,
        true,
    )
    .await;
    let second = mitigation(
        id(309),
        udp(victim, 54),
        ActionType::Discard,
        ActionParams::default(),
        MitigationStatus::Active,
        created,
        now + SignedDuration::from_mins(10),
    );
    let mut second_target = second.clone();
    second_target.expires_at = future;
    insert_source(&f.s, &second).await;
    insert_target(&f.t, &second_target).await;

    // Other POP survivor.
    let west_id = id(310);
    let source = live(
        west_id,
        "west",
        "203.0.113.39/32",
        now,
        now + SignedDuration::from_mins(10),
    );
    let mut target = source.clone();
    target.expires_at = future;
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;

    // S extended after the backup; T's earlier stored deadline still wins.
    let extended_id = id(311);
    let mut source = live(extended_id, "edge", "203.0.113.40/32", now, future);
    source.updated_at = now - SignedDuration::from_mins(10);
    source.expires_at = now + SignedDuration::from_hours(1);
    let mut target = source.clone();
    target.updated_at = created;
    target.expires_at = future;
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;

    let value = f.preview(0).await;
    assert_counts(&value, 5, 3, 3, 0, 0);
    assert_clear(&value);
}

async fn positive_shapes(f: &Fixture) {
    let now = now();
    let future = now + SignedDuration::from_mins(30);
    let created = now - SignedDuration::from_hours(3);
    f.reset().await;

    // VPN rule with frozen RD and route target.
    let scope = VpnScopeSnapshot::new(
        "vpn-a",
        VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, "64500:1").expect("rd"),
        &["64500:100".to_string()],
    )
    .expect("scope");
    let criteria = MatchCriteria {
        scope: Some(scope),
        dst_prefix: "203.0.113.60/32".into(),
        protocol: Some(17),
        dst_ports: vec![53],
        ..Default::default()
    };
    let vpn = mitigation(
        id(401),
        criteria,
        ActionType::Mark,
        ActionParams {
            dscp: Some(24),
            ..Default::default()
        },
        MitigationStatus::Active,
        created,
        now + SignedDuration::from_mins(10),
    );
    let mut vpn_target = vpn.clone();
    vpn_target.expires_at = future;
    insert_source(&f.s, &vpn).await;
    insert_target(&f.t, &vpn_target).await;

    // Blackhole rule with its frozen route.
    let prefix = "203.0.113.61/32";
    let blackhole_criteria = MatchCriteria {
        dst_prefix: prefix.into(),
        ..Default::default()
    };
    let blackhole = mitigation(
        id(402),
        blackhole_criteria,
        ActionType::Blackhole,
        ActionParams {
            blackhole: Some(BlackholeRule {
                prefix: prefix.parse().expect("prefix"),
                next_hop: "192.0.2.1".parse().expect("next hop"),
                communities: vec![(65_535u32 << 16) | 666],
                large_communities: vec![],
                owner: String::new(),
            }),
            ..Default::default()
        },
        MitigationStatus::Active,
        created,
        now + SignedDuration::from_mins(40),
    );
    let mut blackhole_target = blackhole.clone();
    blackhole_target.expires_at = now + SignedDuration::from_mins(20);
    insert_source(&f.s, &blackhole).await;
    insert_target(&f.t, &blackhole_target).await;

    // T pending withdrawal completed identically on S; old expiry takes precedence.
    let mut pending_request = seed_retired(
        f,
        id(403),
        "203.0.113.62/32",
        MitigationStatus::Withdrawn,
        now,
        future,
        true,
    )
    .await;
    pending_request.completed_at = None;
    insert_withdrawal(&f.t, &pending_request).await;

    // A dry-run enforced target may be locally retired without speaker deletion.
    let dry_id = id(404);
    let _ = seed_retired(
        f,
        dry_id,
        "203.0.113.63/32",
        MitigationStatus::Withdrawn,
        now,
        future,
        false,
    )
    .await;
    for pool in [&f.s, &f.t] {
        sqlx::query(
            "UPDATE public.mitigations SET origin_mode = 'dry-run' WHERE mitigation_id = $1",
        )
        .bind(dry_id)
        .execute(pool)
        .await
        .expect("mark dry-run origin");
    }

    let value = f.preview(0).await;
    assert_counts(&value, 2, 1, 1, 1, 0);
    assert_clear(&value);
}

async fn deferral_shapes(f: &Fixture) {
    let now = now();
    let future = now + SignedDuration::from_mins(30);

    f.reset().await;
    let live_deferred_id = id(501);
    let mut source = live(live_deferred_id, "edge", "203.0.113.51/32", now, future);
    source.expires_at = now + SignedDuration::from_mins(10);
    source.unban_hold_requested_until = Some(now + SignedDuration::from_mins(10));
    source.deferred_by = Some(DeferredUnban {
        operation_id: id(551),
        event_id: id(552),
        source: "alertmanager".into(),
        actor_type: "detector".into(),
        actor: "alertmanager".into(),
        reason: "resolve inside hold".into(),
        deferred_at: now - SignedDuration::from_mins(5),
    });
    let mut target = source.clone();
    target.expires_at = future;
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;
    let _ = blocked_for(f, SOURCE_DEFERRED, live_deferred_id).await;

    f.reset().await;
    // Terminal deferral columns are retained history, not a live deferral.
    let terminal_id = id(502);
    let at = now - SignedDuration::from_mins(20);
    let mut terminal = live(terminal_id, "edge", "203.0.113.52/32", now, at);
    terminal.status = MitigationStatus::Withdrawn;
    terminal.withdrawn_at = Some(at);
    terminal.updated_at = at;
    terminal.unban_hold_requested_until = Some(at);
    terminal.deferred_by = Some(DeferredUnban {
        operation_id: id(561),
        event_id: id(562),
        source: "alertmanager".into(),
        actor_type: "detector".into(),
        actor: "alertmanager".into(),
        reason: "completed before backup".into(),
        deferred_at: now - SignedDuration::from_mins(40),
    });
    let mut request = withdrawal(&terminal, EDGE_TARGET, false, true);
    request.operation_id = id(561);
    request.mitigation_updated_at = terminal.updated_at;
    request.completed_at = Some(at);
    insert_source(&f.s, &terminal).await;
    insert_withdrawal(&f.s, &request).await;

    // Hold deadline alone with no deferral, plus a cleared shortened TTL.
    let hold_only_id = id(503);
    let mut source = live(hold_only_id, "edge", "203.0.113.53/32", now, future);
    source.unban_hold_requested_until = Some(now + SignedDuration::from_mins(10));
    source.expires_at = now + SignedDuration::from_mins(10);
    let mut target = source.clone();
    target.expires_at = future;
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;

    let value = f.preview(0).await;
    assert_counts(&value, 0, 1, 0, 0, 1);
    assert_clear(&value);
}

async fn retired_enforced(f: &Fixture) {
    let now = now();
    let future = now + SignedDuration::from_mins(30);
    f.reset().await;
    let retired_id = id(601);
    let _ = seed_retired(
        f,
        retired_id,
        "203.0.113.65/32",
        MitigationStatus::Withdrawn,
        now,
        future,
        false,
    )
    .await;
    let _ = blocked_for(f, RETIRED_LOCAL, retired_id).await;
}

async fn source_pending(f: &Fixture) {
    let now = now();
    let future = now + SignedDuration::from_mins(30);
    f.reset().await;
    let pending_id = id(701);
    let mut row = live(pending_id, "edge", "203.0.113.71/32", now, future);
    row.updated_at = now - SignedDuration::from_mins(60);
    let mut request = withdrawal(&row, EDGE_TARGET, false, true);
    request.completed_at = None;
    insert_source(&f.s, &row).await;
    insert_target(&f.t, &row).await;
    insert_withdrawal(&f.s, &request).await;
    let _ = blocked_for(f, SOURCE_PENDING, request.operation_id).await;
}

async fn pending_target_shapes(f: &Fixture) {
    let now = now();
    let future = now + SignedDuration::from_mins(30);

    // T pending operation has no completed source operation.
    f.reset().await;
    let pending_id = id(802);
    let mut target = live(pending_id, "edge", "203.0.113.82/32", now, future);
    target.updated_at = now - SignedDuration::from_mins(60);
    let mut target_request = withdrawal(&target, EDGE_TARGET, false, true);
    target_request.completed_at = None;
    insert_source(&f.s, &target).await;
    insert_target(&f.t, &target).await;
    insert_withdrawal(&f.t, &target_request).await;
    let _ = blocked_for(f, HISTORY, pending_id).await;

    // T pending operation differs from S on an immutable field.
    f.reset().await;
    let pending_id = id(803);
    let mut request = seed_retired(
        f,
        pending_id,
        "203.0.113.83/32",
        MitigationStatus::Withdrawn,
        now,
        future,
        true,
    )
    .await;
    request.completed_at = None;
    request.actor = "different-admin".into();
    insert_withdrawal(&f.t, &request).await;
    let _ = blocked_for(f, HISTORY, pending_id).await;

    // T's mitigation revision no longer matches the pending request.
    f.reset().await;
    let pending_id = id(801);
    let mut request = seed_retired(
        f,
        pending_id,
        "203.0.113.81/32",
        MitigationStatus::Withdrawn,
        now,
        future,
        true,
    )
    .await;
    request.completed_at = None;
    insert_withdrawal(&f.t, &request).await;
    sqlx::query("UPDATE public.mitigations SET updated_at = $2 WHERE mitigation_id = $1")
        .bind(pending_id)
        .bind((now - SignedDuration::from_mins(5)).to_sqlx())
        .execute(&f.t)
        .await
        .expect("move target revision");
    let _ = blocked_for(f, HISTORY, pending_id).await;

    // T pending mismatch on POP and speaker target identity.
    f.reset().await;
    let pending_id = id(801);
    let mut request = seed_retired(
        f,
        pending_id,
        "203.0.113.81/32",
        MitigationStatus::Withdrawn,
        now,
        future,
        true,
    )
    .await;
    request.completed_at = None;
    request.pop = "west".into();
    request.target_id = Some(WEST_TARGET);
    insert_withdrawal(&f.t, &request).await;
    let _ = blocked_for(f, HISTORY, pending_id).await;
}

pub(super) async fn diversion_snapshots(f: &Fixture) {
    let at = now();
    let mut paired = diversion(id(920), "edge", 20, DiversionStatus::Active, at, 97);
    paired.profile.return_leg = Some(ReturnLeg {
        router_peers: vec!["192.0.2.3".into()],
        policy_binding: "return".into(),
        export_community: "64500:100".into(),
        tcp_flags: None,
    });
    paired.return_rule = derive_return(&paired.rule, paired.profile.return_leg.as_ref()).unwrap();
    let mut vpn = diversion(id(921), "edge", 21, DiversionStatus::Active, at, 98);
    vpn.rule.nlri.scope =
        Some(VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, "64500:1").unwrap());
    vpn.rule.route_targets = vec!["64500:100".into()];
    vpn.rule.target = None;
    vpn.rule.redirect_route_target = Some("64500:200".into());
    vpn.profile.scope = "vpn-a".into();
    vpn.profile.redirect_route_target = vpn.rule.redirect_route_target.clone();

    for old in [paired, vpn] {
        f.reset().await;
        let revision = old.rule.revision as i64;
        let mut drained = old.clone();
        drained.status = DiversionStatus::Withdrawn;
        insert_diversion(&f.t, &old, revision).await;
        insert_diversion(&f.s, &drained, revision).await;
        assert_clear(&f.preview(0).await);

        for field in ["actor", "reason", "action"] {
            let mut changed = drained.clone();
            match field {
                "actor" => changed.actor = "CANARY-private-actor".into(),
                "reason" => changed.reason = "CANARY-private-reason".into(),
                _ => {
                    if let Some(leg) = &mut changed.profile.return_leg {
                        leg.export_community = "64500:101".into();
                        changed.return_rule = derive_return(&changed.rule, Some(leg)).unwrap();
                    } else {
                        changed.rule.redirect_route_target = Some("64500:201".into());
                        changed.profile.redirect_route_target =
                            changed.rule.redirect_route_target.clone();
                    }
                }
            }
            changed.validate().unwrap();
            sqlx::query("UPDATE public.scrubber_diversions SET snapshot_json=$1")
                .bind(serde_json::to_string(&changed).unwrap())
                .execute(&f.s)
                .await
                .unwrap();
            let report = blocked_for(f, DIVERSION_ID, old.id).await;
            assert!(!report.to_string().contains("CANARY"));
            let (code, table, errors) = f.preview_table().await;
            assert_eq!(code, 1);
            assert!(!table.contains("CANARY") && !errors.contains("CANARY"));
        }
    }
}

async fn diversions(f: &Fixture) {
    let now = now();

    // Every outstanding S status blocks, with its diversion ID.
    f.reset().await;
    let cases = [
        (901u128, DiversionStatus::Pending, 1i64, 91u8),
        (902, DiversionStatus::Active, 2, 92),
        (903, DiversionStatus::Withdrawing, 3, 93),
    ];
    for (value, status, admission, host) in cases {
        let row = diversion(id(value), "edge", admission, status, now, host);
        insert_diversion(&f.s, &row, admission).await;
    }
    let expected = [id(901), id(902), id(903)];
    let value = blocked(f, SOURCE_DIVERSION).await;
    let messages = blockers_matching(&value, SOURCE_DIVERSION);
    assert!(!messages.is_empty(), "missing diversion blockers: {value}");
    for diversion_id in expected {
        let wanted = diversion_id.to_string();
        assert!(
            messages
                .iter()
                .any(|item| item["id"].as_str() == Some(wanted.as_str())),
            "diversion {} should be named: {messages:?}",
            diversion_id
        );
    }

    // S drained what T still holds from the restore: leave T for old startup drain.
    f.reset().await;
    let drained_id = id(910);
    let source = diversion(drained_id, "edge", 11, DiversionStatus::Withdrawn, now, 91);
    let target = diversion(drained_id, "edge", 11, DiversionStatus::Active, now, 91);
    insert_diversion(&f.s, &source, 11).await;
    insert_diversion(&f.t, &target, 11).await;
    let value = f.preview(0).await;
    assert_counts(&value, 0, 0, 0, 0, 0);
    assert_clear(&value);

    // Frozen legs differ.
    f.reset().await;
    let mismatch_id = id(911);
    let source = diversion(mismatch_id, "edge", 12, DiversionStatus::Withdrawn, now, 92);
    let mut target = diversion(mismatch_id, "edge", 12, DiversionStatus::Active, now, 92);
    target.rule.target = Some("192.0.2.100".parse().expect("target"));
    insert_diversion(&f.s, &source, 12).await;
    insert_diversion(&f.t, &target, 12).await;
    let _ = blocked_for(f, DIVERSION_ID, mismatch_id).await;

    // Admission revision differs.
    f.reset().await;
    let revision_id = id(912);
    let source = diversion(revision_id, "edge", 13, DiversionStatus::Withdrawn, now, 93);
    let target = diversion(revision_id, "edge", 14, DiversionStatus::Active, now, 93);
    insert_diversion(&f.s, &source, 13).await;
    insert_diversion(&f.t, &target, 14).await;
    let _ = blocked_for(f, DIVERSION_ID, revision_id).await;

    // T still holds a diversion S does not have.
    f.reset().await;
    let missing_id = id(913);
    let target = diversion(missing_id, "edge", 15, DiversionStatus::Active, now, 94);
    insert_diversion(&f.t, &target, 15).await;
    let _ = blocked_for(f, DIVERSION_ID, missing_id).await;

    // S has not withdrawn its matching row yet.
    f.reset().await;
    let active_id = id(914);
    let row = diversion(active_id, "edge", 16, DiversionStatus::Active, now, 95);
    insert_diversion(&f.s, &row, 16).await;
    insert_diversion(&f.t, &row, 16).await;
    let _ = blocked_for(f, DIVERSION_ID, active_id).await;

    // Simulations never send; matching simulated rows are harmless.
    f.reset().await;
    let simulated_id = id(915);
    let row = diversion(
        simulated_id,
        "edge",
        17,
        DiversionStatus::Simulated,
        now,
        96,
    );
    insert_diversion(&f.s, &row, 17).await;
    insert_diversion(&f.t, &row, 17).await;
    let value = f.preview(0).await;
    assert_counts(&value, 0, 0, 0, 0, 0);
    assert_clear(&value);
}

async fn route_history_mismatch(f: &Fixture) {
    let now = now();
    let future = now + SignedDuration::from_mins(30);

    // Same ID, different action.
    let action_id = id(1001);
    let source = live(action_id, "edge", "203.0.113.101/32", now, future);
    let mut target = source.clone();
    target.action_type = ActionType::Police;
    target.action_params.rate_bps = Some(8_000);
    blocked_changed(f, HISTORY, &source, &target).await;

    // Same ID, different match.
    let match_id = id(1002);
    let source = live(match_id, "edge", "203.0.113.102/32", now, future);
    let mut target = source.clone();
    target.match_criteria.dst_ports = vec![54];
    target.scope_hash = target.match_criteria.scope_hash_for(ActionType::Discard);
    blocked_changed(f, HISTORY, &source, &target).await;

    // Same ID, different POP.
    let pop_id = id(1003);
    let source = live(pop_id, "edge", "203.0.113.103/32", now, future);
    let target = live(pop_id, "west", "203.0.113.103/32", now, future);
    blocked_changed(f, HISTORY, &source, &target).await;

    // VPN route target differs.
    let vpn_id = id(1004);
    let build_vpn = |targets: &[String]| {
        let scope = VpnScopeSnapshot::new(
            "vpn-a",
            VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, "64500:1").expect("rd"),
            targets,
        )
        .expect("scope");
        mitigation(
            vpn_id,
            MatchCriteria {
                scope: Some(scope),
                dst_prefix: "203.0.113.104/32".into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            ActionType::Mark,
            ActionParams {
                dscp: Some(24),
                ..Default::default()
            },
            MitigationStatus::Active,
            now - SignedDuration::from_hours(3),
            future,
        )
    };
    let source = build_vpn(&["64500:100".to_string()]);
    let target = build_vpn(&["64500:200".to_string()]);
    blocked_changed(f, HISTORY, &source, &target).await;

    // Blackhole frozen route differs.
    let blackhole_id = id(1005);
    let prefix = "203.0.113.105/32";
    let build_blackhole = |next_hop: &str| {
        let criteria = MatchCriteria {
            dst_prefix: prefix.into(),
            ..Default::default()
        };
        mitigation(
            blackhole_id,
            criteria,
            ActionType::Blackhole,
            ActionParams {
                blackhole: Some(BlackholeRule {
                    prefix: prefix.parse().expect("prefix"),
                    next_hop: next_hop.parse().expect("next hop"),
                    communities: vec![(65_535u32 << 16) | 666],
                    large_communities: vec![],
                    owner: String::new(),
                }),
                ..Default::default()
            },
            MitigationStatus::Active,
            now - SignedDuration::from_hours(3),
            future,
        )
    };
    let source = build_blackhole("192.0.2.1");
    let target = build_blackhole("192.0.2.2");
    blocked_changed(f, HISTORY, &source, &target).await;

    // Malformed match JSON is untrustworthy input.
    f.reset().await;
    let malformed_id = id(1006);
    let row = live(malformed_id, "edge", "203.0.113.106/32", now, future);
    insert_source(&f.s, &row).await;
    insert_target(&f.t, &row).await;
    sqlx::query("UPDATE public.mitigations SET match_json = $2 WHERE mitigation_id = $1")
        .bind(malformed_id)
        .bind("{not-json")
        .execute(&f.s)
        .await
        .expect("corrupt match json");
    let _ = blocked_for(f, INVALID_DATA, malformed_id).await;
}

async fn completed_withdrawal_mismatch(f: &Fixture) {
    let now = now();
    let future = now + SignedDuration::from_mins(30);
    let completed_at = now - SignedDuration::from_mins(15);

    // Wrong immutable withdrawal route hash.
    f.reset().await;
    let hash_id = id(1101);
    let request = seed_retired(
        f,
        hash_id,
        "203.0.113.111/32",
        MitigationStatus::Withdrawn,
        now,
        future,
        true,
    )
    .await;
    sqlx::query("UPDATE public.withdrawal_requests SET nlri_hash = $2 WHERE operation_id = $1")
        .bind(request.operation_id)
        .bind("not-the-route-hash")
        .execute(&f.s)
        .await
        .expect("corrupt withdrawal hash");
    let _ = blocked(f, INVALID_DATA).await;

    // Withdrawal target is not the binding for its POP.
    f.reset().await;
    let target_mismatch_id = id(1102);
    let mut request = seed_retired(
        f,
        target_mismatch_id,
        "203.0.113.112/32",
        MitigationStatus::Withdrawn,
        now,
        future,
        true,
    )
    .await;
    sqlx::query("DELETE FROM public.withdrawal_requests WHERE operation_id=$1")
        .bind(request.operation_id)
        .execute(&f.s)
        .await
        .unwrap();
    request.target_id = Some(WEST_TARGET);
    insert_withdrawal(&f.s, &request).await;
    let _ = blocked(f, INVALID_DATA).await;

    // Terminal status and request terminal state disagree.
    f.reset().await;
    let terminal_id = id(1103);
    let request = seed_retired(
        f,
        terminal_id,
        "203.0.113.113/32",
        MitigationStatus::Expired,
        now,
        future,
        true,
    )
    .await;
    sqlx::query(
        "UPDATE public.withdrawal_requests SET terminal_status = 'withdrawn' WHERE operation_id = $1",
    )
    .bind(request.operation_id)
    .execute(&f.s)
    .await
    .expect("change withdrawal terminal status");
    let _ = blocked_for(f, HISTORY, terminal_id).await;

    // T keeps a completed request that S does not have.
    f.reset().await;
    let missing_request_id = id(1104);
    let mut row = live(missing_request_id, "edge", "203.0.113.114/32", now, future);
    row.status = MitigationStatus::Withdrawn;
    row.withdrawn_at = Some(completed_at);
    row.updated_at = completed_at;
    let mut request = withdrawal(&row, EDGE_TARGET, false, true);
    request.completed_at = Some(completed_at);
    insert_source(&f.s, &row).await;
    insert_target(&f.t, &row).await;
    insert_withdrawal(&f.t, &request).await;
    let _ = blocked_for(f, HISTORY, missing_request_id).await;
}

fn alerts() -> [(u128, &'static str, u128, u128, Option<&'static str>); 5] {
    [
        // Unchanged row: same event on both sides.
        (1301u128, "edge", 1201u128, 1201u128, Some("alertmanager")),
        // Cross-detector extension after the backup.
        (1302, "edge", 1202, 1203, Some("alertmanager")),
        // FastNetMon hostgroup is another source, so it is listed.
        (1303, "edge", 1204, 1205, Some("fastnetmon-hostgroup")),
        // FastNetMon host alerts withdraw by victim, so they are not listed.
        (1304, "edge", 1206, 1207, Some("fastnetmon")),
        // A missing target event is listed.
        (1305, "west", 1208, 1209, None),
    ]
}

pub(super) async fn before_dump(pool: &PgPool) {
    let at = now();
    for (rule, pop, event, _, source) in alerts() {
        if let Some(source) = source {
            insert_event(pool, id(event), source, at - SignedDuration::from_mins(20)).await;
        }
        let prefix = format!("203.0.113.{}/32", rule - 1200);
        let mut row = live(
            id(rule),
            pop,
            &prefix,
            at,
            at + SignedDuration::from_mins(30),
        );
        row.last_event_id = id(event);
        insert_target(pool, &row).await;
    }
}

pub(super) async fn after_upgrade(pool: &PgPool) {
    for (rule, _, old, new, source) in alerts() {
        if old == new {
            continue;
        }
        insert_event(
            pool,
            id(new),
            if rule == 1302 {
                "fastnetmon"
            } else {
                source.unwrap_or("alertmanager")
            },
            now(),
        )
        .await;
        sqlx::query(
            "UPDATE public.mitigations SET last_event_id=$1, updated_at=now(),
              expires_at=expires_at+interval '1 hour' WHERE mitigation_id=$2",
        )
        .bind(id(new))
        .bind(id(rule))
        .execute(pool)
        .await
        .unwrap();
    }
}

pub(super) async fn warnings(f: &Fixture) {
    let value = f.preview(0).await;
    assert_counts(&value, 0, 0, 5, 0, 0);
    assert_eq!(value["blockers"], json!([]), "blockers");
    let mut expected = vec![
        ("edge".to_string(), id(1302)),
        ("edge".to_string(), id(1303)),
        ("west".to_string(), id(1305)),
    ];
    expected.sort();
    assert_eq!(warning_pairs(&value), expected);
    let (code, table, _) = f.preview_table().await;
    assert_eq!(code, 0);
    for (_, rule) in expected {
        assert!(table.contains(&rule.to_string()), "{table}");
    }
    assert!(table.contains("manual rule"));
    assert!(!table.contains(&id(1304).to_string()));
}

pub(super) async fn cases(f: &Fixture) {
    baseline(f).await;
    direction_and_membership(f).await;
    terminal_and_absent(f).await;
    positive_partition(f).await;
    positive_shapes(f).await;
    deferral_shapes(f).await;
    retired_enforced(f).await;
    source_pending(f).await;
    pending_target_shapes(f).await;
    diversions(f).await;
    route_history_mismatch(f).await;
    completed_withdrawal_mismatch(f).await;
}

const PENDING_ID: u128 = 2007;
const APPLY_DIVERSION_ID: u128 = 2009;

#[derive(Clone)]
struct TargetRowState {
    status: String,
    created_at: Timestamp,
    updated_at: Timestamp,
    expires_at: Timestamp,
    withdrawn_at: Option<Timestamp>,
    reason: Option<String>,
    match_json: String,
    action_params_json: Option<String>,
}

#[derive(sqlx::FromRow)]
struct TargetStateRow {
    mitigation_id: Uuid,
    status: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    updated_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    expires_at: Timestamp,
    #[sqlx(try_from = "prefixd::time::NullableColumn")]
    withdrawn_at: Option<Timestamp>,
    reason: Option<String>,
    match_json: String,
    action_params_json: Option<String>,
}

async fn target_states(pool: &PgPool) -> BTreeMap<Uuid, TargetRowState> {
    let rows = sqlx::query_as::<_, TargetStateRow>(
        "SELECT mitigation_id, status, created_at, updated_at, expires_at,
                withdrawn_at, reason, match_json, action_params_json
         FROM public.mitigations ORDER BY mitigation_id",
    )
    .fetch_all(pool)
    .await
    .expect("target rows");
    rows.into_iter()
        .map(|row| {
            (
                row.mitigation_id,
                TargetRowState {
                    status: row.status,
                    created_at: row.created_at,
                    updated_at: row.updated_at,
                    expires_at: row.expires_at,
                    withdrawn_at: row.withdrawn_at,
                    reason: row.reason,
                    match_json: row.match_json,
                    action_params_json: row.action_params_json,
                },
            )
        })
        .collect()
}

#[derive(sqlx::FromRow)]
struct PendingRequestRow {
    operation_id: Uuid,
    #[sqlx(try_from = "prefixd::time::NullableColumn")]
    completed_at: Option<Timestamp>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    mitigation_updated_at: Timestamp,
    actor: String,
    reason: String,
    rule_json: String,
}

async fn receipt_details(pool: &PgPool) -> (Uuid, String, Value) {
    let (id, text): (Uuid, String) = sqlx::query_as(
        "SELECT audit_id, details_json FROM public.audit_log
         WHERE action='rollback.apply' AND target_type='rollback'",
    )
    .fetch_one(pool)
    .await
    .expect("rollback receipt");
    let value: Value = serde_json::from_str(&text).expect("receipt json");
    (id, text, value)
}

fn detail_time(value: &Value) -> Timestamp {
    let text = value.as_str().expect("time string");
    text.parse().expect("receipt time")
}

fn ids_at(report: &Value, field: &str, pop: &str) -> BTreeSet<Uuid> {
    report[field]
        .get(pop)
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .map(|id| Uuid::parse_str(id.as_str().expect("id")).expect("uuid"))
                .collect()
        })
        .unwrap_or_default()
}

fn blocker_has(report: &Value, message: &str) -> bool {
    report["blockers"].as_array().is_some_and(|blockers| {
        blockers
            .iter()
            .any(|blocker| blocker["message"].as_str() == Some(message))
    })
}

struct Seeded {
    forced: Vec<(Uuid, Mitigation)>,
    shortened: (Uuid, Mitigation),
    unchanged: Vec<(Uuid, Mitigation)>,
    pending: (Uuid, WithdrawalRequest),
    diversion: Diversion,
}

fn retired_target(
    mitigation_id: Uuid,
    prefix: &str,
    at: Timestamp,
    future: Timestamp,
) -> Mitigation {
    let mut target = live(mitigation_id, "edge", prefix, at, future);
    target.updated_at = at - SignedDuration::from_mins(60);
    target
}

async fn seed_apply(f: &Fixture, at: Timestamp) -> Seeded {
    let future = at + SignedDuration::from_mins(30);
    let mut forced = Vec::new();

    let withdrawn_id = id(2001);
    let _ = seed_retired(
        f,
        withdrawn_id,
        "203.0.113.201/32",
        MitigationStatus::Withdrawn,
        at,
        future,
        true,
    )
    .await;
    forced.push((
        withdrawn_id,
        retired_target(withdrawn_id, "203.0.113.201/32", at, future),
    ));

    let expired_id = id(2002);
    let _ = seed_retired(
        f,
        expired_id,
        "203.0.113.202/32",
        MitigationStatus::Expired,
        at,
        future,
        true,
    )
    .await;
    forced.push((
        expired_id,
        retired_target(expired_id, "203.0.113.202/32", at, future),
    ));

    let source_past_id = id(2003);
    let mut target = live(source_past_id, "edge", "203.0.113.203/32", at, future);
    // A recent admission needs the full clock margin, not just created_at.
    target.created_at = at - SignedDuration::from_mins(10);
    target.updated_at = target.created_at;
    let mut source = target.clone();
    source.expires_at = at - SignedDuration::from_mins(5);
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;
    forced.push((source_past_id, target));

    let target_due_id = id(2004);
    let source = live(target_due_id, "edge", "203.0.113.204/32", at, future);
    let mut target = live(target_due_id, "edge", "203.0.113.204/32", at, future);
    target.expires_at = at - SignedDuration::from_hours(4);
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &target).await;
    forced.push((target_due_id, target));

    let shortened_id = id(2005);
    let mut shortened_source = live(shortened_id, "edge", "203.0.113.205/32", at, future);
    shortened_source.expires_at = at + SignedDuration::from_mins(10);
    let shortened_target = live(shortened_id, "edge", "203.0.113.205/32", at, future);
    insert_source(&f.s, &shortened_source).await;
    insert_target(&f.t, &shortened_target).await;

    let unchanged_id = id(2006);
    let mut source = live(
        unchanged_id,
        "edge",
        "203.0.113.206/32",
        at,
        at + SignedDuration::from_mins(40),
    );
    let unchanged_target = live(
        unchanged_id,
        "edge",
        "203.0.113.206/32",
        at,
        at + SignedDuration::from_mins(20),
    );
    source.updated_at = at - SignedDuration::from_mins(5);
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &unchanged_target).await;

    let pending_id = id(PENDING_ID);
    let mut request = seed_retired(
        f,
        pending_id,
        "203.0.113.207/32",
        MitigationStatus::Withdrawn,
        at,
        future,
        true,
    )
    .await;
    request.reason = "withdrawal recorded after admission".into();
    sqlx::query("UPDATE public.withdrawal_requests SET reason=$1 WHERE operation_id=$2")
        .bind(&request.reason)
        .bind(request.operation_id)
        .execute(&f.s)
        .await
        .unwrap();
    sqlx::query("UPDATE public.mitigations SET reason=$1 WHERE mitigation_id=$2")
        .bind(&request.reason)
        .bind(pending_id)
        .execute(&f.s)
        .await
        .unwrap();
    request.completed_at = None;
    insert_withdrawal(&f.t, &request).await;
    forced.push((
        pending_id,
        retired_target(pending_id, "203.0.113.207/32", at, future),
    ));

    let absent_id = id(2008);
    let absent_at = at - SignedDuration::from_mins(30);
    let mut absent = live(absent_id, "edge", "203.0.113.208/32", at, absent_at);
    absent.status = MitigationStatus::Expired;
    absent.updated_at = absent_at;
    let mut absent_request = withdrawal(&absent, EDGE_TARGET, true, true);
    absent_request.completed_at = Some(absent_at);
    insert_source(&f.s, &absent).await;
    insert_withdrawal(&f.s, &absent_request).await;

    let diversion_id = id(APPLY_DIVERSION_ID);
    let target_diversion = diversion(diversion_id, "edge", 31, DiversionStatus::Active, at, 201);
    let source_diversion = diversion(
        diversion_id,
        "edge",
        31,
        DiversionStatus::Withdrawn,
        at,
        201,
    );
    insert_diversion(&f.s, &source_diversion, 31).await;
    insert_diversion(&f.t, &target_diversion, 31).await;

    let west_id = id(2010);
    let mut source = live(
        west_id,
        "west",
        "203.0.113.210/32",
        at,
        at + SignedDuration::from_mins(45),
    );
    source.updated_at = at - SignedDuration::from_mins(5);
    let west_target = live(
        west_id,
        "west",
        "203.0.113.210/32",
        at,
        at + SignedDuration::from_mins(25),
    );
    insert_source(&f.s, &source).await;
    insert_target(&f.t, &west_target).await;

    Seeded {
        forced,
        shortened: (shortened_id, shortened_source),
        unchanged: vec![(unchanged_id, unchanged_target), (west_id, west_target)],
        pending: (pending_id, request),
        diversion: target_diversion,
    }
}

async fn converge(f: &Fixture, seed: &Seeded) {
    let completed = now();
    for (id, row) in &seed.forced {
        if *id == seed.pending.0 {
            continue;
        }
        let mut request = withdrawal(row, EDGE_TARGET, true, true);
        request.actor_type = "system".into();
        request.actor = "scheduler".into();
        request.reason = "TTL expired".into();
        request.completed_at = Some(completed);
        insert_withdrawal(&f.t, &request).await;
        sqlx::query(
            "UPDATE public.mitigations
             SET status='expired', withdrawn_at=$2, updated_at=$2
             WHERE mitigation_id=$1",
        )
        .bind(id)
        .bind(completed.to_sqlx())
        .execute(&f.t)
        .await
        .expect("complete TTL expiry");
    }
    let (pending_id, pending_request) = &seed.pending;
    sqlx::query("UPDATE public.withdrawal_requests SET completed_at=$2 WHERE operation_id=$1")
        .bind(pending_request.operation_id)
        .bind(completed.to_sqlx())
        .execute(&f.t)
        .await
        .expect("complete pending request");
    sqlx::query(
        "UPDATE public.mitigations
         SET status=$2, withdrawn_at=$3, updated_at=$3, reason=$4
         WHERE mitigation_id=$1",
    )
    .bind(pending_id)
    .bind(&pending_request.terminal_status)
    .bind(completed.to_sqlx())
    .bind(&pending_request.reason)
    .execute(&f.t)
    .await
    .expect("complete pending mitigation");

    drain_diversion(f, seed.diversion.clone()).await;
}

pub(super) async fn drain_diversion(f: &Fixture, mut drained: Diversion) {
    drained.status = DiversionStatus::Withdrawn;
    // The old startup drain supplies a reason, not a new operator.
    drained.withdrawal_reason = Some(
        "readiness, lifetime, ownership or configuration no longer authorizes diversion".into(),
    );
    sqlx::query(
        "UPDATE public.scrubber_diversions SET status='withdrawn', snapshot_json=$2 WHERE id=$1",
    )
    .bind(drained.id)
    .bind(serde_json::to_string(&drained).expect("drained snapshot"))
    .execute(&f.t)
    .await
    .expect("drain diversion");
}

async fn prepare_committed(f: &Fixture, at: Timestamp) -> Seeded {
    f.reset().await;
    let seed = seed_apply(f, at).await;
    let applied = f.commit(0).await;
    assert_eq!(applied["result"], "rollback applied");
    seed
}

async fn assert_verify_pending(f: &Fixture, seed: &Seeded) {
    let pending = f.verify(1).await;
    assert_eq!(pending["result"], "blocked");
    assert!(
        blocker_has(&pending, "rollback verification pending"),
        "{pending}"
    );
    let mut expected: BTreeSet<_> = seed.forced.iter().map(|(id, _)| *id).collect();
    expected.insert(seed.pending.1.operation_id);
    expected.insert(id(APPLY_DIVERSION_ID));
    assert_eq!(ids_at(&pending, "outstanding", "edge"), expected);
    assert_eq!(
        ids_at(&pending, "desired", "edge"),
        BTreeSet::from([id(2005), id(2006)])
    );
    assert_eq!(
        ids_at(&pending, "desired", "west"),
        BTreeSet::from([id(2010)])
    );
}

async fn assert_verify_converged(f: &Fixture) {
    let verified = f.verify(0).await;
    assert_eq!(verified["result"], "rollback verified");
    assert_eq!(verified["blockers"], json!([]));
    assert!(ids_at(&verified, "outstanding", "edge").is_empty());
    assert!(ids_at(&verified, "outstanding", "west").is_empty());
    assert_eq!(
        ids_at(&verified, "desired", "edge"),
        BTreeSet::from([id(2005), id(2006)])
    );
    assert_eq!(
        ids_at(&verified, "desired", "west"),
        BTreeSet::from([id(2010)])
    );
    assert_eq!(verified["counts"]["desired"], 3);
    assert_eq!(verified["counts"]["outstanding"], 0);
}

pub(super) async fn apply_cases(f: &Fixture) {
    let at = now();
    f.reset().await;
    let seed = seed_apply(f, at).await;
    let before = target_states(&f.t).await;
    let diversion_snapshot: String =
        sqlx::query_scalar("SELECT snapshot_json FROM public.scrubber_diversions WHERE id=$1")
            .bind(id(APPLY_DIVERSION_ID))
            .fetch_one(&f.t)
            .await
            .expect("diversion snapshot");

    let applied = f.commit(0).await;
    assert_eq!(applied["result"], "rollback applied");
    assert!(applied["receipt_id"].is_string());
    let (receipt_id, receipt_text, details) = receipt_details(&f.t).await;
    assert_eq!(applied["receipt_id"], receipt_id.to_string());
    assert_eq!(details["version"], 1);
    assert_eq!(details["source_version"], 28);
    assert_eq!(details["target_version"], 27);
    for key in [
        "source_fingerprint",
        "target_before",
        "target_after",
        "routes_after",
        "access_after",
    ] {
        let fingerprint = details[key].as_str().expect(key);
        assert_eq!(fingerprint.len(), 64);
    }
    assert!(!receipt_text.contains("rollback route fixture"));
    assert!(!receipt_text.contains("203.0.113."));
    let comparison = detail_time(&details["comparison_time"]);
    let transaction = detail_time(&details["transaction_time"]);
    let deadlines = details["deadlines"].as_object().expect("deadlines");
    assert_eq!(deadlines.len(), 6);
    assert_eq!(details["may_be_withdrawn_early"], json!([]));

    let after = target_states(&f.t).await;
    assert_eq!(
        before.keys().copied().collect::<BTreeSet<_>>(),
        after.keys().copied().collect::<BTreeSet<_>>()
    );
    for (id, state) in &before {
        let next = &after[id];
        assert_eq!(next.status, state.status);
        assert_eq!(next.created_at, state.created_at);
        assert_eq!(next.updated_at, state.updated_at);
        assert_eq!(next.withdrawn_at, state.withdrawn_at);
        assert_eq!(next.reason, state.reason);
        assert_eq!(next.match_json, state.match_json);
        assert_eq!(next.action_params_json, state.action_params_json);
        let expected = deadlines
            .get(id.to_string().as_str())
            .map(detail_time)
            .unwrap_or(state.expires_at);
        assert_eq!(next.expires_at, expected, "{id}");
    }
    for (id, row) in &seed.forced {
        let expected = row
            .expires_at
            .min(row.created_at)
            .min(transaction - SignedDuration::from_hours(1));
        let deadline = deadlines
            .get(id.to_string().as_str())
            .expect("forced deadline");
        assert_eq!(detail_time(deadline), expected, "forced {id}");
        assert!(expected < comparison);
    }
    let shortened_expected = seed.shortened.1.expires_at;
    let shortened_deadline = deadlines
        .get(seed.shortened.0.to_string().as_str())
        .expect("shortened deadline");
    assert_eq!(detail_time(shortened_deadline), shortened_expected);
    assert!(deadlines.get(id(2006).to_string().as_str()).is_none());
    assert!(deadlines.get(id(2010).to_string().as_str()).is_none());
    assert_eq!(
        details["pending_operations"][seed.pending.0.to_string()],
        seed.pending.1.operation_id.to_string()
    );
    for (key, expected) in [
        ("forced", 5),
        ("shortened", 1),
        ("unchanged", 2),
        ("pending", 1),
        ("absent_on_restore", 1),
        ("withdrawals_absent_on_restore", 1),
        ("acknowledgments_lost", 0),
        ("diversions_absent_on_restore", 0),
    ] {
        assert_eq!(details["counts"][key], expected, "{key}");
    }

    let pending_requests: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.withdrawal_requests")
            .fetch_one(&f.t)
            .await
            .expect("request count");
    assert_eq!(pending_requests, 1);
    let pending_row = sqlx::query_as::<_, PendingRequestRow>(
        "SELECT operation_id, completed_at, mitigation_updated_at, actor, reason, rule_json
         FROM public.withdrawal_requests WHERE mitigation_id=$1",
    )
    .bind(id(PENDING_ID))
    .fetch_one(&f.t)
    .await
    .expect("pending request untouched");
    assert_eq!(pending_row.operation_id, seed.pending.1.operation_id);
    assert_eq!(pending_row.completed_at, None);
    assert_eq!(
        pending_row.mitigation_updated_at,
        seed.pending.1.mitigation_updated_at
    );
    assert_eq!(pending_row.actor, seed.pending.1.actor);
    assert_eq!(pending_row.reason, seed.pending.1.reason);
    assert_eq!(pending_row.rule_json, seed.pending.1.rule_json);
    let absent_present: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.mitigations WHERE mitigation_id=$1")
            .bind(id(2008))
            .fetch_one(&f.t)
            .await
            .expect("absent count");
    assert_eq!(absent_present, 0);
    let after_snapshot: String =
        sqlx::query_scalar("SELECT snapshot_json FROM public.scrubber_diversions WHERE id=$1")
            .bind(id(APPLY_DIVERSION_ID))
            .fetch_one(&f.t)
            .await
            .expect("diversion snapshot");
    let after_status: String =
        sqlx::query_scalar("SELECT status FROM public.scrubber_diversions WHERE id=$1")
            .bind(id(APPLY_DIVERSION_ID))
            .fetch_one(&f.t)
            .await
            .expect("diversion status");
    assert_eq!(after_snapshot, diversion_snapshot);
    assert_eq!(after_status, "active");

    let repeated = f.commit(0).await;
    assert_eq!(repeated["result"], "already applied; 0 changes");
    assert_eq!(repeated["receipt_id"], receipt_id.to_string());
    assert_eq!(receipt_details(&f.t).await.0, receipt_id);
    assert_eq!(repeated["counts"]["forced"], 5);
    assert_eq!(repeated["per_pop"], applied["per_pop"]);

    assert_verify_pending(f, &seed).await;
    converge(f, &seed).await;
    assert_verify_converged(f).await;

    for (victim, edit) in [
        (
            id(2006),
            "UPDATE public.mitigations SET reason='edited while active' WHERE mitigation_id=$1",
        ),
        (
            id(2006),
            "UPDATE public.mitigations SET withdrawn_at=now() WHERE mitigation_id=$1",
        ),
        (
            id(2001),
            "UPDATE public.mitigations SET reason='edited after TTL expiry' WHERE mitigation_id=$1",
        ),
        (
            seed.pending.0,
            "UPDATE public.mitigations SET reason='not the request reason' WHERE mitigation_id=$1",
        ),
    ] {
        let seeded = prepare_committed(f, now()).await;
        converge(f, &seeded).await;
        sqlx::query(edit).bind(victim).execute(&f.t).await.unwrap();
        let blocked = f.verify(1).await;
        assert!(
            blocker_has(&blocked, "rollback state differs from receipt"),
            "{edit}: {blocked}"
        );
    }

    // An already finished diversion has no startup transition to authorize.
    f.reset().await;
    let mut history = diversion(id(2011), "edge", 32, DiversionStatus::Withdrawn, now(), 42);
    for pool in [&f.s, &f.t] {
        insert_diversion(pool, &history, 32).await;
    }
    f.commit(0).await;
    f.verify(0).await;
    history.withdrawal_reason = Some("rewritten history".into());
    sqlx::query("UPDATE public.scrubber_diversions SET snapshot_json=$1 WHERE id=$2")
        .bind(serde_json::to_string(&history).unwrap())
        .bind(history.id)
        .execute(&f.t)
        .await
        .unwrap();
    let blocked = f.verify(1).await;
    assert!(
        blocker_has(&blocked, "rollback state differs from receipt"),
        "{blocked}"
    );

    // A local-only TTL retirement or a different revision is not evidence
    // that the controller withdrew the restored enforced rule.
    for sql in [
        "UPDATE public.withdrawal_requests SET speaker_delete_required=false WHERE mitigation_id=$1",
        "UPDATE public.withdrawal_requests SET mitigation_updated_at=mitigation_updated_at + interval '1 second' WHERE mitigation_id=$1",
        "UPDATE public.withdrawal_requests SET actor='other' WHERE mitigation_id=$1",
        "UPDATE public.withdrawal_requests SET completed_at=completed_at + interval '1 second' WHERE mitigation_id=$1",
    ] {
        let seed = prepare_committed(f, now()).await;
        converge(f, &seed).await;
        sqlx::query(sql)
            .bind(id(2001))
            .execute(&f.t)
            .await
            .expect("change TTL evidence");
        let drift = f.verify(1).await;
        assert!(
            blocker_has(&drift, "rollback state differs from receipt"),
            "{drift}"
        );
    }

    // A changed pending operation's immutable evidence refuses verification.
    let seed = prepare_committed(f, now()).await;
    converge(f, &seed).await;
    sqlx::query("UPDATE public.withdrawal_requests SET actor='changed' WHERE mitigation_id=$1")
        .bind(id(PENDING_ID))
        .execute(&f.t)
        .await
        .expect("change pending actor");
    let drift = f.verify(1).await;
    assert!(
        blocker_has(&drift, "rollback state differs from receipt"),
        "{drift}"
    );

    // A vanished completed request leaves the terminal row without evidence.
    let seed = prepare_committed(f, now()).await;
    converge(f, &seed).await;
    sqlx::query("DELETE FROM public.withdrawal_requests WHERE mitigation_id=$1")
        .bind(id(PENDING_ID))
        .execute(&f.t)
        .await
        .expect("delete request evidence");
    let missing = f.verify(1).await;
    assert!(
        blocker_has(&missing, "rollback verification failed"),
        "{missing}"
    );

    // A forced row cannot be rejected instead of expired/withdrawn.
    let seed = prepare_committed(f, now()).await;
    converge(f, &seed).await;
    sqlx::query("UPDATE public.mitigations SET status='rejected' WHERE mitigation_id=$1")
        .bind(id(2001))
        .execute(&f.t)
        .await
        .expect("reject forced row");
    let rejected = f.verify(1).await;
    assert!(
        blocker_has(&rejected, "rollback state differs from receipt"),
        "{rejected}"
    );

    // Missing mitigation evidence and an unexpected live ID are refused.
    let seed = prepare_committed(f, now()).await;
    converge(f, &seed).await;
    sqlx::query("DELETE FROM public.withdrawal_requests WHERE mitigation_id=$1")
        .bind(id(2001))
        .execute(&f.t)
        .await
        .expect("delete forced request");
    sqlx::query("DELETE FROM public.mitigations WHERE mitigation_id=$1")
        .bind(id(2001))
        .execute(&f.t)
        .await
        .expect("delete forced row");
    let gone = f.verify(1).await;
    assert!(
        blocker_has(&gone, "rollback state differs from receipt"),
        "{gone}"
    );

    let seed = prepare_committed(f, now()).await;
    converge(f, &seed).await;
    insert_target(
        &f.t,
        &live(
            id(2011),
            "edge",
            "203.0.113.211/32",
            now(),
            now() + SignedDuration::from_mins(30),
        ),
    )
    .await;
    let unexpected = f.verify(1).await;
    assert!(
        blocker_has(&unexpected, "rollback state differs from receipt"),
        "{unexpected}"
    );

    // A survivor cannot expire early, extend its deadline or change its rule.
    let seed = prepare_committed(f, now()).await;
    converge(f, &seed).await;
    let premature = now();
    let mut request = withdrawal(&seed.unchanged[0].1, EDGE_TARGET, true, true);
    request.actor_type = "system".into();
    request.actor = "scheduler".into();
    request.reason = "TTL expired".into();
    request.completed_at = Some(premature);
    insert_withdrawal(&f.t, &request).await;
    sqlx::query(
        "UPDATE public.mitigations SET status='expired', withdrawn_at=$2, updated_at=$2 WHERE mitigation_id=$1",
    )
    .bind(id(2006))
    .bind(premature.to_sqlx())
    .execute(&f.t)
    .await
    .expect("early expire survivor");
    let early = f.verify(1).await;
    assert!(
        blocker_has(&early, "rollback state differs from receipt"),
        "{early}"
    );

    // The controller clock is ahead of the verifier. The old recheck
    // permits expiry at the deadline, but not one microsecond earlier.
    let expiry = seed.unchanged[0].1.expires_at;
    let completed = expiry + SignedDuration::from_secs(1);
    sqlx::query(
        "UPDATE public.mitigations SET updated_at=$2, withdrawn_at=$2 WHERE mitigation_id=$1",
    )
    .bind(id(2006))
    .bind(completed.to_sqlx())
    .execute(&f.t)
    .await
    .unwrap();
    for (requested, code) in [
        (expiry - SignedDuration::from_micros(1), 1),
        (expiry, 0),
        (expiry + SignedDuration::from_micros(1), 0),
    ] {
        sqlx::query("UPDATE public.withdrawal_requests SET requested_at=$2, completed_at=$3 WHERE mitigation_id=$1")
            .bind(id(2006)).bind(requested.to_sqlx()).bind(completed.to_sqlx()).execute(&f.t).await.unwrap();
        let report = f.verify(code).await;
        if code == 1 {
            assert!(blocker_has(&report, "rollback state differs from receipt"));
        } else {
            assert_eq!(report["result"], "rollback verified");
            assert!(!ids_at(&report, "desired", "edge").contains(&id(2006)));
        }
    }

    let seed = prepare_committed(f, now()).await;
    converge(f, &seed).await;
    sqlx::query("UPDATE public.mitigations SET expires_at=expires_at + interval '10 minutes' WHERE mitigation_id=$1")
        .bind(id(2006))
        .execute(&f.t)
        .await
        .expect("extend survivor");
    let extended = f.verify(1).await;
    assert!(
        blocker_has(&extended, "rollback state differs from receipt"),
        "{extended}"
    );

    let seed = prepare_committed(f, now()).await;
    converge(f, &seed).await;
    sqlx::query("UPDATE public.mitigations SET scope_hash='changed' WHERE mitigation_id=$1")
        .bind(id(2006))
        .execute(&f.t)
        .await
        .expect("change frozen rule");
    let frozen = f.verify(1).await;
    assert!(
        blocker_has(&frozen, "rollback state differs from receipt"),
        "{frozen}"
    );
}
