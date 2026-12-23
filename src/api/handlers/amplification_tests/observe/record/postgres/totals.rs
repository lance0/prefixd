use super::*;
use crate::clock::ManualClock;
use crate::domain::{AccessWriter, ObservedUnban, OperatorRole, TokenScope};
use crate::error::ApiErrorCode;
use chrono::{DateTime, Utc};

fn at(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
}

fn ban_row(base: &ObservedRule, start: i64, end: i64) -> ObservedRule {
    ObservedRule {
        observation_id: Uuid::new_v4(),
        event_id: Uuid::new_v4(),
        observed_at: at(start),
        effective_expires_at: Some(at(end)),
        effective_unban_hold_until: None,
        event_outcome: EventOutcome::NoPlaybook,
        ..base.clone()
    }
}

#[tokio::test]
async fn runs_merge_per_match_and_only_marked_reports_end() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool);
    let base = sample().await;
    let row = |a, b| ban_row(&base, a, b);
    let check = async |rules, seconds| {
        let totals = repo
            .observed_totals(
                &base.pop,
                at(0),
                at(200),
                None,
                at(190),
                &Default::default(),
            )
            .await
            .unwrap();
        let book = &totals.playbooks[0];
        assert_eq!(
            (book.added_rules, book.added_rule_seconds),
            (rules, seconds)
        );
    };
    let insert = async |rows: Vec<ObservedRule>| {
        repo.insert_observed_rules(&rows, None, None).await.unwrap();
    };
    let unban = async |seconds| {
        let report = ObservedUnban {
            pop: base.pop.clone(),
            source: base.source.clone(),
            victim_ip: base.victim_ip.clone(),
            vector: base.vector,
            episode: None,
            outgoing: false,
            at: at(seconds),
        };
        repo.mark_observed_unban(&report, None).await.unwrap();
    };
    insert(vec![row(0, 40)]).await;
    check(1, 40.0).await;
    insert(vec![row(20, 60)]).await;
    check(1, 60.0).await;
    unban(30).await;
    check(1, 30.0).await;
    let mut held = row(50, 90);
    held.effective_unban_hold_until = Some(at(70));
    insert(vec![held]).await;
    check(2, 70.0).await;
    unban(55).await;
    check(2, 50.0).await;
    let mut other = row(105, 130);
    other.source = "b".into();
    insert(vec![row(100, 150), other]).await;
    unban(110).await;
    check(3, 80.0).await;
    insert(vec![row(140, 180)]).await;
    unban(135).await;
    check(3, 80.0).await;
    insert(vec![row(180, 250)]).await;
    check(4, 90.0).await;
    let mut touching = row(130, 131);
    touching.effective_expires_at = Some(at(131) + Duration::milliseconds(500));
    insert(vec![touching]).await;
    check(4, 91.5).await;
}

#[tokio::test]
async fn versions_distinguish_events_rows_and_current_policy() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let (state, repo) = on_postgres(&pool, &books(&[LOOSE, COPY, REAL])).await;
    let state = state
        .with_clock(Arc::new(ManualClock::new(at(100))))
        .unwrap();
    let empty = read_report(&state, "").await;
    assert_eq!(empty["http"], 200, "{empty}");
    assert!(empty["oldest_kept"].is_null());
    assert_eq!(empty["observing_without_records"], json!(["copy", "loose"]));
    let base = sample().await;
    let row = |a, b| ban_row(&base, a, b);
    let mut foreign = row(10, 60);
    foreign.pop = "elsewhere".into();
    repo.insert_observed_rules(&[foreign], None, None)
        .await
        .unwrap();
    let mut first = row(0, 20);
    first.playbook = "old".into();
    let mut second = first.clone();
    second.observation_id = Uuid::new_v4();
    second.scope_hash = "second".into();
    let mut extension = row(10, 50);
    extension.effect = Some(ObservedEffect::Extend);
    extension.event_outcome = EventOutcome::Extended;
    let mut rows = vec![row(-1, 10), row(60, 70), first, second, extension];
    for (result, code) in [
        (ObservedResult::Refused, Some(ApiErrorCode::Safelisted)),
        (ObservedResult::Refused, Some(ApiErrorCode::Safelisted)),
        (
            ObservedResult::NotEvaluated,
            Some(ApiErrorCode::StorageUnavailable),
        ),
        (ObservedResult::NotEvaluated, None),
        (ObservedResult::AwaitingCorroboration, None),
    ] {
        let mut stopped = row(30, 40);
        stopped.result = result;
        stopped.code = code;
        stopped.effect = None;
        rows.push(stopped);
    }
    let mut edited = row(40, 90);
    edited.playbook_hash = "edited".into();
    let mut another = row(35, 45);
    another.playbook = "past".into();
    another.playbook_hash = "past-hash".into();
    rows.extend([edited, another]);
    repo.insert_observed_rules(&rows, None, None).await.unwrap();
    let window = format!(
        "?start={}&end={}",
        at(0).to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        at(60).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    let page = read_report(&state, &window).await;
    assert_eq!(page["http"], 200, "{page}");
    assert_eq!(page["oldest_kept"], json!(at(-1)));
    assert_eq!(page["pop"], base.pop);
    assert_eq!(page["has_more"], false);
    assert_eq!(page["observing_without_records"], json!(["copy"]));
    let entries = page["playbooks"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["playbook"], "past");
    assert_eq!(entries[0]["added_rule_seconds"], 10.0);
    assert_eq!(entries[1]["playbook_hash"], "edited");
    assert_eq!(entries[1]["observing"], false);
    assert_eq!(entries[1]["added_rule_seconds"], 20.0);
    assert_eq!(
        entries[1]["results"],
        json!({"would_apply":1,"refused":0,"not_evaluated":0,"awaiting_corroboration":0})
    );
    assert_eq!(
        entries[2],
        json!({
            "playbook": "loose", "playbook_hash":base.playbook_hash, "observing":true,
            "first_observed_at":at(0), "last_observed_at":at(30), "events":7,
            "results":{"would_apply":3,"refused":2,"not_evaluated":2,"awaiting_corroboration":1},
            "refusals":{"safelisted":2,"storage_unavailable":1},
            "real_outcomes":{"no_playbook":1,"extended":1},"added_rules":2,"added_rule_seconds":40.0
        })
    );
    let old = read_report(&state, &format!("{window}&playbook=old")).await;
    assert_eq!(old["playbooks"].as_array().unwrap().len(), 1);
    assert_eq!(old["playbooks"][0]["events"], 1);
    assert_eq!(old["playbooks"][0]["observing"], true);
    assert_eq!(old["observing_without_records"], json!([]));
    let idle = read_report(&state, "?playbook=copy").await;
    assert_eq!(idle["playbooks"], json!([]));
    assert_eq!(idle["observing_without_records"], json!(["copy"]));
    assert_eq!(idle["oldest_kept"], json!(at(-1)));
    assert_eq!(idle["end"], json!(at(100)));
    assert_eq!(idle["start"], json!(at(100) - Duration::days(7)));
    let mut refused = row(58, 65);
    refused.result = ObservedResult::Refused;
    refused.effect = None;
    refused.code = Some(ApiErrorCode::NotOwned);
    refused.playbook_hash = "refused".into();
    repo.insert_observed_rules(&[refused], None, None)
        .await
        .unwrap();
    let stopped = read_report(&state, "").await;
    assert_eq!(stopped["playbooks"][0]["added_rules"], 0);
    assert_eq!(stopped["playbooks"][0]["added_rule_seconds"], 0.0);
    assert_eq!(stopped["playbooks"][0]["real_outcomes"], json!({}));
    let mut more = copies(&row(50, 51), 100);
    for (index, item) in more.iter_mut().enumerate() {
        item.playbook_hash = format!("version-{index}");
    }
    repo.insert_observed_rules(&more, None, None).await.unwrap();
    let capped = read_report(&state, "").await;
    assert_eq!(capped["has_more"], true);
    assert_eq!(capped["playbooks"].as_array().unwrap().len(), 100);
    assert_eq!(capped["playbooks"][99]["playbook_hash"], "version-0");
    assert_eq!(capped["observing_without_records"], json!(["copy"]));
}

#[tokio::test]
async fn viewer_reads_both_reports_but_detector_cannot() {
    use argon2::{Argon2, PasswordHasher};
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    let f = fixture(OperationMode::Enforced, |settings, _| {
        settings.http.auth.mode = crate::config::AuthMode::Credentials;
    });
    f.repo
        .observed_totals
        .lock()
        .unwrap()
        .observing_without_records = vec!["idle".into()];
    let token = f
        .repo
        .mint_token_for_test("detector", TokenScope::Ingest, Some("a"));
    let hash = Argon2::default()
        .hash_password_with_salt(b"viewer-password", b"observe-viewer")
        .unwrap()
        .to_string();
    f.repo
        .create_operator(
            "viewer",
            &hash,
            OperatorRole::Viewer,
            None,
            &AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    let app = crate::api::create_test_router(f.state);
    let login = app
        .clone()
        .oneshot(
            Request::post("/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"username":"viewer","password":"viewer-password"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let get = |suffix: &str| Request::get(format!("/v1/playbooks/observations{suffix}"));
    let viewer = async |suffix: &str| get_report(&app, get(suffix).header("cookie", cookie)).await;
    for path in ["", "/rules"] {
        assert_eq!(get_report(&app, get(path)).await["http"], 401);
        let detector = get(path).header("authorization", format!("Bearer {token}"));
        assert_eq!(get_report(&app, detector).await["http"], 403);
        assert_eq!(viewer(path).await["http"], 200);
    }
    let page = viewer("").await;
    assert_eq!(page["observing_without_records"], json!(["idle"]));
    let mut unchecked = viewer("/rules").await["not_checked"]
        .as_array()
        .unwrap()
        .clone();
    unchecked.extend([
        json!("max_lifetime_across_repeats"),
        json!("started_before_window"),
    ]);
    assert_eq!(page["not_checked"], json!(unchecked));
    for query in [
        "?start=wrong",
        "?end=wrong",
        "?start=2026-01-01T00:00:00Z&end=2026-01-01T00:00:00Z",
        "?start=2026-01-02T00:00:00Z&end=2026-01-01T00:00:00Z",
        "?playbook=",
        "?playbook=a%00b",
        &format!("?playbook={}", "x".repeat(129)),
    ] {
        assert_eq!(viewer(query).await["http"], 400, "{query}");
    }
}
