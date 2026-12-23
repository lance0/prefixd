use super::*;
use jiff::SignedDuration;

#[test]
fn clock_gate_is_strict_in_both_directions() {
    let now = Time::from(jiff::Timestamp::from_second(1_800_000_000).unwrap());
    let hour = SignedDuration::from_hours(1);
    let tick = SignedDuration::from_micros(1);
    for (s, t, h, blocked) in [
        (now, now + SignedDuration::from_secs(5), now, false),
        (now, now, now - hour + tick, false),
        (now, now, now - hour, true),
        (now + hour, now, now, true),
        (now, now + hour, now, true),
        (now - hour, now, now, true),
        (now, now - hour, now, true),
        (now, now, now + hour, true),
        (now - hour / 2, now + hour / 2, now, true),
    ] {
        let mut report = Report::default();
        report.check_clocks(s, t, h);
        assert_eq!(!report.blockers.is_empty(), blocked, "{s:?} {t:?} {h:?}");
    }
}

#[test]
fn forced_deadlines_never_advance_and_host_must_be_strictly_later() {
    let now = Time::from(jiff::Timestamp::from_second(1_800_000_000).unwrap());
    let transaction = now + SignedDuration::from_secs(5);
    let margin = transaction - SignedDuration::from_hours(1);
    let early = now - SignedDuration::from_hours(2);
    let future = now + SignedDuration::from_hours(4);
    let mut report = Report::default();
    for (expiry, created, expected) in [
        (future, now, margin),
        (future, early, early),
        (early, now, early),
    ] {
        let deadline = routes::forced_deadline(expiry, created, transaction);
        assert_eq!(deadline, expected);
        report.force(deadline);
    }
    assert_eq!(report.latest, Some(margin));
    for (offset, blocked) in [(-1, true), (0, true), (1, false)] {
        report.blockers.clear();
        report.check_clocks(now, now, margin + SignedDuration::from_micros(offset));
        assert_eq!(
            report
                .blockers
                .iter()
                .any(|b| b.message == "forced expiry is not past on this host"),
            blocked
        );
    }
}

#[test]
fn survivor_retired_early_still_fails_after_its_deadline() {
    let expires = Time::from(jiff::Timestamp::from_second(1_800_000_000).unwrap());
    let early = expires - SignedDuration::from_micros(1);
    let later = expires + SignedDuration::from_hours(1);
    assert_eq!(
        routes::verify_expiry(false, expires, None, early),
        Ok(false)
    );
    for now in [later, expires, early] {
        assert_eq!(
            routes::verify_expiry(false, expires, Some(early), now),
            Err(DRIFT)
        );
    }
    assert_eq!(
        routes::verify_expiry(false, expires, Some(expires), later),
        Ok(true)
    );
    assert_eq!(
        routes::verify_expiry(true, expires, Some(early), later),
        Ok(true)
    );
}

#[test]
fn controller_expiry_does_not_wait_for_the_verifier_clock() {
    let expires = Time::from(jiff::Timestamp::from_second(1_800_000_000).unwrap());
    let verifier = expires - SignedDuration::from_secs(5);
    let requested = expires + SignedDuration::from_micros(1);
    assert_eq!(
        routes::verify_expiry(false, expires, Some(requested), verifier),
        Ok(true)
    );
    assert_eq!(
        routes::verify_expiry(false, expires, None, verifier),
        Ok(false)
    );
    assert_eq!(
        routes::verify_expiry(false, expires, None, expires),
        Ok(true)
    );
}

#[test]
fn warnings_do_not_block_and_both_formats_show_the_manual_response() {
    let mut report = Report::default();
    let id = Uuid::from_u128(7);
    report.warn("edge", id);
    for format in [OutputFormat::Json, OutputFormat::Table] {
        let mut bytes = Vec::new();
        report.write(format, &mut bytes).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        for expected in [
            "preview only; nothing changed",
            "no blockers found",
            "edge",
            &id.to_string(),
            "manual rule",
            "after reopening alert delivery",
        ] {
            assert!(text.contains(expected), "{text}");
        }
    }
}
