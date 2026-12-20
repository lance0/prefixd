use crate::test_support::{CapturedLogs, capture};
use std::sync::mpsc;
use std::time::Duration;

fn first_reach_marker() {
    tracing::warn!(target: "prefixd::test_support::order_control", "first reach marker");
}

/// While a capture is installed, a callsite first reached on another thread
/// with no subscriber stays enabled for the capture.
#[test]
fn callsite_first_reached_without_a_subscriber_is_captured() {
    let logs = CapturedLogs::default();
    let _guard = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .finish(),
    );
    let (reached, reached_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        first_reach_marker();
        reached.send(()).unwrap();
    });
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the other thread did not reach the line");
    worker.join().unwrap();
    first_reach_marker();
    assert!(
        logs.text().contains("first reach marker"),
        "capture lost the line reached first without a subscriber: {}",
        logs.text()
    );
}
