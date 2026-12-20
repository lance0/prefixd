//! A captured log writer and a dispatcher setup that keeps a callsite enabled
//! for a capture when a thread without a subscriber reaches it first.

#![allow(
    dead_code,
    reason = "Shared helpers are used from different test crates"
)]

use std::io::{self, Write};
use std::sync::{Arc, Mutex, OnceLock};
use tracing::subscriber::{DefaultGuard, NoSubscriber};
use tracing::{Dispatch, Subscriber};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::util::SubscriberInitExt;

/// Two permanent no-op dispatchers. `tracing-core` keeps `has_just_one` true
/// until a second live dispatcher registers. While it is true, a thread without
/// a subscriber that registers a callsite caches it as disabled for the whole
/// process. Registering both here makes it false before any capture is created,
/// and keeping both alive means it stays false.
///
/// One limit remains: a thread that read `has_just_one` as true before the
/// second registration here, then stalled, can still disable its callsite after
/// a capture is installed. Only the first use of this helper has that window.
static REGISTRATION: OnceLock<[Dispatch; 2]> = OnceLock::new();

fn keep_registration_live() {
    let _ = REGISTRATION.get_or_init(|| {
        [
            Dispatch::new(NoSubscriber::default()),
            Dispatch::new(NoSubscriber::default()),
        ]
    });
}

/// Bytes written by a subscriber, shared by clone.
#[derive(Clone, Default)]
pub struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl CapturedLogs {
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}

impl Write for CapturedLogs {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for CapturedLogs {
    type Writer = CapturedLogs;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Builds a live `Dispatch` for `subscriber` after the permanent dispatchers
/// are registered. See `REGISTRATION` for what that guarantees.
pub fn dispatch<S>(subscriber: S) -> Dispatch
where
    S: Subscriber + Send + Sync + 'static,
{
    keep_registration_live();
    Dispatch::new(subscriber)
}

/// Installs `subscriber` on this thread for the returned guard's lifetime,
/// including the `log` bridge that `SubscriberInitExt::set_default` installs.
pub fn capture<S>(subscriber: S) -> DefaultGuard
where
    S: Subscriber + Send + Sync + 'static,
{
    keep_registration_live();
    subscriber.set_default()
}
