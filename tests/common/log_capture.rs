//! A captured log writer and a dispatcher setup that keeps its callsites
//! interest independent of which test thread reached them first.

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

/// A permanent no-op dispatcher. `tracing-core` only consults every live
/// dispatcher when at least two are registered. Keeping this one alive makes
/// each capture `Dispatch` register as a second live dispatcher, so a callsite
/// first reached on an uninstrumented thread is never cached as disabled.
static REGISTRATION: OnceLock<Dispatch> = OnceLock::new();

fn keep_registration_live() {
    let _ = REGISTRATION.get_or_init(|| Dispatch::new(NoSubscriber::default()));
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

/// Builds a live `Dispatch` for `subscriber` after the permanent registration
/// dispatcher, so registrations from any thread consult every capture.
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
