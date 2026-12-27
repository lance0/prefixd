//! Loads the report files of the router reader (ADR 043) in a task of its own.
//! Nothing waits for it: when it stops, the reports it loaded expire.

use std::{
    fs::File,
    io::{self, ErrorKind, Read},
    path::{Path, PathBuf},
    sync::{Arc, PoisonError},
    time::{Duration, Instant},
};

use rustix::fs::{Mode, OFlags};

use crate::{AppState, domain::router_report::MAX_REPORT_BYTES};

/// More entries than any reader writes.
const MAX_ENTRIES: usize = 256;

/// Also on a standby, so that it knows the age of every report when it takes over.
pub async fn run_router_reports(state: Arc<AppState>, folder: PathBuf) {
    let mut shutdown = state.subscribe_shutdown();
    let mut ticks = tokio::time::interval(Duration::from_secs(5));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while !state.is_shutting_down() {
        tokio::select! {
            _ = shutdown.recv() => return,
            _ = ticks.tick() => {}
        }
        let (state, folder) = (state.clone(), folder.clone());
        if (tokio::task::spawn_blocking(move || load(&state, &folder)).await).is_err() {
            tracing::error!("loading the router reports failed");
        }
    }
}

pub(crate) fn load(state: &AppState, folder: &Path) {
    // Before the read for the age and after it for the date: both make a report
    // look older, never newer.
    let mono = Instant::now();
    let files = read_files(folder);
    let wall = state.clock.now();
    let reports = &state.router_reports;
    let (had_unusable, next) = {
        let current = reports.read().unwrap_or_else(PoisonError::into_inner);
        (current.has_unusable_file(), current.next(files, wall, mono))
    };
    if next.has_unusable_file() && !had_unusable {
        tracing::warn!("a router report file cannot be used; its rules are unknown");
    }
    *reports.write().unwrap_or_else(PoisonError::into_inner) = next;
}

/// The name and content of each report file; no content when it cannot be read. A
/// missing folder means that no reader is set up.
fn read_files(folder: &Path) -> Vec<(String, Option<Vec<u8>>)> {
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return vec![],
        Err(_) => return vec![(String::new(), None)],
    };
    let mut files = vec![];
    for (count, entry) in entries.enumerate() {
        let Ok(entry) = entry else {
            files.push((String::new(), None));
            continue;
        };
        if count == MAX_ENTRIES {
            files.push((String::new(), None));
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        // The reader renames these into place once they are complete.
        if name.starts_with('.') {
            continue;
        }
        let Some(router) = name.strip_suffix(".json") else {
            files.push((String::new(), None));
            continue;
        };
        match read_file(&entry.path()) {
            // Removed since the folder was listed.
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            content => files.push((router.to_owned(), content.ok())),
        }
    }
    files
}

fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    // A pipe must not hold the open, and a link could lead to a secret.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    if !file.metadata()?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut bytes = vec![];
    file.take(MAX_REPORT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_regular_files_are_read() {
        use rustix::fs::{CWD, FileType, mknodat};
        let folder = tempfile::tempdir().unwrap();
        let at = |name: &str| folder.path().join(name);
        assert_eq!(read_files(&at("missing")), []);
        std::fs::write(at("edge-1.json"), "one").unwrap();
        std::fs::write(at(".edge-1.json"), "unfinished").unwrap();
        assert_eq!(
            read_files(folder.path()),
            [("edge-1".into(), Some(b"one".to_vec()))]
        );
        std::os::unix::fs::symlink(at("edge-1.json"), at("edge-2.json")).unwrap();
        mknodat(CWD, at("edge-3.json"), FileType::Fifo, 0o600.into(), 0).unwrap();
        std::fs::create_dir(at("edge-4.json")).unwrap();
        // Neither is a report, and neither may stand for the one of edge-1.
        std::fs::write(at("edge-1"), "two").unwrap();
        std::fs::write(at("notes.txt"), "two").unwrap();
        let large = File::create(at("edge-5.json")).unwrap();
        large.set_len(10 * 1024 * 1024).unwrap();
        let mut files = read_files(folder.path());
        files.sort();
        let others: Vec<_> = files.drain(..2).collect();
        assert_eq!(others, [(String::new(), None), (String::new(), None)]);
        // One byte over the limit is enough to refuse it.
        let (name, content) = files.pop().unwrap();
        assert_eq!(
            (name.as_str(), content.unwrap().len()),
            ("edge-5", MAX_REPORT_BYTES + 1)
        );
        let refused: Vec<_> = files[1..]
            .iter()
            .map(|(name, content)| (name.as_str(), content.is_some()))
            .collect();
        assert_eq!(
            refused,
            [("edge-2", false), ("edge-3", false), ("edge-4", false)]
        );
    }

    #[test]
    fn a_folder_that_cannot_be_listed_is_not_a_missing_reader() {
        let file = tempfile::NamedTempFile::new().unwrap();
        assert_eq!(read_files(file.path()), [(String::new(), None)]);
    }

    #[test]
    fn the_number_of_files_is_limited() {
        let folder = tempfile::tempdir().unwrap();
        for i in 0..MAX_ENTRIES + 5 {
            std::fs::write(folder.path().join(format!("edge-{i}.json")), "").unwrap();
        }
        let files = read_files(folder.path());
        assert_eq!(files.len(), MAX_ENTRIES + 1);
        assert_eq!(files[MAX_ENTRIES], (String::new(), None));
    }
}
