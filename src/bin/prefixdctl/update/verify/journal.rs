//! The rename of .env is the handoff. Never persist its contents in the journal.
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
};

const DIR: &str = ".prefixd";
const FILE: &str = ".prefixd/update.json";
const DISK: &str = "Cannot sync upgrade state. Check free space and permissions.";
const CHANGED: &str = ".env changed. Restore the deployment's original settings before retrying.";
type Result<T, E = &'static str> = std::result::Result<T, E>;

pub(super) fn lock() -> Result<File> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(DIR) {
        Ok(()) => File::open(".")
            .and_then(|f| f.sync_all())
            .map_err(|_| DISK)?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(DISK),
    }
    if !fs::symlink_metadata(DIR).is_ok_and(|m| m.is_dir()) {
        return Err(DISK);
    }
    let dir = File::open(DIR).map_err(|_| DISK)?;
    dir.try_lock()
        .map_err(|_| "Another upgrade holds the lock. Wait for it to finish.")?;
    Ok(dir)
}

pub(super) fn load<T: DeserializeOwned>() -> Result<Option<T>> {
    match fs::symlink_metadata(FILE) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Ok(meta) if meta.is_file() => {
            #[cfg(unix)]
            if std::os::unix::fs::MetadataExt::mode(&meta) & 0o077 != 0 {
                return Err(DISK);
            }
            serde_json::from_reader(File::open(FILE).map_err(|_| DISK)?).map(Some)
                .map_err(|_| "Cannot read .prefixd/update.json. Keep both databases and follow the upgrade guide.")
        }
        _ => Err(DISK),
    }
}

pub(super) const TOO_LATE: &str = "The copy handoff took too long. Keeping the old pins.";

fn replace(
    path: &Path,
    bytes: &[u8],
    original: Option<&str>,
    deadline: Option<tokio::time::Instant>,
) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|_| DISK)?;
    temp.write_all(bytes)
        .and_then(|()| temp.as_file().sync_all())
        .map_err(|_| DISK)?;
    if let Some(original) = original
        && environment()? != original
    {
        return Err(CHANGED);
    }
    if deadline.is_some_and(|end| tokio::time::Instant::now() >= end) {
        return Err(TOO_LATE);
    }
    temp.persist(path).map_err(|_| DISK)?;
    File::open(dir).and_then(|f| f.sync_all()).map_err(|_| DISK)
}

pub(super) fn save(state: &impl Serialize) -> Result<()> {
    replace(
        Path::new(FILE),
        &serde_json::to_vec(state).map_err(|_| DISK)?,
        None,
        None,
    )
}

pub(super) fn clear() -> Result<()> {
    fs::remove_file(FILE)
        .and_then(|()| File::open(DIR)?.sync_all())
        .map_err(|_| DISK)
}

fn environment() -> Result<String> {
    if !fs::symlink_metadata(".env").is_ok_and(|m| m.is_file()) {
        return Err(CHANGED);
    }
    fs::read_to_string(".env").map_err(|_| CHANGED)
}

fn render(text: &str, images: &[String; 2]) -> Result<String> {
    let keys = ["PREFIXD_IMAGE", "PREFIXD_DASHBOARD_IMAGE"];
    let mut seen = [false; 2];
    let mut out = String::with_capacity(text.len() + 256);
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let assignment = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        if !trimmed.starts_with('#')
            && let Some((key, rest)) = assignment.split_once(['=', ':'])
            && let Some(i) = keys.iter().position(|k| *k == key.trim())
        {
            if std::mem::replace(&mut seen[i], true) {
                return Err(CHANGED);
            }
            let value = rest.trim_start_matches([' ', '\t']);
            let end = if let Some(quote @ ('\'' | '"')) = value.chars().next() {
                value[1..].find(quote).ok_or(CHANGED)? + 2
            } else {
                value.find(char::is_whitespace).unwrap_or(value.len())
            };
            out.push_str(&line[..line.len() - value.len()]);
            out.push_str(&images[i]);
            out.push_str(&value[end..]);
        } else {
            out.push_str(line);
        }
    }
    for (i, key) in keys.iter().enumerate() {
        if !seen[i] {
            if !out.ends_with('\n') && !out.is_empty() {
                out.push('\n');
            }
            out.push_str(key);
            out.push('=');
            out.push_str(&images[i]);
            out.push('\n');
        }
    }
    Ok(out)
}

fn digest(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

#[derive(Serialize, Deserialize)]
pub(super) struct Pins {
    original: String,
    old: String,
    new: String,
}

impl Pins {
    pub fn capture(old: &[String; 2], new: &[String; 2]) -> Result<Self> {
        let text = environment()?;
        Ok(Self {
            original: digest(&text),
            old: digest(&render(&text, old)?),
            new: digest(&render(&text, new)?),
        })
    }

    fn classify(&self, text: &str) -> Result<bool> {
        let hash = digest(text);
        if hash == self.new {
            Ok(true)
        } else if hash == self.old || hash == self.original {
            Ok(false)
        } else {
            Err(CHANGED)
        }
    }

    pub fn new_active(&self) -> Result<bool> {
        self.classify(&environment()?)
    }

    pub fn set(&self, images: &[String; 2], new: bool) -> Result<()> {
        self.write(images, new, None)
    }

    pub fn set_before(&self, images: &[String; 2], end: tokio::time::Instant) -> Result<()> {
        self.write(images, true, Some(end))
    }

    fn write(
        &self,
        images: &[String; 2],
        new: bool,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<()> {
        let text = environment()?;
        self.classify(&text)?;
        let next = render(&text, images)?;
        if self.classify(&next)? != new {
            return Err(CHANGED);
        }
        if next != text {
            replace(Path::new(".env"), next.as_bytes(), Some(&text), deadline)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pins_keep_comments_order_and_credentials_out_of_state() {
        let text = "# header\r\nexport PREFIXD_IMAGE = 'old'  # pin\r\nPOSTGRES_PASSWORD=seeded\n";
        let refs = ["a@sha256:1".into(), "b@sha256:2".into()];
        let next = render(text, &refs).unwrap();
        assert_eq!(
            next,
            "# header\r\nexport PREFIXD_IMAGE = a@sha256:1  # pin\r\nPOSTGRES_PASSWORD=seeded\nPREFIXD_DASHBOARD_IMAGE=b@sha256:2\n"
        );
        let pins = Pins {
            original: digest(text),
            old: digest(text),
            new: digest(&next),
        };
        assert!(!serde_json::to_string(&pins).unwrap().contains("seeded"));
        assert!(pins.classify(&next.replace("seeded", "changed")).is_err());
        assert!(render(&format!("{text}PREFIXD_IMAGE=x"), &refs).is_err());
    }
}
