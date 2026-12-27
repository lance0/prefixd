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
const METADATA: &str =
    "Cannot keep the .env owner and mode; run the command as the .env owner or as root and retry.";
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

#[cfg(unix)]
fn preserve_metadata(path: &Path, file: &File) -> Result<()> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let target = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return Err(CHANGED),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(CHANGED),
        Err(_) => return Err(DISK),
    };
    let temp = file.metadata().map_err(|_| DISK)?;
    if temp.uid() != target.uid() || temp.gid() != target.gid() {
        rustix::fs::fchown(
            file.as_fd(),
            Some(rustix::fs::Uid::from_raw(target.uid())),
            Some(rustix::fs::Gid::from_raw(target.gid())),
        )
        .map_err(|_| METADATA)?;
    }
    let mode = target.mode() & 0o7777;
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|_| METADATA)?;
    let actual = file.metadata().map_err(|_| DISK)?;
    if actual.uid() != target.uid()
        || actual.gid() != target.gid()
        || actual.mode() & 0o7777 != mode
    {
        return Err(METADATA);
    }
    Ok(())
}

#[cfg(not(unix))]
fn preserve_metadata(_path: &Path, _file: &File) -> Result<()> {
    Ok(())
}

fn replace(
    path: &Path,
    bytes: &[u8],
    original: Option<&str>,
    deadline: Option<tokio::time::Instant>,
    keep_metadata: bool,
) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|_| DISK)?;
    temp.write_all(bytes).map_err(|_| DISK)?;
    if keep_metadata {
        preserve_metadata(path, temp.as_file())?;
    }
    temp.as_file().sync_all().map_err(|_| DISK)?;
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
        false,
    )
}

pub(super) fn clear() -> Result<()> {
    fs::remove_file(FILE)
        .and_then(|()| File::open(DIR)?.sync_all())
        .map_err(|_| DISK)
}

fn environment_at(path: &Path) -> Result<String> {
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return Err(CHANGED);
    }
    fs::read_to_string(path).map_err(|_| CHANGED)
}

fn environment() -> Result<String> {
    environment_at(Path::new(".env"))
}

#[cfg(unix)]
fn check_environment_metadata() -> Result<()> {
    let temp = tempfile::NamedTempFile::new_in(".").map_err(|_| DISK)?;
    preserve_metadata(Path::new(".env"), temp.as_file())
}

#[cfg(not(unix))]
fn check_environment_metadata() -> Result<()> {
    Ok(())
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
            } else if value.starts_with('#') {
                0
            } else {
                value.find(char::is_whitespace).unwrap_or(value.len())
            };
            out.push_str(&line[..line.len() - value.len()]);
            out.push_str(&images[i]);
            // Without a space Compose reads the comment as part of the value.
            if value[end..].starts_with('#') {
                out.push(' ');
            }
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
        check_environment_metadata()?;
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
            replace(
                Path::new(".env"),
                next.as_bytes(),
                Some(&text),
                deadline,
                true,
            )?;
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

    #[test]
    fn a_comment_never_joins_the_image_reference() {
        let refs = ["a@sha256:1".into(), "b@sha256:2".into()];
        let back = ["c@sha256:3".into(), "d@sha256:4".into()];
        let text = "PREFIXD_IMAGE=\"old\"# pin\nPREFIXD_DASHBOARD_IMAGE= # release default\n";
        let next = render(text, &refs).unwrap();
        assert_eq!(
            next,
            "PREFIXD_IMAGE=a@sha256:1 # pin\nPREFIXD_DASHBOARD_IMAGE= b@sha256:2 # release default\n"
        );
        // Going back must reach the same text that the old pins were hashed from.
        assert_eq!(render(&next, &back).unwrap(), render(text, &back).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn env_replacement_keeps_mode_and_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        fs::write(&path, "POSTGRES_PASSWORD=seeded\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let before = fs::symlink_metadata(&path).unwrap();
        replace(&path, b"PREFIXD_IMAGE=new\n", None, None, true).unwrap();
        let after = fs::symlink_metadata(&path).unwrap();
        assert_eq!(after.mode() & 0o7777, 0o640);
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        assert_eq!(fs::read(&path).unwrap(), b"PREFIXD_IMAGE=new\n");
    }

    #[test]
    fn env_must_be_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::write(&real, "A=1\n").unwrap();
        let link = dir.path().join(".env");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        #[cfg(not(unix))]
        fs::copy(&real, &link).unwrap();
        #[cfg(unix)]
        assert!(environment_at(&link).is_err());
        assert!(environment_at(&dir.path().join("missing")).is_err());
        assert!(environment_at(dir.path()).is_err());
        assert_eq!(environment_at(&real).unwrap(), "A=1\n");
    }

    #[cfg(unix)]
    #[test]
    fn replacement_refuses_symlink_target_without_touching_it() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::write(&real, b"original").unwrap();
        let link = dir.path().join(".env");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(replace(&link, b"replacement", None, None, true).is_err());
        assert_eq!(fs::read(&real).unwrap(), b"original");
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
