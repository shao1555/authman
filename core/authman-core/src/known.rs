//! The list of logins authman has seen (ADR 0005): provider ids and login
//! targets such as AWS profile names. No account names, no secrets.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const VERSION: u32 = 1;
const FILE_NAME: &str = "known-logins.json";
const MAX_TARGET_LEN: usize = 200;

/// A target is typed into a shell as one argument, so allow only characters
/// found in profile names, host names and registry URLs, and never a leading
/// `-` (it would be read as an option).
pub fn valid_target(t: &str) -> bool {
    let mut chars = t.chars();
    t.len() <= MAX_TARGET_LEN
        && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || "._-@+:/=~".contains(c))
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct KnownLogins {
    version: u32,
    #[serde(default)]
    providers: BTreeMap<String, Entry>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    #[serde(default)]
    pub targets: BTreeSet<String>,
}

impl KnownLogins {
    pub fn path(state_dir: &Path) -> PathBuf {
        state_dir.join(FILE_NAME)
    }

    /// Load the list. A missing file is empty. Unknown versions and invalid
    /// targets are dropped rather than trusted.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("cannot read {}: {}", path.display(), e.kind())),
        };
        let mut known: Self =
            serde_json::from_str(&text).map_err(|_| format!("unrecognized format: {}", path.display()))?;
        if known.version != VERSION {
            return Ok(Self::default());
        }
        for e in known.providers.values_mut() {
            e.targets.retain(|t| valid_target(t));
        }
        Ok(known)
    }

    /// Write atomically, readable by the owner only.
    pub fn save(&mut self, path: &Path) -> std::io::Result<()> {
        self.version = VERSION;
        let dir = path.parent().unwrap_or(Path::new("."));
        create_private_dir(dir)?;
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = open_private(&tmp)?;
            f.write_all(serde_json::to_string_pretty(self).expect("serializable").as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.providers.get(id)
    }

    /// Record a provider and its targets. True when something was added.
    pub fn add(&mut self, id: &str, targets: impl IntoIterator<Item = String>) -> bool {
        let new = !self.providers.contains_key(id);
        let entry = self.providers.entry(id.to_string()).or_default();
        let before = entry.targets.len();
        entry.targets.extend(targets.into_iter().filter(|t| valid_target(t)));
        new || entry.targets.len() != before
    }

    /// Forget one target, or the whole provider when `target` is `None`.
    pub fn remove(&mut self, id: &str, target: Option<&str>) -> bool {
        match target {
            None => self.providers.remove(id).is_some(),
            Some(t) => self.providers.get_mut(id).is_some_and(|e| e.targets.remove(t)),
        }
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)
}

#[cfg(not(unix))]
fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(path)
}

#[cfg(test)]
mod tests {
    use super::valid_target;

    #[test]
    fn targets_are_safe_shell_words() {
        for ok in ["default", "dev-admin", "github.com", "https://registry.npmjs.org/", "a_b.c@d+e:1/f=g~h"] {
            assert!(valid_target(ok), "{ok}");
        }
        for bad in ["", "-x", "--profile", "a b", "a;b", "a'b", "$(x)", "a`b", "a\nb", "é", &"a".repeat(201)] {
            assert!(!valid_target(bad), "{bad:?}");
        }
    }
}
