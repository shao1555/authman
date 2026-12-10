//! The environment providers read from. Tests build one around a temporary
//! home directory so no real account is needed (ADR 0002).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};

#[derive(Debug, Clone)]
pub struct Env {
    home: PathBuf,
    vars: HashMap<String, String>,
    path: Vec<PathBuf>,
    /// Fixed clock for tests; `None` reads the system clock on every call.
    now: Option<DateTime<Utc>>,
}

impl Env {
    /// The real environment of the current process.
    pub fn from_system() -> Self {
        let vars: HashMap<String, String> =
            std::env::vars_os().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))).collect();
        let home = std::env::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        let path = absolute_dirs(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
        Self { home, vars, path, now: None }
    }

    /// An isolated environment for tests: no variables, empty `PATH`.
    pub fn for_home(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into(), vars: HashMap::new(), path: Vec::new(), now: None }
    }

    pub fn with_var(mut self, key: &str, value: &str) -> Self {
        self.vars.insert(key.to_string(), value.to_string());
        self
    }

    pub fn with_path(mut self, dirs: Vec<PathBuf>) -> Self {
        self.path = absolute_dirs(dirs);
        self
    }

    /// Append directories to `PATH`. GUI apps on macOS start with a minimal
    /// `PATH`, so the Helper App passes the user's login-shell `PATH` here.
    pub fn with_extra_path(mut self, dirs: impl IntoIterator<Item = PathBuf>) -> Self {
        for d in absolute_dirs(dirs) {
            if !self.path.contains(&d) {
                self.path.push(d);
            }
        }
        self
    }

    pub fn with_now(mut self, now: DateTime<Utc>) -> Self {
        self.now = Some(now);
        self
    }

    /// Directories searched for CLIs, also passed to them as `PATH`.
    pub fn search_path(&self) -> &[PathBuf] {
        &self.path
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn now(&self) -> DateTime<Utc> {
        self.now.unwrap_or_else(Utc::now)
    }

    /// A non-empty environment variable.
    pub fn var(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str).filter(|v| !v.is_empty())
    }

    pub fn has_var(&self, key: &str) -> bool {
        self.var(key).is_some()
    }

    /// A directory from an environment variable, or `default` under home.
    pub fn dir_from_var(&self, key: &str, default: &str) -> PathBuf {
        match self.var(key) {
            Some(v) => self.expand(v),
            None => self.home.join(default),
        }
    }

    /// `$XDG_CONFIG_HOME`, or `~/.config` (also on macOS, as most CLIs do).
    pub fn config_home(&self) -> PathBuf {
        self.dir_from_var("XDG_CONFIG_HOME", ".config")
    }

    /// Where authman keeps its own state (ADR 0005): `$AUTHMAN_STATE_DIR`, or
    /// `~/Library/Application Support/authman` on macOS, or
    /// `$XDG_STATE_HOME/authman` (`~/.local/state/authman`) elsewhere.
    pub fn state_dir(&self) -> PathBuf {
        if let Some(d) = self.var("AUTHMAN_STATE_DIR") {
            return self.expand(d);
        }
        if cfg!(target_os = "macos") {
            self.home.join("Library/Application Support/authman")
        } else {
            self.dir_from_var("XDG_STATE_HOME", ".local/state").join("authman")
        }
    }

    fn expand(&self, v: &str) -> PathBuf {
        match v.strip_prefix("~/") {
            Some(rest) => self.home.join(rest),
            None => PathBuf::from(v),
        }
    }

    /// Look a binary up on `PATH`.
    pub fn find_binary(&self, name: &str) -> Option<PathBuf> {
        let exts: &[&str] = if cfg!(windows) { &[".exe", ".cmd", ".bat", ""] } else { &[""] };
        self.path
            .iter()
            .find_map(|dir| exts.iter().map(|ext| dir.join(format!("{name}{ext}"))).find(|p| is_executable(p)))
    }
}

/// Resolve relative `PATH` entries (including an empty one, meaning the
/// current directory) against the current directory now. Commands run in a
/// scratch directory, where a relative entry would point somewhere else, both
/// for finding the CLI and for the `PATH` it is given.
fn absolute_dirs(dirs: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    let cwd = std::env::current_dir().ok();
    dirs.into_iter().filter_map(|d| if d.is_absolute() { Some(d) } else { cwd.as_ref().map(|c| c.join(&d)) }).collect()
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.metadata().map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}
