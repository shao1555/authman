//! The `Provider` trait. One implementation per CLI (ADR 0002, section 4).

use std::path::{Path, PathBuf};

use crate::env::Env;
use crate::model::{CommandSpec, Session};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum DetectError {
    #[error("cannot read {}: {message}", path.display())]
    Io { path: PathBuf, message: String },
    /// The parser's own message is dropped on purpose (it may quote secrets).
    #[error("unrecognized format: {}", path.display())]
    Format { path: PathBuf },
}

impl DetectError {
    pub fn io(path: &Path, e: &std::io::Error) -> Self {
        Self::Io { path: path.to_path_buf(), message: e.kind().to_string() }
    }
}

/// What passive detection found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Detection {
    pub sessions: Vec<Session>,
    pub notes: Vec<String>,
}

/// How to read the result of a `--verify` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyCheck {
    /// Exit code 0 means logged in.
    ExitCode,
    /// Exit code 0 and non-empty stdout mean logged in. Stdout is inspected
    /// in memory only and never stored or printed.
    NonEmptyStdout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifySpec {
    pub command: CommandSpec,
    pub check: VerifyCheck,
}

pub trait Provider: Send + Sync {
    /// Stable identifier used on the command line and in JSON (`gcloud`).
    fn id(&self) -> &'static str;
    /// Human-readable name (`Google Cloud CLI`).
    fn name(&self) -> &'static str;
    /// The CLI binary looked up on `PATH`.
    fn binary(&self) -> &'static str;

    /// Passive detection: read local files only. No processes, no network.
    fn detect(&self, env: &Env) -> Result<Detection, DetectError>;

    /// The official status command for `--verify`, if a safe one exists
    /// (one that never prints a token).
    fn verify(&self) -> Option<VerifySpec> {
        None
    }

    /// The official logout commands for the sessions found.
    fn logout_commands(&self, env: &Env, sessions: &[Session]) -> Vec<CommandSpec>;

    /// Token / session files deleted by `--force-local`. Never list
    /// configuration files such as `~/.aws/config` (ADR 0002, section 3).
    fn local_token_files(&self, _env: &Env) -> Vec<PathBuf> {
        Vec::new()
    }

    /// What a login target is called in menus: "Profile", "Host", "Registry".
    fn login_target_kind(&self) -> &'static str {
        "Target"
    }

    /// Login targets to remember for the sessions found (ADR 0005), such as
    /// AWS profiles or gh hosts. Never account names. Empty means the
    /// provider has a single login with no target.
    fn login_targets(&self, _env: &Env, _sessions: &[Session]) -> Vec<String> {
        Vec::new()
    }

    /// The official interactive login command, for `target` or for the CLI's
    /// default when `None`. Run in a terminal: it prompts or opens a browser.
    fn login_command(&self, target: Option<&str>) -> CommandSpec;
}
