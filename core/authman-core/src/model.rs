//! Public data types shared by the CLI and the Helper Apps.
//!
//! Per ADR 0003 none of these types has a field that can hold a token, key or
//! other secret value. Keep it that way: metadata only.

use std::fmt;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::Serialize;

/// Overall state of one provider (ADR 0002, section 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// A usable login session exists.
    Active,
    /// Tokens are cached, but local metadata says they have expired.
    Expired,
    /// The CLI is installed but has no login session.
    LoggedOut,
    /// Neither the CLI nor any of its credential files were found.
    NotInstalled,
    /// Could not be determined (see `ProviderReport::reason`).
    Unknown,
}

impl Status {
    /// True when there is something `logout` could clean up.
    pub fn has_session(self) -> bool {
        matches!(self, Status::Active | Status::Expired)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Status::Active => "active",
            Status::Expired => "expired",
            Status::LoggedOut => "logged_out",
            Status::NotInstalled => "not_installed",
            Status::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One login session found for a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct Session {
    /// Who is logged in: e-mail address, user name, or similar identifier.
    pub account: Option<String>,
    /// Where: profile, host, registry, tenant or subscription name.
    pub scope: Option<String>,
    /// When the cached credential expires, if known.
    pub expires_at: Option<DateTime<Utc>>,
    /// True when local metadata shows this session has expired.
    pub expired: bool,
    /// The file the metadata was read from.
    pub source: Option<PathBuf>,
}

/// Status of one provider, as shown by `authman status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderReport {
    pub id: String,
    pub name: String,
    pub status: Status,
    /// Whether the provider's CLI binary was found on `PATH`.
    pub installed: bool,
    pub sessions: Vec<Session>,
    /// Result of `--verify` (the official CLI's status command), if it ran.
    pub verified: Option<bool>,
    /// Why the status is `Unknown`.
    pub reason: Option<String>,
    /// Extra hints, such as static keys authman does not manage.
    pub notes: Vec<String>,
}

impl ProviderReport {
    /// Derive the status from the sessions found.
    pub fn status_from(installed: bool, sessions: &[Session]) -> Status {
        if sessions.iter().any(|s| !s.expired) {
            Status::Active
        } else if !sessions.is_empty() {
            Status::Expired
        } else if installed {
            Status::LoggedOut
        } else {
            Status::NotInstalled
        }
    }
}

/// A command to run, shown verbatim in `--dry-run`. Never put secrets in args.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

impl CommandSpec {
    pub fn new<I, S>(program: &str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self { program: program.to_string(), args: args.into_iter().map(Into::into).collect() }
    }
}

impl fmt::Display for CommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.program)?;
        for a in &self.args {
            if a.is_empty() || a.contains(|c: char| c.is_whitespace() || "'\"$`\\".contains(c)) {
                write!(f, " '{}'", a.replace('\'', r"'\''"))?;
            } else {
                write!(f, " {a}")?;
            }
        }
        Ok(())
    }
}

/// What `logout` will do for one provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogoutPlan {
    pub id: String,
    pub name: String,
    /// Official logout commands, run in order.
    pub commands: Vec<CommandSpec>,
    /// Token files that exist now and would be deleted with `--force-local`.
    pub local_files: Vec<PathBuf>,
    /// Set when the official commands cannot run (e.g. the CLI is not installed).
    pub blocked: Option<String>,
}

/// Outcome of one logout command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepResult {
    pub command: String,
    pub success: bool,
    pub exit_code: Option<i32>,
    /// Failure reason from authman itself (spawn failure, timeout). The child's
    /// own output is never recorded because it may contain tokens (ADR 0003).
    pub error: Option<String>,
}

/// Outcome of `logout` for one provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogoutResult {
    pub id: String,
    pub name: String,
    pub steps: Vec<StepResult>,
    pub deleted_files: Vec<PathBuf>,
    pub delete_errors: Vec<String>,
    /// Status detected again after logout (ADR 0002: confirm nothing remains).
    pub remaining: Status,
    /// Set when nothing was run or deleted, with the reason (e.g. no session
    /// in local files, or the CLI is not installed without `--force-local`).
    pub skipped: Option<String>,
}

impl LogoutResult {
    /// Something was done and no session remains. A logout that did nothing
    /// is never reported as a success.
    pub fn success(&self) -> bool {
        self.skipped.is_none() && !self.remaining.has_session()
    }
}

/// A provider authman has seen logged in, with the targets it can log in to
/// again (ADR 0005). Holds no account names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KnownLogin {
    pub id: String,
    pub name: String,
    /// What a target is called, e.g. "Profile" or "Host".
    pub target_kind: String,
    /// Remembered targets. Empty: log in with the CLI's default.
    pub targets: Vec<String>,
    /// A live session is in the local files, so the provider cannot be
    /// forgotten as a whole until it is logged out. `None`: the files could
    /// not be read, so it is unknown and Forget is refused too.
    pub signed_in: Option<bool>,
    /// Targets of those live sessions; they cannot be forgotten either.
    pub signed_in_targets: Vec<String>,
}
