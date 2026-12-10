//! uniffi bindings of `authman-core` for the Helper Apps (ADR 0001).
//!
//! The types here mirror `authman_core::model` with FFI-friendly field types
//! (paths as strings, times as `SystemTime`). Like the core types, none of
//! them can hold a secret value (ADR 0003).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use authman_core::{self as core, Authman, Env, LogoutOptions, StatusOptions};

uniffi::setup_scaffolding!();

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Status {
    Active,
    Expired,
    LoggedOut,
    NotInstalled,
    Unknown,
}

impl From<core::Status> for Status {
    fn from(s: core::Status) -> Self {
        match s {
            core::Status::Active => Status::Active,
            core::Status::Expired => Status::Expired,
            core::Status::LoggedOut => Status::LoggedOut,
            core::Status::NotInstalled => Status::NotInstalled,
            core::Status::Unknown => Status::Unknown,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Session {
    pub account: Option<String>,
    pub scope: Option<String>,
    pub expires_at: Option<SystemTime>,
    pub expired: bool,
    pub source: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ProviderReport {
    pub id: String,
    pub name: String,
    pub status: Status,
    pub installed: bool,
    pub sessions: Vec<Session>,
    pub verified: Option<bool>,
    pub reason: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    /// Shell-quoted form for display.
    pub display: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LogoutPlan {
    pub id: String,
    pub name: String,
    pub commands: Vec<CommandSpec>,
    pub local_files: Vec<String>,
    pub blocked: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct StepResult {
    pub command: String,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LogoutResult {
    pub id: String,
    pub name: String,
    pub steps: Vec<StepResult>,
    pub deleted_files: Vec<String>,
    pub delete_errors: Vec<String>,
    pub remaining: Status,
    pub success: bool,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AuthmanError {
    #[error("{message}")]
    InvalidArgument { message: String },
}

fn path_str(p: &std::path::Path) -> String {
    p.to_string_lossy().into_owned()
}

impl From<core::Session> for Session {
    fn from(s: core::Session) -> Self {
        Self {
            account: s.account,
            scope: s.scope,
            expires_at: s.expires_at.map(SystemTime::from),
            expired: s.expired,
            source: s.source.as_deref().map(path_str),
        }
    }
}

impl From<core::ProviderReport> for ProviderReport {
    fn from(r: core::ProviderReport) -> Self {
        Self {
            id: r.id,
            name: r.name,
            status: r.status.into(),
            installed: r.installed,
            sessions: r.sessions.into_iter().map(Into::into).collect(),
            verified: r.verified,
            reason: r.reason,
            notes: r.notes,
        }
    }
}

impl From<core::LogoutPlan> for LogoutPlan {
    fn from(p: core::LogoutPlan) -> Self {
        Self {
            id: p.id,
            name: p.name,
            commands: p
                .commands
                .into_iter()
                .map(|c| CommandSpec { display: c.to_string(), program: c.program, args: c.args })
                .collect(),
            local_files: p.local_files.iter().map(|f| path_str(f)).collect(),
            blocked: p.blocked,
        }
    }
}

impl From<core::LogoutResult> for LogoutResult {
    fn from(r: core::LogoutResult) -> Self {
        Self {
            success: r.success(),
            id: r.id,
            name: r.name,
            steps: r
                .steps
                .into_iter()
                .map(|s| StepResult { command: s.command, success: s.success, exit_code: s.exit_code, error: s.error })
                .collect(),
            deleted_files: r.deleted_files.iter().map(|f| path_str(f)).collect(),
            delete_errors: r.delete_errors,
            remaining: r.remaining.into(),
        }
    }
}

/// Entry point for the Helper Apps. Every method blocks (logout runs child
/// processes), so call them off the main thread.
#[derive(uniffi::Object)]
pub struct AuthmanClient {
    inner: Authman,
}

#[uniffi::export]
impl AuthmanClient {
    /// `extra_path`: directories appended to `PATH` when looking up CLIs,
    /// e.g. the user's login-shell `PATH` (ADR 0004).
    #[uniffi::constructor]
    pub fn new(extra_path: Vec<String>) -> Arc<Self> {
        let env = Env::from_system().with_extra_path(extra_path.into_iter().map(PathBuf::from));
        Arc::new(Self { inner: Authman::with(env, core::providers::builtin()) })
    }

    pub fn status(&self, verify: bool) -> Vec<ProviderReport> {
        self.inner.status(StatusOptions { verify }).into_iter().map(Into::into).collect()
    }

    /// Plans for the given ids, or for every provider with a session when empty.
    pub fn plan_logout(&self, ids: Vec<String>) -> Result<Vec<LogoutPlan>, AuthmanError> {
        self.inner
            .plan_logout(&ids)
            .map(|plans| plans.into_iter().map(Into::into).collect())
            .map_err(|message| AuthmanError::InvalidArgument { message })
    }

    /// Log out of the given providers (every provider with a session when
    /// empty). Takes ids rather than plans so that commands and file paths
    /// always come from authman-core, never from the caller.
    pub fn logout(&self, ids: Vec<String>, force_local: bool) -> Result<Vec<LogoutResult>, AuthmanError> {
        let plans = self.inner.plan_logout(&ids).map_err(|message| AuthmanError::InvalidArgument { message })?;
        Ok(self.inner.execute_logout(&plans, LogoutOptions { force_local }).into_iter().map(Into::into).collect())
    }
}
