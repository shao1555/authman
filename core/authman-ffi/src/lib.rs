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
    /// Set when nothing was run or deleted, with the reason.
    pub skipped: Option<String>,
    pub success: bool,
}

/// A provider authman has seen logged in (ADR 0005). No account names.
#[derive(Debug, Clone, uniffi::Record)]
pub struct KnownLogin {
    pub id: String,
    pub name: String,
    pub target_kind: String,
    /// Empty: log in with the CLI's default.
    pub targets: Vec<String>,
    /// Still logged in according to the local files: Forget the whole
    /// provider is refused until it is logged out. Null: the files could not
    /// be read, so it is unknown and every Forget is refused.
    pub signed_in: Option<bool>,
    /// Targets still logged in; Forget is refused for them.
    pub signed_in_targets: Vec<String>,
}

impl From<core::KnownLogin> for KnownLogin {
    fn from(k: core::KnownLogin) -> Self {
        Self {
            id: k.id,
            name: k.name,
            target_kind: k.target_kind,
            targets: k.targets,
            signed_in: k.signed_in,
            signed_in_targets: k.signed_in_targets,
        }
    }
}

/// Result of `AuthmanClient::status`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct StatusSnapshot {
    pub reports: Vec<ProviderReport>,
    pub known_logins: Vec<KnownLogin>,
    /// Why the list of seen logins could not be read or updated, if so.
    pub history_error: Option<String>,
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
            skipped: r.skipped,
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

    /// Status of every provider, and the logins authman has seen. Live
    /// sessions found in local files are remembered first (ADR 0005). A
    /// failure to read or update that list does not hide the status; it is
    /// returned in `history_error` for the app to show.
    pub fn status(&self, verify: bool) -> StatusSnapshot {
        let reports = self.inner.status(StatusOptions { verify });
        let mut errors: Vec<String> = Vec::new();
        if let Err(e) = self.inner.remember(&reports) {
            errors.push(e);
        }
        let known_logins = match self.inner.known_logins() {
            Ok(k) => k.into_iter().map(Into::into).collect(),
            Err(e) => {
                if !errors.contains(&e) {
                    errors.push(e);
                }
                Vec::new()
            }
        };
        StatusSnapshot {
            reports: reports.into_iter().map(Into::into).collect(),
            known_logins,
            history_error: (!errors.is_empty()).then(|| errors.join("; ")),
        }
    }

    /// Providers authman has seen logged in, with their remembered targets.
    pub fn known_logins(&self) -> Result<Vec<KnownLogin>, AuthmanError> {
        let known = self.inner.known_logins().map_err(|message| AuthmanError::InvalidArgument { message })?;
        Ok(known.into_iter().map(Into::into).collect())
    }

    /// The shell-quoted official login command for a remembered provider and
    /// target, to run in the user's terminal. Unremembered targets are refused.
    pub fn login_command(&self, id: String, target: Option<String>) -> Result<String, AuthmanError> {
        self.inner
            .login_command(&id, target.as_deref())
            .map(|c| c.to_string())
            .map_err(|message| AuthmanError::InvalidArgument { message })
    }

    /// Forget a remembered target, or the whole provider when `target` is null.
    pub fn forget_login(&self, id: String, target: Option<String>) -> Result<(), AuthmanError> {
        self.inner
            .forget(&id, target.as_deref())
            .map(|_| ())
            .map_err(|message| AuthmanError::InvalidArgument { message })
    }

    /// Plan a logout for the given ids (every provider with a session when
    /// empty). Show `LogoutRequest::plans()` to the user, then pass the same
    /// request to `execute_logout`.
    pub fn prepare_logout(&self, ids: Vec<String>) -> Result<Arc<LogoutRequest>, AuthmanError> {
        let plans = self.inner.plan_logout(&ids).map_err(|message| AuthmanError::InvalidArgument { message })?;
        Ok(Arc::new(LogoutRequest { plans }))
    }

    /// Run exactly the plans in `request`: the ones the user confirmed, not a
    /// fresh plan that may include sessions signed in since.
    pub fn execute_logout(&self, request: Arc<LogoutRequest>, force_local: bool) -> Vec<LogoutResult> {
        self.inner.execute_logout(&request.plans, LogoutOptions { force_local }).into_iter().map(Into::into).collect()
    }
}

/// A logout plan held in Rust. It has no constructor on the foreign side, so
/// the commands it runs and the files it deletes always come from
/// authman-core (ADR 0003), and the caller can only read them.
#[derive(uniffi::Object)]
pub struct LogoutRequest {
    plans: Vec<core::LogoutPlan>,
}

#[uniffi::export]
impl LogoutRequest {
    pub fn plans(&self) -> Vec<LogoutPlan> {
        self.plans.iter().cloned().map(Into::into).collect()
    }
}
