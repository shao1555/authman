//! Runs detection, `--verify` and logout across providers.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(not(unix))]
use std::sync::mpsc;
use std::time::Duration;

#[cfg(not(unix))]
use wait_timeout::ChildExt;

use crate::env::Env;
use crate::known::{KnownLogins, valid_target};
use crate::model::{CommandSpec, KnownLogin, LogoutPlan, LogoutResult, ProviderReport, Session, Status, StepResult};
use crate::provider::{DetectError, Provider, VerifyCheck};
use crate::providers;

const VERIFY_TIMEOUT: Duration = Duration::from_secs(20);
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(60);
/// How long to keep reading stdout after the child exits. A grandchild that
/// inherited the pipe must not keep us waiting for EOF.
const STDOUT_GRACE: Duration = Duration::from_secs(2);

/// Plan reason when a provider has no session in its local files, e.g. when
/// only `--verify` found a login backed by an environment variable.
pub const NO_SESSION: &str = "no login session in local credential files; nothing for authman to log out \
(credentials from environment variables or external stores are not managed by authman)";

#[derive(Debug, Clone, Copy, Default)]
pub struct StatusOptions {
    /// Also run each CLI's official status command (ADR 0002, section 2).
    pub verify: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LogoutOptions {
    /// Delete the provider's token files when the official command fails or
    /// is unavailable (ADR 0002, section 3).
    pub force_local: bool,
}

pub struct Authman {
    env: Env,
    providers: Vec<Box<dyn Provider>>,
}

impl Authman {
    /// The built-in providers against the real environment.
    pub fn new() -> Self {
        Self::with(Env::from_system(), providers::builtin())
    }

    pub fn with(env: Env, providers: Vec<Box<dyn Provider>>) -> Self {
        Self { env, providers }
    }

    pub fn env(&self) -> &Env {
        &self.env
    }

    pub fn providers(&self) -> impl Iterator<Item = &dyn Provider> {
        self.providers.iter().map(|p| p.as_ref())
    }

    pub fn provider(&self, id: &str) -> Option<&dyn Provider> {
        self.providers().find(|p| p.id() == id)
    }

    /// Status of every provider.
    pub fn status(&self, opts: StatusOptions) -> Vec<ProviderReport> {
        self.providers().map(|p| self.report(p, opts)).collect()
    }

    pub fn report(&self, p: &dyn Provider, opts: StatusOptions) -> ProviderReport {
        let installed = self.env.find_binary(p.binary()).is_some();
        let mut report = match p.detect(&self.env) {
            Ok(d) => ProviderReport {
                id: p.id().into(),
                name: p.name().into(),
                status: ProviderReport::status_from(installed, &d.sessions),
                installed,
                sessions: d.sessions,
                verified: None,
                reason: None,
                notes: d.notes,
            },
            Err(e) => ProviderReport {
                id: p.id().into(),
                name: p.name().into(),
                status: Status::Unknown,
                installed,
                sessions: Vec::new(),
                verified: None,
                reason: Some(e.to_string()),
                notes: Vec::new(),
            },
        };
        if opts.verify
            && installed
            && let Some(spec) = p.verify()
        {
            match self.run_verify(&spec.command, spec.check) {
                Ok(ok) => {
                    report.verified = Some(ok);
                    report.status = match (ok, report.status) {
                        (true, Status::LoggedOut | Status::Expired | Status::Unknown) => Status::Active,
                        (false, Status::Active) => Status::Expired,
                        (_, s) => s,
                    };
                }
                Err(e) => report.notes.push(format!("verify failed: {e}")),
            }
        }
        report
    }

    fn run_verify(&self, cmd: &CommandSpec, check: VerifyCheck) -> Result<bool, String> {
        let want_stdout = check == VerifyCheck::NonEmptyStdout;
        let (code, stdout_nonempty) = self.run(cmd, VERIFY_TIMEOUT, want_stdout)?;
        Ok(code == Some(0) && (!want_stdout || stdout_nonempty))
    }

    /// Plans for the given provider ids, or for every provider with a
    /// session when `ids` is empty.
    pub fn plan_logout(&self, ids: &[String]) -> Result<Vec<LogoutPlan>, String> {
        for id in ids {
            if self.provider(id).is_none() {
                return Err(format!("unknown provider: {id}"));
            }
        }
        let mut plans = Vec::new();
        for p in self.providers() {
            if !ids.is_empty() && !ids.iter().any(|i| i == p.id()) {
                continue;
            }
            let report = self.report(p, StatusOptions::default());
            if ids.is_empty() && !report.status.has_session() {
                continue;
            }
            let commands =
                if report.status.has_session() { p.logout_commands(&self.env, &report.sessions) } else { Vec::new() };
            // Files are only ever deleted while a session remains.
            let local_files = if report.status.has_session() {
                crate::util::existing(p.local_token_files(&self.env))
            } else {
                Vec::new()
            };
            let blocked = match (report.status, &report.reason) {
                (Status::Unknown, Some(reason)) => Some(format!("status could not be determined: {reason}")),
                (s, _) if !s.has_session() => Some(NO_SESSION.to_string()),
                _ if report.installed || commands.is_empty() => None,
                _ if local_files.is_empty() => Some(format!(
                    "`{}` is not on PATH, and authman has no token files it may delete for this provider",
                    p.binary()
                )),
                _ => Some(format!("`{}` is not on PATH; only --force-local can clean up", p.binary())),
            };
            plans.push(LogoutPlan { id: p.id().into(), name: p.name().into(), commands, local_files, blocked });
        }
        Ok(plans)
    }

    /// Run the plans, then detect again to confirm nothing remains.
    pub fn execute_logout(&self, plans: &[LogoutPlan], opts: LogoutOptions) -> Vec<LogoutResult> {
        plans
            .iter()
            .map(|plan| {
                let mut steps = Vec::new();
                if plan.blocked.is_none() {
                    for cmd in &plan.commands {
                        let step = match self.run(cmd, LOGOUT_TIMEOUT, false) {
                            Ok((code, _)) => StepResult {
                                command: cmd.to_string(),
                                success: code == Some(0),
                                exit_code: code,
                                error: None,
                            },
                            Err(e) => {
                                StepResult { command: cmd.to_string(), success: false, exit_code: None, error: Some(e) }
                            }
                        };
                        steps.push(step);
                    }
                }
                let p = self.provider(&plan.id).expect("plan for a known provider");
                let mut remaining = self.report(p, StatusOptions::default()).status;

                let (mut deleted_files, mut delete_errors) = (Vec::new(), Vec::new());
                if opts.force_local && remaining.has_session() {
                    for f in &plan.local_files {
                        match remove_path(f) {
                            Ok(true) => deleted_files.push(f.clone()),
                            Ok(false) => {}
                            Err(e) => delete_errors.push(format!("{}: {e}", f.display())),
                        }
                    }
                    remaining = self.report(p, StatusOptions::default()).status;
                }
                let skipped = (steps.is_empty() && deleted_files.is_empty())
                    .then(|| plan.blocked.clone().unwrap_or_else(|| "nothing to run".into()));
                LogoutResult {
                    id: plan.id.clone(),
                    name: plan.name.clone(),
                    steps,
                    deleted_files,
                    delete_errors,
                    remaining,
                    skipped,
                }
            })
            .collect()
    }

    /// The file listing logins authman has seen (ADR 0005).
    pub fn known_logins_path(&self) -> PathBuf {
        KnownLogins::path(&self.env.state_dir())
    }

    /// The login targets of the live sessions in `sessions`, or `None` when
    /// none is live. Only sessions found in local files count, not
    /// `--verify`, and expired ones do not: an expired session is not a new
    /// login.
    fn live_targets(&self, p: &dyn Provider, sessions: &[Session]) -> Option<Vec<String>> {
        let live: Vec<_> = sessions.iter().filter(|s| !s.expired).cloned().collect();
        (!live.is_empty()).then(|| p.login_targets(&self.env, &live))
    }

    /// Remember the providers with live sessions in `reports`, and their
    /// login targets (see `live_targets`). The file is written only when
    /// something new was seen.
    pub fn remember(&self, reports: &[ProviderReport]) -> Result<(), String> {
        let seen: Vec<(&'static str, Vec<String>)> = reports
            .iter()
            .filter_map(|r| {
                let p = self.provider(&r.id)?;
                Some((p.id(), self.live_targets(p, &r.sessions)?))
            })
            .collect();
        if seen.is_empty() {
            return Ok(());
        }
        KnownLogins::update(&self.known_logins_path(), |known| {
            let mut changed = false;
            for (id, targets) in seen {
                changed |= known.add(id, targets);
            }
            changed
        })
        .map(|_| ())
    }

    /// Logins authman has seen, in provider order. Each is checked against
    /// the local files: while a live session is there, the next status scan
    /// would remember it again, so it cannot be forgotten (`signed_in`).
    /// When the files cannot be read, `signed_in` is `None`: unknown, not
    /// logged out.
    pub fn known_logins(&self) -> Result<Vec<KnownLogin>, String> {
        let known = KnownLogins::load(&self.known_logins_path())?;
        Ok(self
            .providers()
            .filter_map(|p| {
                let entry = known.get(p.id())?;
                let live = self.local_live_targets(p).ok();
                Some(KnownLogin {
                    id: p.id().into(),
                    name: p.name().into(),
                    target_kind: p.login_target_kind().into(),
                    targets: entry.targets.iter().cloned().collect(),
                    signed_in: live.as_ref().map(Option::is_some),
                    signed_in_targets: live.flatten().unwrap_or_default(),
                })
            })
            .collect())
    }

    /// `live_targets` for the sessions in the provider's local files now.
    /// A failed scan is an error, never "no live session".
    fn local_live_targets(&self, p: &dyn Provider) -> Result<Option<Vec<String>>, DetectError> {
        Ok(self.live_targets(p, &p.detect(&self.env)?.sessions))
    }

    /// The official login command for a remembered provider and target. Only
    /// remembered targets are accepted, so callers cannot pass arbitrary
    /// arguments to the CLI.
    pub fn login_command(&self, id: &str, target: Option<&str>) -> Result<CommandSpec, String> {
        let p = self.provider(id).ok_or_else(|| format!("unknown provider: {id}"))?;
        let known = KnownLogins::load(&self.known_logins_path())?;
        let entry = known.get(id).ok_or_else(|| format!("authman has not seen a login for {id}"))?;
        if let Some(t) = target
            && !(valid_target(t) && entry.targets.contains(t))
        {
            return Err(format!("authman has not seen {} `{t}` for {id}", p.login_target_kind().to_lowercase()));
        }
        Ok(p.login_command(target))
    }

    /// Forget one remembered target, or the whole provider when `None`.
    /// Refused while a live session for it is in the local files, because
    /// the next status scan would remember it again: log out first. Also
    /// refused when the local files cannot be read, since authman cannot tell
    /// whether it is still logged in; the entry is left as it is.
    pub fn forget(&self, id: &str, target: Option<&str>) -> Result<bool, String> {
        if let Some(p) = self.provider(id)
            && let Some(live) = self.local_live_targets(p).map_err(|e| {
                format!("cannot tell whether {} is still logged in ({e}); nothing was forgotten", p.name())
            })?
        {
            match target {
                None => return Err(format!("{} is still logged in on this computer; log out first", p.name())),
                Some(t) if live.iter().any(|l| l == t) => {
                    return Err(format!(
                        "{} {} `{t}` is still logged in on this computer; log out first",
                        p.name(),
                        p.login_target_kind().to_lowercase()
                    ));
                }
                Some(_) => {}
            }
        }
        KnownLogins::update(&self.known_logins_path(), |known| known.remove(id, target))
    }

    /// Run an interactive command (a login) attached to this terminal, with
    /// the same search path as other commands. No timeout: the user is
    /// answering prompts or approving in a browser.
    pub fn run_interactive(&self, cmd: &CommandSpec) -> Result<Option<i32>, String> {
        let bin = self.env.find_binary(&cmd.program).ok_or_else(|| format!("`{}` not found on PATH", cmd.program))?;
        let mut command = Command::new(bin);
        if let Ok(path) = std::env::join_paths(self.env.search_path()) {
            command.env("PATH", path);
        }
        let status = command.args(&cmd.args).status().map_err(|e| format!("failed to start: {}", e.kind()))?;
        Ok(status.code())
    }

    /// Run a command with stdin closed. Its stderr is discarded and stdout is
    /// only checked for being non-empty (ADR 0003: may contain tokens).
    fn run(&self, cmd: &CommandSpec, timeout: Duration, want_stdout: bool) -> Result<(Option<i32>, bool), String> {
        let bin = self.env.find_binary(&cmd.program).ok_or_else(|| format!("`{}` not found on PATH", cmd.program))?;
        let mut command = Command::new(bin);
        // The child must see the same search path we used to find it, or an
        // `#!/usr/bin/env node` shebang fails under a GUI app's minimal PATH.
        if let Ok(path) = std::env::join_paths(self.env.search_path()) {
            command.env("PATH", path);
        }
        // A fresh working directory, removed when `scratch` drops: GUI apps run
        // in `/`, where CLIs that write a log to their working directory fail
        // (firebase-tools), and a project directory could change what a CLI
        // does (`.npmrc`, `.firebaserc`).
        let scratch = ScratchDir::new();
        command.current_dir(scratch.as_ref().map_or(self.env.home(), |d| d.path()));
        let mut child = command
            .args(&cmd.args)
            .stdin(Stdio::null())
            .stdout(if want_stdout { Stdio::piped() } else { Stdio::null() })
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to start: {}", e.kind()))?;

        let result = wait_and_peek(&mut child, timeout);
        drop(scratch);
        result
    }
}

/// An empty directory only the user can access, deleted on drop.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Option<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!("authman-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&path).ok().map(|_| Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Wait for the child, draining its stdout (if piped) without keeping it, and
/// report the exit code and whether stdout had any non-whitespace byte.
///
/// Everything happens on the calling thread with non-blocking reads, and the
/// pipe is closed before returning. A grandchild that inherited stdout can
/// keep the pipe open indefinitely; we stop reading `STDOUT_GRACE` after the
/// child exits, so nothing (thread or file descriptor) outlives this call.
#[cfg(unix)]
fn wait_and_peek(child: &mut std::process::Child, timeout: Duration) -> Result<(Option<i32>, bool), String> {
    use std::os::fd::AsRawFd;
    use std::time::Instant;

    const POLL: Duration = Duration::from_millis(20);
    let deadline = Instant::now() + timeout;
    let mut out = child.stdout.take();
    if let Some(o) = &out {
        set_nonblocking(o.as_raw_fd()).map_err(|e| e.kind().to_string())?;
    }
    let mut nonempty = false;
    let mut exited: Option<(Option<i32>, Instant)> = None;

    loop {
        if let Some(o) = out.as_mut() {
            match drain(o, &mut nonempty) {
                Drained::Eof => out = None,
                Drained::WouldBlock => {}
            }
        }
        if exited.is_none()
            && let Some(status) = child.try_wait().map_err(|e| e.kind().to_string())?
        {
            exited = Some((status.code(), Instant::now()));
        }
        match exited {
            // Done once stdout is closed, the answer is known, or the grace ends.
            Some((code, at)) if out.is_none() || nonempty || at.elapsed() >= STDOUT_GRACE => {
                return Ok((code, nonempty));
            }
            Some(_) => {}
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("timed out after {}s", timeout.as_secs()));
            }
            None => {}
        }
        std::thread::sleep(POLL);
    }
    // `out` is dropped (closed) on every return path.
}

#[cfg(unix)]
enum Drained {
    Eof,
    WouldBlock,
}

/// Read whatever is available, noting non-whitespace. Bytes are inspected in
/// a stack buffer and zeroed, never kept (ADR 0003).
#[cfg(unix)]
fn drain(out: &mut std::process::ChildStdout, nonempty: &mut bool) -> Drained {
    let mut buf = [0u8; 4096];
    // At most 1 MiB per call, so a child that writes nonstop cannot keep us
    // from checking the deadline.
    for _ in 0..256 {
        match out.read(&mut buf) {
            Ok(0) => return Drained::Eof,
            Ok(n) => {
                *nonempty |= buf[..n].iter().any(|b| !b.is_ascii_whitespace());
                buf[..n].fill(0);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Drained::WouldBlock,
            Err(_) => return Drained::Eof,
        }
    }
    Drained::WouldBlock
}

#[cfg(unix)]
fn set_nonblocking(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    // SAFETY: `fd` is a valid, open descriptor owned by the caller's ChildStdout.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Fallback without non-blocking pipes: a reader thread. The caller's wait is
/// bounded, but the thread can outlive it while a grandchild holds stdout.
#[cfg(not(unix))]
fn wait_and_peek(child: &mut std::process::Child, timeout: Duration) -> Result<(Option<i32>, bool), String> {
    let reader = child.stdout.take().map(|mut out| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            // Report on the first non-whitespace byte, then keep draining so
            // the child never blocks on a full pipe. A descendant holding the
            // pipe open must not delay or erase a result already seen.
            let mut buf = [0u8; 4096];
            let mut sent = false;
            while let Ok(n) = out.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if !sent && buf[..n].iter().any(|b| !b.is_ascii_whitespace()) {
                    let _ = tx.send(true);
                    sent = true;
                }
                buf[..n].fill(0);
            }
            if !sent {
                let _ = tx.send(false);
            }
        });
        rx
    });
    let status = match child.wait_timeout(timeout).map_err(|e| e.kind().to_string())? {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("timed out after {}s", timeout.as_secs()));
        }
    };
    let nonempty = reader.map(|rx| rx.recv_timeout(STDOUT_GRACE).unwrap_or(false)).unwrap_or(false);
    Ok((status.code(), nonempty))
}

impl Default for Authman {
    fn default() -> Self {
        Self::new()
    }
}

fn remove_path(p: &PathBuf) -> std::io::Result<bool> {
    let meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if meta.is_dir() {
        std::fs::remove_dir_all(p)?
    } else {
        std::fs::remove_file(p)?
    }
    Ok(true)
}
