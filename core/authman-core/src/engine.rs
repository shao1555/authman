//! Runs detection, `--verify` and logout across providers.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use wait_timeout::ChildExt;

use crate::env::Env;
use crate::model::{CommandSpec, LogoutPlan, LogoutResult, ProviderReport, Status, StepResult};
use crate::provider::{Provider, VerifyCheck};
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
            let installed = report.installed;
            let commands =
                if report.status.has_session() { p.logout_commands(&self.env, &report.sessions) } else { Vec::new() };
            let blocked = if !report.status.has_session() {
                Some(NO_SESSION.to_string())
            } else if !installed && !commands.is_empty() {
                Some(format!("`{}` is not on PATH; only --force-local can clean up", p.binary()))
            } else {
                None
            };
            plans.push(LogoutPlan {
                id: p.id().into(),
                name: p.name().into(),
                commands,
                // Files are only ever deleted while a session remains.
                local_files: if report.status.has_session() {
                    crate::util::existing(p.local_token_files(&self.env))
                } else {
                    Vec::new()
                },
                blocked,
            });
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
        let mut child = command
            .args(&cmd.args)
            .stdin(Stdio::null())
            .stdout(if want_stdout { Stdio::piped() } else { Stdio::null() })
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to start: {}", e.kind()))?;

        let reader = child.stdout.take().map(|mut out| {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                // Stop at the first non-whitespace byte: that is all we need,
                // and it avoids holding the output (ADR 0003).
                let mut byte = [0u8; 1];
                let mut nonempty = false;
                while let Ok(1) = out.read(&mut byte) {
                    if !byte[0].is_ascii_whitespace() {
                        nonempty = true;
                        break;
                    }
                }
                let _ = tx.send(nonempty);
                // Keep draining so the child never blocks on a full pipe.
                let _ = std::io::copy(&mut out, &mut std::io::sink());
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
