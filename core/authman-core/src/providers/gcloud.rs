//! Google Cloud CLI user credentials, and Application Default Credentials
//! as a separate provider (their logout commands differ).

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::env::Env;
use crate::model::{CommandSpec, Session};
use crate::provider::{DetectError, Detection, Provider, VerifyCheck, VerifySpec};
use crate::util::read_json;

fn config_dir(env: &Env) -> PathBuf {
    if let Some(v) = env.var("CLOUDSDK_CONFIG") {
        return PathBuf::from(v);
    }
    if cfg!(windows)
        && let Some(appdata) = env.var("APPDATA")
    {
        return PathBuf::from(appdata).join("gcloud");
    }
    env.config_home().join("gcloud")
}

pub struct Gcloud;

impl Gcloud {
    /// Account ids from `credentials.db`. Only the `account_id` column is
    /// selected; the credential blob is never read.
    fn accounts(path: &PathBuf) -> Result<Vec<String>, DetectError> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        let fmt = || DetectError::Format { path: path.clone() };
        let conn =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
                .map_err(|_| fmt())?;
        let mut stmt = conn.prepare("SELECT account_id FROM credentials ORDER BY account_id").map_err(|_| fmt())?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(|_| fmt())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|_| fmt())
    }

    fn legacy_accounts(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir.join("legacy_credentials"))
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .filter(|e| e.path().is_dir())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl Provider for Gcloud {
    fn id(&self) -> &'static str {
        "gcloud"
    }
    fn name(&self) -> &'static str {
        "Google Cloud CLI"
    }
    fn binary(&self) -> &'static str {
        "gcloud"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let dir = config_dir(env);
        let db = dir.join("credentials.db");
        let mut accounts = Self::accounts(&db)?;
        let legacy = Self::legacy_accounts(&dir);
        let mut d = Detection::default();
        for a in accounts.drain(..) {
            d.sessions.push(Session { account: Some(a), source: Some(db.clone()), ..Default::default() });
        }
        // Accounts that exist only as legacy credential directories.
        for a in legacy {
            if !d.sessions.iter().any(|s| s.account.as_deref() == Some(a.as_str())) {
                d.sessions.push(Session {
                    account: Some(a.clone()),
                    scope: Some("legacy credentials".into()),
                    source: Some(dir.join("legacy_credentials").join(&a)),
                    ..Default::default()
                });
            }
        }
        Ok(d)
    }

    fn verify(&self) -> Option<VerifySpec> {
        Some(VerifySpec {
            command: CommandSpec::new("gcloud", ["auth", "list", "--filter=status:ACTIVE", "--format=value(account)"]),
            check: VerifyCheck::NonEmptyStdout,
        })
    }

    fn login_command(&self, _target: Option<&str>) -> CommandSpec {
        CommandSpec::new("gcloud", ["auth", "login"])
    }

    fn logout_commands(&self, _env: &Env, _sessions: &[Session]) -> Vec<CommandSpec> {
        vec![CommandSpec::new("gcloud", ["auth", "revoke", "--all", "--quiet"])]
    }

    fn local_token_files(&self, env: &Env) -> Vec<PathBuf> {
        let dir = config_dir(env);
        vec![dir.join("credentials.db"), dir.join("access_tokens.db"), dir.join("legacy_credentials")]
    }
}

pub struct GcloudAdc;

#[derive(Deserialize)]
struct AdcFile {
    #[serde(rename = "type")]
    kind: Option<String>,
    account: Option<String>,
    client_email: Option<String>,
    refresh_token: Option<IgnoredAny>,
}

impl GcloudAdc {
    fn path(env: &Env) -> PathBuf {
        config_dir(env).join("application_default_credentials.json")
    }
}

impl Provider for GcloudAdc {
    fn id(&self) -> &'static str {
        "gcloud-adc"
    }
    fn name(&self) -> &'static str {
        "Google Application Default Credentials"
    }
    fn binary(&self) -> &'static str {
        "gcloud"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let path = Self::path(env);
        let mut d = Detection::default();
        if let Some(f) = read_json::<AdcFile>(&path)? {
            let has_credential = f.refresh_token.is_some() || f.kind.as_deref() != Some("authorized_user");
            d.sessions.push(Session {
                account: f.account.filter(|a| !a.is_empty()).or(f.client_email),
                scope: f.kind,
                expires_at: None,
                expired: !has_credential,
                source: Some(path),
            });
        }
        d.notes.extend(super::env_var_notes(env, &["GOOGLE_APPLICATION_CREDENTIALS"]));
        Ok(d)
    }

    fn login_command(&self, _target: Option<&str>) -> CommandSpec {
        CommandSpec::new("gcloud", ["auth", "application-default", "login"])
    }

    fn logout_commands(&self, _env: &Env, _sessions: &[Session]) -> Vec<CommandSpec> {
        vec![CommandSpec::new("gcloud", ["auth", "application-default", "revoke", "--quiet"])]
    }

    fn local_token_files(&self, env: &Env) -> Vec<PathBuf> {
        vec![Self::path(env)]
    }
}
