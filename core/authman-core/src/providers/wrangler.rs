//! Cloudflare Wrangler: OAuth tokens in `.wrangler/config/default.toml`.

use std::path::PathBuf;

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::env::Env;
use crate::model::{CommandSpec, Session};
use crate::provider::{DetectError, Detection, Provider};
use crate::util::{parse_time, read_toml};

pub struct Wrangler;

#[derive(Deserialize)]
struct Config {
    oauth_token: Option<IgnoredAny>,
    refresh_token: Option<IgnoredAny>,
    api_token: Option<IgnoredAny>,
    expiration_time: Option<String>,
}

impl Wrangler {
    /// Candidates in the order wrangler itself looks them up.
    fn candidates(env: &Env) -> Vec<PathBuf> {
        let mut c = Vec::new();
        if let Some(home) = env.var("WRANGLER_HOME") {
            c.push(PathBuf::from(home).join("config/default.toml"));
        }
        if cfg!(target_os = "macos") {
            c.push(env.home().join("Library/Preferences/.wrangler/config/default.toml"));
        }
        c.push(env.config_home().join(".wrangler/config/default.toml"));
        c.push(env.home().join(".wrangler/config/default.toml"));
        c
    }

    fn path(env: &Env) -> Option<PathBuf> {
        Self::candidates(env).into_iter().find(|p| p.exists())
    }
}

impl Provider for Wrangler {
    fn id(&self) -> &'static str {
        "wrangler"
    }
    fn name(&self) -> &'static str {
        "Cloudflare Wrangler"
    }
    fn binary(&self) -> &'static str {
        "wrangler"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let mut d = Detection::default();
        if let Some(path) = Self::path(env)
            && let Some(c) = read_toml::<Config>(&path)?
            && (c.oauth_token.is_some() || c.refresh_token.is_some() || c.api_token.is_some())
        {
            let access_expiry = c.expiration_time.as_deref().and_then(parse_time);
            let renewable = c.refresh_token.is_some() || c.api_token.is_some();
            d.sessions.push(Session {
                account: None,
                scope: c.api_token.is_some().then(|| "api token".into()),
                expires_at: if renewable { None } else { access_expiry },
                expired: !renewable && access_expiry.is_some_and(|e| e <= env.now()),
                source: Some(path),
            });
        }
        d.notes.extend(super::env_var_notes(env, &["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_KEY"]));
        Ok(d)
    }

    fn login_command(&self, _target: Option<&str>) -> CommandSpec {
        CommandSpec::new("wrangler", ["login"])
    }

    fn logout_commands(&self, _env: &Env, _sessions: &[Session]) -> Vec<CommandSpec> {
        vec![CommandSpec::new("wrangler", ["logout"])]
    }

    fn local_token_files(&self, env: &Env) -> Vec<PathBuf> {
        Self::path(env).into_iter().collect()
    }
}
