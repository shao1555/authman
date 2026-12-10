//! Stripe CLI: restricted keys per profile in `stripe/config.toml`. The file
//! also holds settings, so `--force-local` deletes nothing here.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::env::Env;
use crate::model::{CommandSpec, Session};
use crate::provider::{DetectError, Detection, Provider};
use crate::util::{parse_time, read_toml};

pub struct Stripe;

#[derive(Deserialize)]
struct Config {
    #[serde(flatten)]
    entries: BTreeMap<String, Entry>,
}

/// Top-level keys are either profile tables or plain settings.
#[derive(Deserialize)]
#[serde(untagged)]
enum Entry {
    Profile(Profile),
    Other(#[allow(dead_code)] IgnoredAny),
}

#[derive(Deserialize)]
struct Profile {
    display_name: Option<String>,
    account_id: Option<String>,
    test_mode_api_key: Option<IgnoredAny>,
    live_mode_api_key: Option<IgnoredAny>,
    test_mode_key_expires_at: Option<String>,
    live_mode_key_expires_at: Option<String>,
}

impl Stripe {
    fn path(env: &Env) -> PathBuf {
        env.config_home().join("stripe/config.toml")
    }
}

impl Provider for Stripe {
    fn id(&self) -> &'static str {
        "stripe"
    }
    fn name(&self) -> &'static str {
        "Stripe CLI"
    }
    fn binary(&self) -> &'static str {
        "stripe"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let path = Self::path(env);
        let mut d = Detection::default();
        let Some(c) = read_toml::<Config>(&path)? else { return Ok(d) };
        for (name, entry) in c.entries {
            let Entry::Profile(p) = entry else { continue };
            if p.test_mode_api_key.is_none() && p.live_mode_api_key.is_none() {
                continue;
            }
            // The session lasts as long as the latest of the keys.
            let expires_at = [p.test_mode_key_expires_at, p.live_mode_key_expires_at]
                .into_iter()
                .flatten()
                .filter_map(|s| parse_time(&s))
                .max();
            d.sessions.push(Session {
                account: p.display_name.or(p.account_id),
                scope: Some(name),
                expired: expires_at.is_some_and(|e| e <= env.now()),
                expires_at,
                source: Some(path.clone()),
            });
        }
        d.notes.extend(super::env_var_notes(env, &["STRIPE_API_KEY"]));
        Ok(d)
    }

    fn login_target_kind(&self) -> &'static str {
        "Project"
    }

    fn login_targets(&self, _env: &Env, sessions: &[Session]) -> Vec<String> {
        sessions.iter().filter_map(|s| s.scope.clone()).collect()
    }

    fn login_command(&self, target: Option<&str>) -> CommandSpec {
        let mut args: Vec<&str> = vec!["login"];
        if let Some(t) = target {
            args.extend(["--project-name", t]);
        }
        CommandSpec::new("stripe", args)
    }

    fn logout_commands(&self, _env: &Env, _sessions: &[Session]) -> Vec<CommandSpec> {
        vec![CommandSpec::new("stripe", ["logout", "--all"])]
    }
}
