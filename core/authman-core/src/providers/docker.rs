//! Docker: registries in `config.json` `auths`. With a credential store the
//! entries are empty and secrets stay in the keychain. `config.json` is
//! configuration, so `--force-local` deletes nothing here.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::env::Env;
use crate::model::{CommandSpec, Session};
use crate::provider::{DetectError, Detection, Provider};
use crate::util::read_json;

pub struct Docker;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Config {
    #[serde(default)]
    auths: BTreeMap<String, IgnoredAny>,
    creds_store: Option<String>,
}

impl Docker {
    fn path(env: &Env) -> PathBuf {
        env.dir_from_var("DOCKER_CONFIG", ".docker").join("config.json")
    }
}

impl Provider for Docker {
    fn id(&self) -> &'static str {
        "docker"
    }
    fn name(&self) -> &'static str {
        "Docker"
    }
    fn binary(&self) -> &'static str {
        "docker"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let path = Self::path(env);
        let mut d = Detection::default();
        if let Some(c) = read_json::<Config>(&path)? {
            for registry in c.auths.into_keys() {
                d.sessions.push(Session { scope: Some(registry), source: Some(path.clone()), ..Default::default() });
            }
            if c.creds_store.is_none() && !d.sessions.is_empty() {
                d.notes.push("credentials are stored in config.json without a credential store".into());
            }
        }
        Ok(d)
    }

    fn login_target_kind(&self) -> &'static str {
        "Registry"
    }

    fn login_targets(&self, _env: &Env, sessions: &[Session]) -> Vec<String> {
        sessions.iter().filter_map(|s| s.scope.clone()).collect()
    }

    fn login_command(&self, target: Option<&str>) -> CommandSpec {
        let mut args: Vec<&str> = vec!["login"];
        if let Some(t) = target {
            args.extend([t]);
        }
        CommandSpec::new("docker", args)
    }

    fn logout_commands(&self, _env: &Env, sessions: &[Session]) -> Vec<CommandSpec> {
        sessions.iter().filter_map(|s| s.scope.as_deref()).map(|r| CommandSpec::new("docker", ["logout", r])).collect()
    }
}
