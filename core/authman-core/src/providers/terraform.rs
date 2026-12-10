//! Terraform: API tokens saved by `terraform login`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::env::Env;
use crate::model::{CommandSpec, Session};
use crate::provider::{DetectError, Detection, Provider};
use crate::util::read_json;

pub struct Terraform;

#[derive(Deserialize)]
struct CredentialsFile {
    #[serde(default)]
    credentials: BTreeMap<String, IgnoredAny>,
}

impl Terraform {
    fn path(env: &Env) -> PathBuf {
        if cfg!(windows)
            && let Some(appdata) = env.var("APPDATA")
        {
            return PathBuf::from(appdata).join("terraform.d/credentials.tfrc.json");
        }
        env.home().join(".terraform.d/credentials.tfrc.json")
    }
}

impl Provider for Terraform {
    fn id(&self) -> &'static str {
        "terraform"
    }
    fn name(&self) -> &'static str {
        "Terraform"
    }
    fn binary(&self) -> &'static str {
        "terraform"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let path = Self::path(env);
        let mut d = Detection::default();
        if let Some(f) = read_json::<CredentialsFile>(&path)? {
            for host in f.credentials.into_keys() {
                d.sessions.push(Session { scope: Some(host), source: Some(path.clone()), ..Default::default() });
            }
        }
        d.notes.extend(super::env_var_notes(env, &["TF_TOKEN_app_terraform_io"]));
        Ok(d)
    }

    fn login_target_kind(&self) -> &'static str {
        "Host"
    }

    fn login_targets(&self, _env: &Env, sessions: &[Session]) -> Vec<String> {
        sessions.iter().filter_map(|s| s.scope.clone()).collect()
    }

    fn login_command(&self, target: Option<&str>) -> CommandSpec {
        let mut args: Vec<&str> = vec!["login"];
        if let Some(t) = target {
            args.extend([t]);
        }
        CommandSpec::new("terraform", args)
    }

    fn logout_commands(&self, _env: &Env, sessions: &[Session]) -> Vec<CommandSpec> {
        sessions
            .iter()
            .filter_map(|s| s.scope.as_deref())
            .map(|host| CommandSpec::new("terraform", ["logout", host]))
            .collect()
    }

    fn local_token_files(&self, env: &Env) -> Vec<PathBuf> {
        vec![Self::path(env)]
    }
}
