//! npm: registry auth lines in the user `.npmrc`. The file is configuration,
//! so `--force-local` deletes nothing here.

use std::path::PathBuf;

use crate::env::Env;
use crate::model::{CommandSpec, Session};
use crate::provider::{DetectError, Detection, Provider, VerifyCheck, VerifySpec};
use crate::util::read_text;

pub struct Npm;

const AUTH_KEYS: [&str; 3] = [":_authToken", ":_auth", ":_password"];

impl Npm {
    fn path(env: &Env) -> PathBuf {
        env.var("NPM_CONFIG_USERCONFIG")
            .or(env.var("npm_config_userconfig"))
            .map(PathBuf::from)
            .unwrap_or_else(|| env.home().join(".npmrc"))
    }
}

/// `(registry url, value is an ${ENV} reference)` for each auth line. Only the
/// key and whether the value starts with `${` are looked at.
pub(crate) fn parse_npmrc(text: &str) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim();
        let Some(prefix) = AUTH_KEYS.iter().find_map(|k| key.strip_suffix(k)) else { continue };
        let Some(hostpath) = prefix.strip_prefix("//") else { continue };
        let url = format!("https://{hostpath}");
        let env_ref = value.trim().starts_with("${");
        if !out.iter().any(|(u, _)| *u == url) {
            out.push((url, env_ref));
        }
    }
    out
}

impl Provider for Npm {
    fn id(&self) -> &'static str {
        "npm"
    }
    fn name(&self) -> &'static str {
        "npm"
    }
    fn binary(&self) -> &'static str {
        "npm"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let path = Self::path(env);
        let mut d = Detection::default();
        let Some(text) = read_text(&path)? else { return Ok(d) };
        for (registry, env_ref) in parse_npmrc(&text) {
            if env_ref {
                d.notes.push(format!("{registry} reads its token from an environment variable"));
                continue;
            }
            d.sessions.push(Session { scope: Some(registry), source: Some(path.clone()), ..Default::default() });
        }
        Ok(d)
    }

    fn verify(&self) -> Option<VerifySpec> {
        // Checks the default registry only.
        Some(VerifySpec { command: CommandSpec::new("npm", ["whoami"]), check: VerifyCheck::NonEmptyStdout })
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
            args.extend(["--registry", t]);
        }
        CommandSpec::new("npm", args)
    }

    fn logout_commands(&self, _env: &Env, sessions: &[Session]) -> Vec<CommandSpec> {
        sessions
            .iter()
            .filter_map(|s| s.scope.as_deref())
            .map(|r| CommandSpec::new("npm", ["logout", "--registry", r]))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::parse_npmrc;

    #[test]
    fn finds_registries() {
        let text = "cafile=/x\n//registry.npmjs.org/:_authToken=npm_SECRET\n//npm.pkg.github.com/:_authToken=${GH_TOKEN}\n@x:registry=https://y/\n";
        assert_eq!(
            parse_npmrc(text),
            vec![("https://registry.npmjs.org/".into(), false), ("https://npm.pkg.github.com/".into(), true)]
        );
    }
}
