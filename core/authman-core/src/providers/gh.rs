//! GitHub CLI. `hosts.yml` lists hosts and users; tokens usually live in the
//! OS keychain, and when stored in the file they are never read.

use std::path::PathBuf;

use crate::env::Env;
use crate::model::{CommandSpec, Session};
use crate::provider::{DetectError, Detection, Provider, VerifyCheck, VerifySpec};
use crate::util::read_text;

pub struct Gh;

impl Gh {
    fn hosts_file(env: &Env) -> PathBuf {
        if let Some(d) = env.var("GH_CONFIG_DIR") {
            return PathBuf::from(d).join("hosts.yml");
        }
        env.config_home().join("gh/hosts.yml")
    }
}

/// `(host, user)` pairs from `hosts.yml`. A tiny line-based reader for the
/// fixed shape gh writes, so no value other than user names is kept:
///
/// ```yaml
/// github.com:
///     users:
///         octocat:
///             oauth_token: ...   # only with insecure storage
///     git_protocol: https
///     user: octocat
/// ```
pub(crate) fn parse_hosts(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut host: Option<String> = None;
    let mut users_indent: Option<usize> = None;
    let mut child_indent: Option<usize> = None;
    let push = |out: &mut Vec<(String, String)>, h: &Option<String>, u: &str| {
        let u = u.trim().trim_matches(|c| c == '"' || c == '\'');
        if let (Some(h), false) = (h, u.is_empty())
            && !out.iter().any(|(oh, ou)| oh == h && ou == u)
        {
            out.push((h.clone(), u.to_string()));
        }
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            host = trimmed.strip_suffix(':').map(|h| h.trim_matches(|c| c == '"' || c == '\'').to_string());
            users_indent = None;
            child_indent = None;
            continue;
        }
        if let Some(ui) = users_indent {
            if indent > ui {
                let ci = *child_indent.get_or_insert(indent);
                if indent == ci
                    && let Some((key, _)) = trimmed.split_once(':')
                {
                    push(&mut out, &host, key);
                }
                continue;
            }
            users_indent = None;
            child_indent = None;
        }
        if trimmed == "users:" {
            users_indent = Some(indent);
        } else if let Some(v) = trimmed.strip_prefix("user:") {
            push(&mut out, &host, v);
        }
    }
    out
}

impl Provider for Gh {
    fn id(&self) -> &'static str {
        "gh"
    }
    fn name(&self) -> &'static str {
        "GitHub CLI"
    }
    fn binary(&self) -> &'static str {
        "gh"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let path = Self::hosts_file(env);
        let mut d = Detection::default();
        if let Some(text) = read_text(&path)? {
            for (host, user) in parse_hosts(&text) {
                d.sessions.push(Session {
                    account: Some(user),
                    scope: Some(host),
                    source: Some(path.clone()),
                    ..Default::default()
                });
            }
        }
        d.notes.extend(super::env_var_notes(env, &["GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN"]));
        Ok(d)
    }

    fn verify(&self) -> Option<VerifySpec> {
        Some(VerifySpec { command: CommandSpec::new("gh", ["auth", "status"]), check: VerifyCheck::ExitCode })
    }

    fn login_target_kind(&self) -> &'static str {
        "Host"
    }

    fn login_targets(&self, _env: &Env, sessions: &[Session]) -> Vec<String> {
        sessions.iter().filter_map(|s| s.scope.clone()).collect()
    }

    fn login_command(&self, target: Option<&str>) -> CommandSpec {
        let mut args: Vec<&str> = vec!["auth", "login"];
        if let Some(t) = target {
            args.extend(["--hostname", t]);
        }
        CommandSpec::new("gh", args)
    }

    fn logout_commands(&self, _env: &Env, sessions: &[Session]) -> Vec<CommandSpec> {
        sessions
            .iter()
            .filter_map(|s| Some((s.scope.as_deref()?, s.account.as_deref()?)))
            .map(|(host, user)| CommandSpec::new("gh", ["auth", "logout", "--hostname", host, "--user", user]))
            .collect()
    }

    fn local_token_files(&self, env: &Env) -> Vec<PathBuf> {
        vec![Self::hosts_file(env)]
    }
}

#[cfg(test)]
mod tests {
    use super::parse_hosts;

    #[test]
    fn parses_multi_account_hosts() {
        let text = "github.com:\n    users:\n        alice:\n            oauth_token: gho_SECRET\n        bob:\n    git_protocol: https\n    user: alice\nghe.example.com:\n    user: carol\n    oauth_token: SECRET\n";
        assert_eq!(
            parse_hosts(text),
            vec![
                ("github.com".into(), "alice".into()),
                ("github.com".into(), "bob".into()),
                ("ghe.example.com".into(), "carol".into()),
            ]
        );
    }
}
