//! AWS CLI: IAM Identity Center (SSO) token cache and cached role credentials.
//!
//! Static access keys in `~/.aws/credentials` are reported as a note only;
//! that file is configuration and is never touched (ADR 0002, section 3).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::env::Env;
use crate::model::{CommandSpec, Session};
use crate::provider::{DetectError, Detection, Provider};
use crate::util::{ini_entries, json_files, parse_time, read_json, read_text};

pub struct Aws;

/// `~/.aws/sso/cache/*.json`. Client registration files have no `startUrl`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SsoToken {
    start_url: Option<String>,
    expires_at: Option<String>,
    access_token: Option<IgnoredAny>,
}

/// `~/.aws/cli/cache/*.json`: temporary role credentials.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RoleCache {
    credentials: Option<RoleCredentials>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RoleCredentials {
    expiration: Option<String>,
    account_id: Option<String>,
}

impl Aws {
    fn aws_dir(env: &Env) -> PathBuf {
        env.home().join(".aws")
    }

    fn config_file(env: &Env) -> PathBuf {
        env.var("AWS_CONFIG_FILE").map(PathBuf::from).unwrap_or_else(|| Self::aws_dir(env).join("config"))
    }

    fn credentials_file(env: &Env) -> PathBuf {
        env.var("AWS_SHARED_CREDENTIALS_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| Self::aws_dir(env).join("credentials"))
    }

    /// Start URL -> names of the `sso-session` / profile sections using it.
    fn session_names(env: &Env) -> Result<BTreeMap<String, Vec<String>>, DetectError> {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(text) = read_text(&Self::config_file(env))? {
            for (section, _, url) in ini_entries(&text, |k| k == "sso_start_url", true) {
                let name =
                    section.strip_prefix("sso-session ").or(section.strip_prefix("profile ")).unwrap_or(&section);
                map.entry(url.unwrap_or_default()).or_default().push(name.to_string());
            }
        }
        Ok(map)
    }
}

impl Provider for Aws {
    fn id(&self) -> &'static str {
        "aws"
    }
    fn name(&self) -> &'static str {
        "AWS CLI"
    }
    fn binary(&self) -> &'static str {
        "aws"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let now = env.now();
        let names = Self::session_names(env)?;
        let mut d = Detection::default();

        for path in json_files(&Self::aws_dir(env).join("sso/cache"))? {
            let Some(t) = read_json::<SsoToken>(&path)? else { continue };
            let (Some(url), Some(_)) = (t.start_url, t.access_token) else { continue };
            let expires_at = t.expires_at.as_deref().and_then(parse_time);
            d.sessions.push(Session {
                scope: Some(names.get(&url).map(|n| n.join(", ")).unwrap_or_else(|| url.clone())),
                account: Some(url),
                expired: expires_at.is_some_and(|e| e <= now),
                expires_at,
                source: Some(path),
            });
        }

        for path in json_files(&Self::aws_dir(env).join("cli/cache"))? {
            let Some(RoleCache { credentials: Some(c) }) = read_json::<RoleCache>(&path)? else { continue };
            let expires_at = c.expiration.as_deref().and_then(parse_time);
            d.sessions.push(Session {
                account: c.account_id,
                scope: Some("cached role credentials".into()),
                expired: expires_at.is_none_or(|e| e <= now),
                expires_at,
                source: Some(path),
            });
        }

        if let Some(text) = read_text(&Self::credentials_file(env))? {
            let profiles: Vec<String> =
                ini_entries(&text, |k| k == "aws_access_key_id", false).into_iter().map(|(s, _, _)| s).collect();
            if !profiles.is_empty() {
                d.notes.push(format!(
                    "static access keys in profiles [{}] are not managed by authman",
                    profiles.join(", ")
                ));
            }
        }
        d.notes.extend(super::env_var_notes(env, &["AWS_ACCESS_KEY_ID", "AWS_SESSION_TOKEN"]));
        Ok(d)
    }

    fn logout_commands(&self, _env: &Env, _sessions: &[Session]) -> Vec<CommandSpec> {
        // Removes all cached SSO tokens and the role credentials derived from them.
        vec![CommandSpec::new("aws", ["sso", "logout"])]
    }

    fn local_token_files(&self, env: &Env) -> Vec<PathBuf> {
        let dir = Self::aws_dir(env);
        let mut files = json_files(&dir.join("sso/cache")).unwrap_or_default();
        files.extend(json_files(&dir.join("cli/cache")).unwrap_or_default());
        files
    }
}
