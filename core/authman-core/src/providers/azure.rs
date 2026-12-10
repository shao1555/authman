//! Azure CLI: MSAL token cache accounts, with subscription names from
//! `azureProfile.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::env::Env;
use crate::model::{CommandSpec, Session};
use crate::provider::{DetectError, Detection, Provider, VerifyCheck, VerifySpec};
use crate::util::read_json;

pub struct Azure;

#[derive(Deserialize)]
struct Profile {
    #[serde(default)]
    subscriptions: Vec<Subscription>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Subscription {
    name: Option<String>,
    #[serde(default)]
    is_default: bool,
    user: Option<SubUser>,
}

#[derive(Deserialize)]
struct SubUser {
    name: Option<String>,
}

/// Only account metadata and the count of refresh tokens are read.
#[derive(Deserialize)]
struct MsalCache {
    #[serde(rename = "Account", default)]
    account: BTreeMap<String, MsalAccount>,
    #[serde(rename = "RefreshToken", default)]
    refresh_token: BTreeMap<String, IgnoredAny>,
}

#[derive(Deserialize)]
struct MsalAccount {
    username: Option<String>,
}

impl Azure {
    fn dir(env: &Env) -> PathBuf {
        env.dir_from_var("AZURE_CONFIG_DIR", ".azure")
    }
}

impl Provider for Azure {
    fn id(&self) -> &'static str {
        "az"
    }
    fn name(&self) -> &'static str {
        "Azure CLI"
    }
    fn binary(&self) -> &'static str {
        "az"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let dir = Self::dir(env);
        let mut d = Detection::default();

        // username -> (default subscription name, any subscription name)
        let mut subs: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
        let profile_path = dir.join("azureProfile.json");
        if let Some(p) = read_json::<Profile>(&profile_path)? {
            for s in p.subscriptions {
                let Some(user) = s.user.and_then(|u| u.name) else { continue };
                let e = subs.entry(user).or_default();
                if s.is_default {
                    e.0 = s.name.clone();
                }
                if e.1.is_none() {
                    e.1 = s.name;
                }
            }
        }

        let cache_path = dir.join("msal_token_cache.json");
        let cache = read_json::<MsalCache>(&cache_path)?;
        let encrypted = dir.join("msal_token_cache.bin").exists();

        let (users, source, expired): (BTreeSet<String>, PathBuf, bool) = match cache {
            Some(c) => {
                (c.account.into_values().filter_map(|a| a.username).collect(), cache_path, c.refresh_token.is_empty())
            }
            // Encrypted cache (Windows) or no cache: fall back to the profile.
            None => (subs.keys().cloned().collect(), profile_path, !encrypted),
        };

        for user in users {
            let scope = subs.get(&user).and_then(|(def, any)| def.clone().or_else(|| any.clone()));
            d.sessions.push(Session {
                account: Some(user),
                scope,
                expires_at: None,
                expired,
                source: Some(source.clone()),
            });
        }
        d.notes.extend(super::env_var_notes(env, &["AZURE_CLIENT_SECRET"]));
        Ok(d)
    }

    fn verify(&self) -> Option<VerifySpec> {
        Some(VerifySpec {
            command: CommandSpec::new("az", ["account", "show", "--output", "none"]),
            check: VerifyCheck::ExitCode,
        })
    }

    fn login_command(&self, _target: Option<&str>) -> CommandSpec {
        CommandSpec::new("az", ["login"])
    }

    fn logout_commands(&self, _env: &Env, sessions: &[Session]) -> Vec<CommandSpec> {
        let users: BTreeSet<&str> = sessions.iter().filter_map(|s| s.account.as_deref()).collect();
        let mut cmds: Vec<CommandSpec> =
            users.into_iter().map(|u| CommandSpec::new("az", ["logout", "--username", u])).collect();
        // Drops subscriptions left over from accounts whose tokens are already gone.
        cmds.push(CommandSpec::new("az", ["account", "clear"]));
        cmds
    }

    fn local_token_files(&self, env: &Env) -> Vec<PathBuf> {
        let dir = Self::dir(env);
        [
            "msal_token_cache.json",
            "msal_token_cache.bin",
            "msal_http_cache.bin",
            "service_principal_entries.json",
            "service_principal_entries.bin",
            "azureProfile.json",
        ]
        .iter()
        .map(|f| dir.join(f))
        .collect()
    }
}
