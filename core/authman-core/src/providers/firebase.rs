//! Firebase CLI: `configstore/firebase-tools.json`. The file also holds
//! unrelated settings, so `--force-local` deletes nothing here.

use std::path::PathBuf;

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::env::Env;
use crate::model::{CommandSpec, Session};
use crate::provider::{DetectError, Detection, Provider};
use crate::util::{from_millis, read_json};

pub struct Firebase;

#[derive(Deserialize)]
struct Store {
    user: Option<User>,
    tokens: Option<Tokens>,
}

#[derive(Deserialize)]
struct User {
    email: Option<String>,
}

#[derive(Deserialize)]
struct Tokens {
    expires_at: Option<i64>,
    refresh_token: Option<IgnoredAny>,
}

impl Firebase {
    fn path(env: &Env) -> PathBuf {
        env.config_home().join("configstore/firebase-tools.json")
    }
}

impl Provider for Firebase {
    fn id(&self) -> &'static str {
        "firebase"
    }
    fn name(&self) -> &'static str {
        "Firebase CLI"
    }
    fn binary(&self) -> &'static str {
        "firebase"
    }

    fn detect(&self, env: &Env) -> Result<Detection, DetectError> {
        let path = Self::path(env);
        let mut d = Detection::default();
        let Some(store) = read_json::<Store>(&path)? else { return Ok(d) };
        let email = store.user.and_then(|u| u.email);
        let (has_refresh, access_expiry) = match store.tokens {
            Some(t) => (t.refresh_token.is_some(), t.expires_at.and_then(from_millis)),
            None => (false, None),
        };
        if email.is_some() || has_refresh {
            // A refresh token keeps the login alive past the access token's expiry.
            let expired = !has_refresh && access_expiry.is_none_or(|e| e <= env.now());
            d.sessions.push(Session {
                account: email,
                scope: None,
                expires_at: if has_refresh { None } else { access_expiry },
                expired,
                source: Some(path),
            });
        }
        d.notes.extend(super::env_var_notes(env, &["FIREBASE_TOKEN"]));
        Ok(d)
    }

    fn login_command(&self, _target: Option<&str>) -> CommandSpec {
        CommandSpec::new("firebase", ["login"])
    }

    fn logout_commands(&self, _env: &Env, _sessions: &[Session]) -> Vec<CommandSpec> {
        vec![CommandSpec::new("firebase", ["logout"])]
    }
}
