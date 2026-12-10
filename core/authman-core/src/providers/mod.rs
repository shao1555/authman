//! Built-in providers (ADR 0002, section 4: v0.1 targets).

mod aws;
mod azure;
mod docker;
mod firebase;
mod gcloud;
mod gh;
mod npm;
mod stripe;
mod terraform;
mod wrangler;

use crate::provider::Provider;

pub use aws::Aws;
pub use azure::Azure;
pub use docker::Docker;
pub use firebase::Firebase;
pub use gcloud::{Gcloud, GcloudAdc};
pub use gh::Gh;
pub use npm::Npm;
pub use stripe::Stripe;
pub use terraform::Terraform;
pub use wrangler::Wrangler;

pub fn builtin() -> Vec<Box<dyn Provider>> {
    vec![
        Box::new(Aws),
        Box::new(Azure),
        Box::new(Gcloud),
        Box::new(GcloudAdc),
        Box::new(Terraform),
        Box::new(Gh),
        Box::new(Docker),
        Box::new(Firebase),
        Box::new(Wrangler),
        Box::new(Stripe),
        Box::new(Npm),
    ]
}

/// Note for credentials passed through environment variables, which authman
/// does not manage (ADR 0002, open question: shown as a warning only).
pub(crate) fn env_var_notes(env: &crate::env::Env, keys: &[&str]) -> Vec<String> {
    keys.iter()
        .filter(|k| env.has_var(k))
        .map(|k| format!("${k} is set; authman does not manage credentials from environment variables"))
        .collect()
}
