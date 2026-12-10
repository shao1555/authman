//! Core of authman: provider definitions, passive session detection, and
//! logout execution. Shared by the `authman` CLI and the Helper Apps (ADR 0001).

pub mod engine;
pub mod env;
pub mod keychain;
mod known;
pub mod model;
pub mod provider;
pub mod providers;
mod util;

pub use engine::{Authman, LogoutOptions, StatusOptions};
pub use env::Env;
pub use model::{CommandSpec, KnownLogin, LogoutPlan, LogoutResult, ProviderReport, Session, Status, StepResult};
pub use provider::{DetectError, Detection, Provider, VerifyCheck, VerifySpec};
