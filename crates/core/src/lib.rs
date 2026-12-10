//! Types shared by every oversight component: the internal event format, the agent config and
//! key pins.
//!
//! See `docs/design.md` for the design these types implement.

pub mod api;
pub mod config;
pub mod event;
pub mod key;

pub use config::{AgentConfig, ConfigError, Role};
pub use event::{Category, Entity, Event, Origin, Outcome, RawRef, Severity};
pub use key::{KeyAlgorithm, KeyPin};
