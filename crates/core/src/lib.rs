//! Types shared by every oversight component: the internal event format and the agent config.
//!
//! See `docs/design.md` for the design these types implement.

pub mod api;
pub mod config;
pub mod event;

pub use config::{AgentConfig, ConfigError, Role};
pub use event::{Category, Entity, Event, Origin, Outcome, RawRef, Severity};
