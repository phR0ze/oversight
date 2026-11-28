//! Event sources: each one turns webhooks, logs, command output or probes into internal events and
//! keeps a checkpoint so it resumes where it left off. See "Agent pipeline" in `docs/design.md`.
//! Implemented from milestone M1.
