//! Fathom core: collectors, snapshot store, rule engine and LLM summary.
//!
//! Read-only by design: nothing in this crate deletes, moves or writes user files.
//! The only writes are to the app's own SQLite database.

pub mod llm;
pub mod model;
pub mod mounts;
pub mod perf;
pub mod platform;
pub mod probes;
pub mod rules;
pub mod scan;
pub mod script;
pub mod security;
pub mod store;
pub mod util;
pub mod walk;

pub use model::*;
