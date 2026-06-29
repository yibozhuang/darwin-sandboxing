//! keg — a docker-like CLI and library for sandboxed images on macOS, built on
//! the dsbx runtime. The modules here are public so other front-ends (e.g. a
//! compose-style multi-sandbox manager, or a server-side orchestrator) can reuse
//! the image store, registry client, builder, runtime ops, and instance manager.

pub mod buildfile;
pub mod config;
pub mod image;
pub mod instance;
pub mod registry;
pub mod runtime;
pub mod store;
