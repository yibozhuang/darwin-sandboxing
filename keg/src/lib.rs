// SPDX-License-Identifier: MIT

//! keg — a CLI and library for sandboxed images on macOS, built on
//! the dsbx runtime. The modules here are public so other front-ends (the
//! `compose` multi-sandbox manager here, or a server-side orchestrator) can reuse
//! the image store, registry client, builder, runtime ops, and instance manager.

pub mod builder;
pub mod buildfile;
pub mod compose;
pub mod config;
pub mod image;
pub mod instance;
pub mod network;
pub mod registry;
pub mod runtime;
pub mod store;
