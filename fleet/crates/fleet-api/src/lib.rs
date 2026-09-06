// SPDX-License-Identifier: MIT

//! fleet-api — the shared resource model + storage abstraction for the fleet
//! orchestrator. A single generic [`Object`] envelope carries every kind (built-in
//! or custom); the [`Store`] trait is the seam behind which the in-memory (P0) or
//! Raft-backed (P2) backend lives. Nothing here depends on the server, the agent,
//! or the runtime — it's the contract they all share.

pub mod client;
pub mod envelope;
pub mod kinds;
pub mod resource;
pub mod store;

pub use kinds::{register, registry, resolve, KindInfo};
pub use resource::{Key, List, Metadata, Object, WatchEvent, DEFAULT_NAMESPACE};
pub use store::{MemoryStore, Store, StoreError};
