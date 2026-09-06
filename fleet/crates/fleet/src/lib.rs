// SPDX-License-Identifier: MIT

//! Library surface of the `fleet` CLI, so its client logic is reachable from
//! integration tests (and any embedder). The binary (`main.rs`) parses args and wires
//! the server/agent; the reusable HTTP client lives here.

pub mod bootstrap;
pub mod client;
pub mod config;
pub mod login;
pub mod nodecert;

/// A stable, unique Raft node id derived from a node's advertised address, so users
/// rarely set `--raft-id` and a restart keeps the same id (distinct addresses get
/// distinct ids). Always non-zero.
pub fn derive_raft_id(advertise: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    advertise.hash(&mut h);
    h.finish() | 1
}

#[cfg(test)]
mod tests {
    use super::derive_raft_id;

    #[test]
    fn raft_id_is_stable_unique_and_nonzero() {
        // stable for the same address (survives restart)
        assert_eq!(
            derive_raft_id("10.0.0.1:7070"),
            derive_raft_id("10.0.0.1:7070")
        );
        // distinct addresses -> distinct ids
        assert_ne!(
            derive_raft_id("10.0.0.1:7070"),
            derive_raft_id("10.0.0.2:7070")
        );
        // never zero
        assert_ne!(derive_raft_id("10.0.0.1:7070"), 0);
    }
}
