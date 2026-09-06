// SPDX-License-Identifier: MIT

//! Shared guard for the tests that stand up a real overlay.
//!
//! Each of them creates a utun and routes the whole overlay block to it. That block is a
//! single machine-wide resource: two overlays at once send each other's packets down the
//! wrong tunnel, and every assertion fails at once in a way that reads like a broken change
//! rather than a busy machine.
//!
//! A mutex is not enough. These tests live in **separate binaries** (`overlay`,
//! `overlay_attribution`, `overlay_ingress`) and cargo runs test binaries concurrently, so the
//! contention is between processes. `flock` on a shared file is what covers that; a mutex only
//! covers threads inside one of them.

use std::fs::File;
use std::os::fd::AsRawFd;

/// Where the lock lives. `/var/run` is root-only, which is fine — every caller is root, and
/// nothing else on the machine has business coordinating on it.
const LOCK_PATH: &str = "/var/run/fleet-overlay-test.lock";

/// Serializes tests without taking ownership of an existing route. In particular, a test
/// that skips after acquiring this lock must leave the running agent's route alone.
pub struct OverlayLock(File);

/// Take the machine-wide overlay lock, waiting for whoever has it.
pub fn lock_overlay() -> OverlayLock {
    let f = File::create(LOCK_PATH).unwrap_or_else(|e| panic!("open {LOCK_PATH}: {e}"));
    // Blocking on purpose: these tests are slow and few, and queueing is what is wanted.
    unsafe {
        assert_eq!(
            libc::flock(f.as_raw_fd(), libc::LOCK_EX),
            0,
            "overlay test lock: {}",
            std::io::Error::last_os_error()
        );
    }
    OverlayLock(f)
}

impl Drop for OverlayLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Construct only after creating the test overlay. Drop it before releasing the lock;
/// unwinding cleans up this interface's route without touching another agent's route.
pub struct OverlayRoute(pub String);

impl Drop for OverlayRoute {
    fn drop(&mut self) {
        release_overlay_route(&self.0);
    }
}

fn route_interface(table: &str) -> Option<&str> {
    let mut interface_column = None;
    for line in table.lines() {
        let columns: Vec<_> = line.split_whitespace().collect();
        if columns.first() == Some(&"Destination") {
            interface_column = columns.iter().position(|v| *v == "Netif");
        }
        if matches!(columns.first(), Some(&"100.64/10" | &"100.64.0.0/10")) {
            return columns.get(interface_column?).copied();
        }
    }
    None
}

fn route_table() -> std::io::Result<String> {
    let out = std::process::Command::new("netstat")
        .args(["-rn", "-f", "inet"])
        .output()?;
    if !out.status.success() {
        return Err(std::io::Error::other("could not read the routing table"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Is something else — a running agent, most likely — already using the overlay block?
///
/// Checked while holding the lock, so it describes the machine at the moment the caller needs
/// it rather than before a sibling test gave the route back.
pub fn overlay_route_taken() -> bool {
    let table = route_table().expect("read routing table before using the overlay");
    route_interface(&table).is_some()
}

/// Give back the route these tests add. It outlives the interface it pointed at, so leaving
/// it behind would hand the next test — or an agent started afterwards — a route to a tunnel
/// that no longer exists.
fn release_overlay_route(interface: &str) {
    // Deleting it is not instantaneous, and the next test checks for it the moment it takes
    // the lock — so wait until it is actually gone rather than assuming. Without this a test
    // reports "something already owns the route" about its own predecessor and skips.
    for _ in 0..50 {
        if route_table().ok().as_deref().and_then(route_interface) != Some(interface) {
            return;
        }
        let _ = std::process::Command::new("route")
            .args([
                "-q",
                "delete",
                "-net",
                "100.64.0.0/10",
                "-interface",
                interface,
            ])
            .status();
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn cleanup_matches_the_interface_that_created_the_route() {
    let table = "Destination Gateway Flags Netif Expire\n100.64/10 link#24 UCS utun8\n";
    assert_eq!(route_interface(table), Some("utun8"));
    assert_ne!(route_interface(table), Some("utun9"));
    assert_eq!(
        route_interface("Destination Gateway Flags Netif\ndefault 192.0.2.1 UGSc en0\n"),
        None
    );
}
