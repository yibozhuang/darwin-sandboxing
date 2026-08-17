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

/// Held for as long as a test needs the overlay to itself; released when dropped — and the
/// route is given back at the same time.
///
/// The release has to happen on **unwind** as well as on success. A failing assertion panics,
/// and a route left behind then makes every sibling test report "something already owns the
/// route" and skip — turning one real failure into four tests that pass without running.
pub struct OverlayLock(File);

/// Take the machine-wide overlay lock, waiting for whoever has it.
pub fn lock_overlay() -> OverlayLock {
    let f = File::create(LOCK_PATH).unwrap_or_else(|e| panic!("open {LOCK_PATH}: {e}"));
    // Blocking on purpose: these tests are slow and few, and queueing is what is wanted.
    // A failure here is ignored rather than fatal — losing the lock costs a confusing
    // failure, while refusing to run costs coverage, and the former is the better trade
    // on a machine where /var/run might be unusual.
    unsafe {
        libc::flock(f.as_raw_fd(), libc::LOCK_EX);
    }
    OverlayLock(f)
}

impl Drop for OverlayLock {
    fn drop(&mut self) {
        // Route first, then the lock: the next test checks for the route the moment it takes
        // the lock, so releasing in the other order races it.
        release_overlay_route();
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Is something else — a running agent, most likely — already using the overlay block?
///
/// Checked while holding the lock, so it describes the machine at the moment the caller needs
/// it rather than before a sibling test gave the route back.
pub fn overlay_route_taken() -> bool {
    std::process::Command::new("netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("100.64/10"))
        .unwrap_or(false)
}

/// Give back the route these tests add. It outlives the interface it pointed at, so leaving
/// it behind would hand the next test — or an agent started afterwards — a route to a tunnel
/// that no longer exists.
pub fn release_overlay_route() {
    // Deleting it is not instantaneous, and the next test checks for it the moment it takes
    // the lock — so wait until it is actually gone rather than assuming. Without this a test
    // reports "something already owns the route" about its own predecessor and skips.
    for _ in 0..50 {
        let _ = std::process::Command::new("route")
            .args(["-q", "delete", "-net", "100.64.0.0/10"])
            .status();
        if !overlay_route_taken() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}
