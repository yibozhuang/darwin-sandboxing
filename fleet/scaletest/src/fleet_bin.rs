// SPDX-License-Identifier: MIT

//! Locating the `fleet` binary the control plane runs from.

use anyhow::{Context, Result};
use std::path::PathBuf;

pub fn locate(override_path: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        anyhow::ensure!(p.exists(), "fleet binary not found: {}", p.display());
        return Ok(p);
    }
    // Next to this binary (target/<profile>/fleet), which is the common case.
    let exe = std::env::current_exe().context("current_exe")?;
    if let Some(dir) = exe.parent() {
        let candidate = dir.join("fleet");
        if candidate.exists() {
            return Ok(candidate);
        }
        // ...or ../<profile>/fleet if run from deps/
        if let Some(up) = dir.parent() {
            let c2 = up.join("fleet");
            if c2.exists() {
                return Ok(c2);
            }
        }
    }
    anyhow::bail!(
        "couldn't find the `fleet` binary; build it (`cargo build -p fleet`) or pass --fleet-bin"
    )
}
