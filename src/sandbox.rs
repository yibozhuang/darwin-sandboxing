//! Generate a Seatbelt (SBPL) profile from the policy and apply it via
//! `sandbox_init`. SBPL is a Scheme-like, deny-by-default language.
//!
//! Trade-offs in this baseline profile (documented so they're deliberate):
//!   * Reads default to wide-open so dynamically linked binaries can start;
//!     set `allow_read` to switch to read-confinement (system dirs + your list).
//!   * Writes are deny-by-default; only `allow_write` paths (plus /dev) open up.
//!   * `mach-lookup` is allowed broadly — many libSystem services need it. This
//!     is the weakest point; tighten later with an explicit service allowlist.
//!   * Network and exec are denied unless explicitly allowed.

use crate::policy::Isolation;
use crate::sys;
use anyhow::{bail, Result};
use std::ffi::{CStr, CString};
use std::path::Path;

/// Render an SBPL string for the given isolation policy. `command_path` is the
/// resolved binary, always granted exec even when general exec is denied.
pub fn build_profile(iso: &Isolation, command_path: &Path) -> String {
    let mut p = String::new();
    p.push_str("(version 1)\n");
    p.push_str("(deny default)\n");
    // Metadata reads (stat/path traversal) are needed almost everywhere.
    p.push_str("(allow file-read-metadata)\n");
    p.push_str("(allow process-fork)\n");
    p.push_str("(allow sysctl-read)\n");
    // libSystem service discovery. Broad on purpose; see module docs.
    p.push_str("(allow mach-lookup)\n");

    // --- reads ---
    if iso.allow_read.is_empty() {
        p.push_str("(allow file-read*)\n");
    } else {
        p.push_str("(allow file-read*\n");
        // System essentials so dyld + the shared cache resolve.
        for base in ["/usr/lib", "/usr/share", "/System", "/Library/Preferences"] {
            p.push_str(&format!("  (subpath {})\n", sbpl_str(base)));
        }
        for dev in ["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"] {
            p.push_str(&format!("  (literal {})\n", sbpl_str(dev)));
        }
        for path in &iso.allow_read {
            p.push_str(&format!("  (subpath {})\n", sbpl_str(&canonical(path))));
        }
        p.push_str(")\n");
    }

    // --- writes (deny by default) ---
    p.push_str("(allow file-write*\n");
    // Terminal / stdio sinks.
    p.push_str(&format!("  (subpath {})\n", sbpl_str("/dev")));
    for path in &iso.allow_write {
        p.push_str(&format!("  (subpath {})\n", sbpl_str(&canonical(path))));
    }
    p.push_str(")\n");

    // --- exec ---
    if iso.allow_exec {
        p.push_str("(allow process-exec*)\n");
    } else {
        p.push_str(&format!(
            "(allow process-exec* (literal {}))\n",
            sbpl_str(&command_path.to_string_lossy())
        ));
    }

    // --- network ---
    if iso.allow_network {
        p.push_str("(allow network*)\n");
    }

    p
}

/// Apply an inline SBPL profile to the *current* process. Must be called in the
/// child after fork and before exec. Returns the libsandbox error on failure.
pub fn apply(profile: &str) -> Result<()> {
    let c_profile = CString::new(profile)?;
    let mut errbuf: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { sys::sandbox_init(c_profile.as_ptr(), sys::SANDBOX_INLINE, &mut errbuf) };
    if rc != 0 {
        let msg = if errbuf.is_null() {
            "sandbox_init failed (no detail)".to_string()
        } else {
            let s = unsafe { CStr::from_ptr(errbuf) }
                .to_string_lossy()
                .into_owned();
            unsafe { sys::sandbox_free_error(errbuf) };
            s
        };
        bail!("sandbox_init: {msg}");
    }
    Ok(())
}

/// Resolve symlinks so the profile matches the real path Seatbelt sees (macOS
/// routes /tmp, /var, etc. through /private). Falls back to the literal path when
/// it doesn't exist yet (e.g. a target inside a chroot).
fn canonical(path: &Path) -> String {
    std::fs::canonicalize(path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string_lossy().into_owned())
}

/// Quote a path as an SBPL string literal, escaping `\` and `"`.
fn sbpl_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}
