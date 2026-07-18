//! Generate a Seatbelt (SBPL) profile from the policy and apply it via
//! `sandbox_init`. SBPL is a Scheme-like, deny-by-default language.
//!
//! Trade-offs in this baseline profile (documented so they're deliberate):
//!   * Reads stay wide-open so dynamically linked binaries can start; `deny_read`
//!     re-denies specific subtrees on top (deny-after-allow).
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
    // libSystem service discovery. Broad on purpose; see module docs. Strict mode
    // denies it (self-contained binaries don't need any mach service to start).
    if !iso.strict {
        p.push_str("(allow mach-lookup)\n");
    }

    // --- reads ---
    // Reads stay open. Deny-by-default reads make dyld / libsystem_secinit abort
    // the process at startup on modern macOS (a silent SIGABRT before main),
    // because the dyld shared cache + secinit bootstrap need broad read access
    // that can't be enumerated reliably. Read-confinement isn't achievable with
    // the public sandbox, so isolation here comes from write/network/exec
    // confinement plus UID drop and chroot.
    p.push_str("(allow file-read*)\n");
    // Selectively re-deny sensitive paths. Deny-after-allow: a later matching
    // rule wins, so these block specific subtrees (e.g. ~/.ssh) while the rest of
    // the filesystem (incl. dyld/libs) stays readable and the binary still runs.
    for path in &iso.deny_read {
        p.push_str(&format!(
            "(deny file-read* (subpath {}))\n",
            sbpl_str(&canonical(path))
        ));
    }
    // Block reads under $HOME (keeps system dirs readable so dyld still works).
    if iso.deny_home_reads {
        if let Some(home) = std::env::var_os("HOME") {
            let home = std::path::Path::new(&home);
            p.push_str(&format!(
                "(deny file-read* (subpath {}))\n",
                sbpl_str(&canonical(home))
            ));
        }
    }
    // Deny the user-data roots wholesale (closest to "deny all host reads" while
    // keeping /usr,/System,/Library readable so binaries still launch).
    if iso.deny_host_reads {
        for root in ["/Users", "/Volumes"] {
            p.push_str(&format!("(deny file-read* (subpath {}))\n", sbpl_str(root)));
        }
    }
    // Re-allow specific shared paths LAST so they win over the denies above.
    for path in &iso.allow_read {
        p.push_str(&format!(
            "(allow file-read* (subpath {}))\n",
            sbpl_str(&canonical(path))
        ));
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
            sbpl_str(&canonical(command_path))
        ));
    }

    // --- network ---
    if iso.allow_network {
        p.push_str("(allow network*)\n");
    } else if !iso.network_ports.is_empty() {
        // Port allow-list: deny-by-default already blocks the rest; allow outbound
        // on each listed TCP port, plus the mDNSResponder socket so DNS resolves.
        for port in &iso.network_ports {
            p.push_str(&format!(
                "(allow network-outbound (remote tcp \"*:{port}\"))\n"
            ));
        }
        p.push_str(
            "(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))\n",
        );
    }

    // --- GPU (Metal) ---
    // Metal opens the GPU via IOKit; our deny-default blocks it ("No Metal device
    // available"). Allow just the GPU + IOSurface user-client classes — not all of
    // IOKit — so Metal/GPU compute works while other hardware stays off-limits.
    if iso.allow_gpu {
        p.push_str("(allow iokit-get-properties)\n");
        p.push_str("(allow iokit-open\n");
        p.push_str("  (iokit-user-client-class \"IOAccelerator\")\n");
        p.push_str("  (iokit-user-client-class \"AGXDeviceUserClient\")\n");
        p.push_str("  (iokit-user-client-class \"IOSurfaceRootUserClient\")\n");
        p.push_str("  (iokit-user-client-class \"IOSurfaceSendRight\"))\n");
    }

    // --- process visibility ---
    // Deny inspecting/enumerating other processes, but allow self (needed to run).
    // Last-match-wins: the self allow must follow the blanket deny.
    if iso.hide_processes || iso.strict {
        p.push_str("(deny process-info*)\n");
        p.push_str("(allow process-info* (target self))\n");
    }

    p
}

/// Apply an inline SBPL profile to the *current* process. Must be called in the
/// child after fork and before exec. Returns the libsandbox error on failure.
pub fn apply(profile: &str) -> Result<()> {
    let c_profile = CString::new(profile)?;
    // Compile + apply via the container-based API (what `sandbox-exec` uses), NOT the
    // legacy `sandbox_init(SANDBOX_INLINE)`. The legacy path strictly confines exec'd
    // platform binaries to this profile and breaks the runtime Metal shader compiler
    // (see the sys.rs note). The container path lets those transition. Same in-process
    // semantics: apply to ourselves in the child, then exec.
    let params = unsafe { sys::sandbox_create_params() };
    let mut errbuf: *mut std::ffi::c_char = std::ptr::null_mut();
    let handle = unsafe { sys::sandbox_compile_string(c_profile.as_ptr(), params, &mut errbuf) };
    if handle.is_null() {
        let msg = if errbuf.is_null() {
            "sandbox_compile_string failed (no detail)".to_string()
        } else {
            let s = unsafe { CStr::from_ptr(errbuf) }
                .to_string_lossy()
                .into_owned();
            unsafe { sys::sandbox_free_error(errbuf) };
            s
        };
        if !params.is_null() {
            unsafe { sys::sandbox_free_params(params) };
        }
        bail!("sandbox_compile_string: {msg}");
    }
    let rc = unsafe { sys::sandbox_apply(handle) };
    unsafe { sys::sandbox_free_profile(handle) };
    if !params.is_null() {
        unsafe { sys::sandbox_free_params(params) };
    }
    if rc != 0 {
        bail!(
            "sandbox_apply failed (rc={rc}): {}",
            std::io::Error::last_os_error()
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Isolation;

    #[test]
    fn sbpl_escapes_quotes_and_backslashes() {
        assert_eq!(sbpl_str("/a/b"), "\"/a/b\"");
        assert_eq!(sbpl_str("a\"b"), "\"a\\\"b\"");
        assert_eq!(sbpl_str("a\\b"), "\"a\\\\b\"");
    }

    #[test]
    fn default_profile_is_deny_by_default_and_confined() {
        let p = build_profile(&Isolation::default(), Path::new("/bin/echo"));
        assert!(p.contains("(deny default)"));
        assert!(p.contains("(allow file-read*)"));
        // network + general exec denied by default
        assert!(!p.contains("(allow network*)"));
        assert!(p.contains("(allow process-exec* (literal"));
        assert!(!p.contains("(allow process-exec*)\n"));
    }

    #[test]
    fn allow_flags_open_network_and_exec() {
        let iso = Isolation {
            allow_network: true,
            allow_exec: true,
            ..Default::default()
        };
        let p = build_profile(&iso, Path::new("/bin/echo"));
        assert!(p.contains("(allow network*)"));
        assert!(p.contains("(allow process-exec*)"));
    }

    #[test]
    fn network_ports_emit_port_rules_and_dns() {
        let iso = Isolation {
            network_ports: vec![443],
            ..Default::default()
        };
        let p = build_profile(&iso, Path::new("/bin/echo"));
        assert!(!p.contains("(allow network*)"));
        assert!(p.contains("(allow network-outbound (remote tcp \"*:443\"))"));
        assert!(p.contains("mDNSResponder"));
    }

    #[test]
    fn deny_host_reads_then_reallow() {
        let iso = Isolation {
            deny_host_reads: true,
            allow_read: vec!["/Users/me/project".into()],
            ..Default::default()
        };
        let p = build_profile(&iso, Path::new("/bin/echo"));
        assert!(p.contains("(deny file-read* (subpath \"/Users\"))"));
        assert!(p.contains("(deny file-read* (subpath \"/Volumes\"))"));
        // re-allow must come AFTER the deny (last-match-wins)
        let deny_at = p.find("(deny file-read* (subpath \"/Users\"))").unwrap();
        let allow_at = p.find("project").unwrap();
        assert!(allow_at > deny_at);
    }

    #[test]
    fn allow_gpu_emits_narrow_iokit() {
        let off = build_profile(&Isolation::default(), Path::new("/bin/echo"));
        assert!(!off.contains("iokit-open"), "GPU denied by default");
        let on = build_profile(
            &Isolation {
                allow_gpu: true,
                ..Default::default()
            },
            Path::new("/bin/echo"),
        );
        assert!(on.contains("(allow iokit-open"));
        assert!(on.contains("AGXDeviceUserClient"));
        assert!(
            !on.contains("(allow iokit-open)\n"),
            "should be class-scoped, not blanket"
        );
    }

    #[test]
    fn strict_denies_mach_lookup_and_hides_processes() {
        let strict = build_profile(
            &Isolation {
                strict: true,
                ..Default::default()
            },
            Path::new("/bin/echo"),
        );
        assert!(!strict.contains("(allow mach-lookup)"));
        assert!(strict.contains("(deny process-info*)"));
        // Default keeps mach-lookup.
        let default = build_profile(&Isolation::default(), Path::new("/bin/echo"));
        assert!(default.contains("(allow mach-lookup)"));
    }

    #[test]
    fn hide_processes_emits_self_only_process_info() {
        let iso = Isolation {
            hide_processes: true,
            ..Default::default()
        };
        let p = build_profile(&iso, Path::new("/bin/echo"));
        assert!(p.contains("(deny process-info*)"));
        // self-allow must come AFTER the deny (last match wins).
        let deny = p.find("(deny process-info*)").unwrap();
        let allow = p.find("(allow process-info* (target self))").unwrap();
        assert!(allow > deny);
    }

    #[test]
    fn deny_home_reads_adds_a_read_deny() {
        let base = build_profile(&Isolation::default(), Path::new("/bin/echo"));
        let with = build_profile(
            &Isolation {
                deny_home_reads: true,
                ..Default::default()
            },
            Path::new("/bin/echo"),
        );
        // Emits a HOME read-deny when $HOME is set (always in the test env).
        if std::env::var_os("HOME").is_some() {
            assert!(
                with.matches("(deny file-read*").count() > base.matches("(deny file-read*").count()
            );
        }
    }

    #[test]
    fn deny_read_and_allow_write_emit_rules() {
        let iso = Isolation {
            allow_write: vec!["/tmp/out".into()],
            deny_read: vec!["/secretdir".into()],
            ..Default::default()
        };
        let p = build_profile(&iso, Path::new("/bin/echo"));
        assert!(p.contains("(allow file-write*"));
        assert!(p.contains("(deny file-read* (subpath"));
    }
}
