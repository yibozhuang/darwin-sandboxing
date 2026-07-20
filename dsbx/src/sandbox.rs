//! Generate a Seatbelt (SBPL) profile from the policy and apply it via
//! `sandbox_init`. SBPL is a Scheme-like, deny-by-default language.
//!
//! Trade-offs in this baseline profile (documented so they're deliberate):
//!   * ONE filesystem model: the launcher declares the allowed set (`allow_ro`/
//!     `allow_rw`); everything else is denied, content AND existence. The policy file
//!     can only subtract (`deny_read`) or ask for writes inside that set
//!     (`allow_write`) — it can never widen. Reads must start open so dyld can boot,
//!     then every top-level root outside the minimal system set is denied.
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

    // --- filesystem: ONE model ---
    // The runtime declares the allowed set (`allow_ro`/`allow_rw`, trusted channel);
    // everything else is denied, content AND existence. The image can only subtract
    // (`deny_read`) or ask for writes inside that set (`allow_write`), never widen it.
    //
    // Reads must START open: a blanket `(deny file-read* (subpath "/"))` denies the
    // ROOT DIRECTORY itself, so path resolution dies before main() no matter what is
    // re-allowed underneath (verified empirically). So we open reads, then deny every
    // top-level entry outside the minimal system set, then grant the allowed set.
    // Confinement is opt-in BY DECLARING AN ALLOWED SET. A bare `dsbx run --policy`
    // has no launcher above it — the policy was written by the same person running it,
    // so it is authoritative and reads stay open. A launcher that runs policies it did
    // not author passes --allow-ro/--allow-rw, which switches on the strict model:
    // everything outside the declared set is denied and the policy can only narrow.
    let confined = !iso.allow_ro.is_empty() || !iso.allow_rw.is_empty();
    p.push_str("(allow file-read*)\n");
    if confined {
        for root in host_roots_outside(SYSTEM_READ_ROOTS) {
            deny_read_path(&mut p, &root);
        }
    }

    // System subpaths inside a now-denied root (/private is denied wholesale, which is
    // what removes the shared temp dirs) that are still needed to start.
    if confined {
        for sub in SYSTEM_READ_SUBPATHS {
            allow_read_path(&mut p, sub);
        }
        allow_interposer(&mut p, &crate::interpose::stage_dir());
    }
    // Traversal for the allowed set: `chdir()` into a granted directory fails when an
    // ancestor is denied (open/read/list still work — only traversal breaks), which
    // takes down any workload that chdirs into its volume at startup. Grant each
    // ancestor `file-read-metadata` as a `literal` — that one directory entry, NOT a
    // subpath — so the path can be walked while ancestors' CONTENTS stay denied.
    for a in ancestors_of(iso.allow_ro.iter().chain(iso.allow_rw.iter())) {
        p.push_str(&format!(
            "(allow file-read-metadata (literal {}))\n",
            sbpl_str(&a)
        ));
    }
    // The allowed set itself. NOTE: the command's own directory is deliberately NOT
    // auto-granted — `command` comes from the policy file, so deriving a grant from it
    // would let the policy widen its own sandbox. A launcher running a binary from
    // outside the granted set must grant that location explicitly.
    for path in iso.allow_ro.iter().chain(iso.allow_rw.iter()) {
        allow_read_path(&mut p, &canonical(path));
    }
    // The policy's own restrictions, LAST so they win over every grant above. A
    // restriction is safe from any source, and a `deny_read` that a launcher's grant
    // silently overrode would be worse than none — the caller would believe a path was
    // protected when it wasn't.
    for path in &iso.deny_read {
        deny_read_path(&mut p, &canonical(path));
    }

    // --- writes (deny by default) ---
    // `allow_rw` is the runtime's grant. The image's `allow_write` can only NARROW:
    // a path it asks for is emitted only when it falls inside the allowed set, so a
    // policy baked into an untrusted image can't grant itself write access.
    p.push_str("(allow file-write*\n");
    // Terminal / stdio sinks.
    p.push_str(&format!("  (subpath {})\n", sbpl_str("/dev")));
    let rw: Vec<String> = iso.allow_rw.iter().map(|p| canonical(p)).collect();
    for path in &rw {
        p.push_str(&format!("  (subpath {})\n", sbpl_str(path)));
    }
    for path in &iso.allow_write {
        let c = canonical(path);
        // Unconfined: the policy is authoritative. Confined: only where the launcher
        // already granted write, so a policy can never widen its own sandbox.
        if !confined || rw.iter().any(|granted| is_within(&c, granted)) {
            p.push_str(&format!("  (subpath {})\n", sbpl_str(&c)));
        }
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
        // A unix socket is a filesystem object, but `connect()` to one is a NETWORK
        // operation — so blanket network access reaches every daemon socket on the host
        // (verified: a sandbox that cannot stat or list the path still dials it).
        // Bring sockets under the same allowed set as files: take them all back, then
        // re-allow only what the launcher granted.
        if confined {
            p.push_str("(deny network-outbound (remote unix-socket))\n");
            // DNS goes through mDNSResponder's socket, so name resolution — and with it
            // every networked workload — dies without this. A system requirement, not a
            // grant, same category as the system read roots.
            p.push_str(&format!(
                "(allow network-outbound (remote unix-socket (path-literal {})))\n",
                sbpl_str(DNS_SOCKET)
            ));
            for path in iso.allow_ro.iter().chain(iso.allow_rw.iter()) {
                p.push_str(&format!(
                    "(allow network-outbound (remote unix-socket (subpath {})))\n",
                    sbpl_str(&canonical(path))
                ));
            }
        }
    } else if !iso.network_ports.is_empty() {
        // Port allow-list: deny-by-default already blocks the rest; allow outbound
        // on each listed TCP port, plus the mDNSResponder socket so DNS resolves.
        for port in &iso.network_ports {
            p.push_str(&format!(
                "(allow network-outbound (remote tcp \"*:{port}\"))\n"
            ));
        }
        p.push_str(&format!(
            "(allow network-outbound (remote unix-socket (path-literal {})))\n",
            sbpl_str(DNS_SOCKET)
        ));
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

/// mDNSResponder's socket — how name resolution happens on macOS. Always reachable:
/// without it DNS fails and every networked workload breaks.
const DNS_SOCKET: &str = "/private/var/run/mDNSResponder";

/// Top-level roots a dynamically linked process must read to start. Derived
/// empirically (see `seal_host_paths`): with only these readable, shells, the base
/// system tools, TLS clients (system trust store), `getcwd`, GPU workloads and real
/// images all work — while `$HOME`, `/opt`, `/Library`, `/Applications` and
/// `/Volumes` are gone, content and existence alike.
pub const SYSTEM_READ_ROOTS: &[&str] = &["/usr", "/System", "/bin", "/sbin", "/dev"];

/// Narrow carve-outs inside otherwise-denied roots. `/private` is denied wholesale —
/// that's what removes `/private/tmp` and `/private/var/folders`, the shared scratch
/// dirs every sandbox would otherwise see — and only these come back.
///
/// `/private/etc` is granted FILE BY FILE, not as a subpath. Granting the directory hands every
/// sandbox whatever else lives there — `/etc/master.passwd`, `/etc/ssh` host keys, and any
/// credentials or private keys an operator has put there. Sandboxes commonly run as root, so
/// filesystem permissions gate none of it and this profile is the only thing that does. Listed
/// here is what a dynamically linked process actually needs to resolve names, verify TLS, map
/// uids and read the clock.
pub const SYSTEM_READ_SUBPATHS: &[&str] = &[
    // name resolution
    "/private/etc/hosts",
    "/private/etc/resolv.conf",
    "/private/etc/services",
    "/private/etc/protocols",
    // TLS trust store (openssl-style consumers)
    "/private/etc/ssl",
    // uid/gid mapping — getpwuid(); NOT master.passwd, which holds the hashes
    "/private/etc/passwd",
    "/private/etc/group",
    // timezone
    "/private/etc/localtime",
    "/private/var/db",
    "/private/var/select",
];

/// Top-level entries that are NOT in `allowed` — the deny list that gives allowlist
/// semantics. Computed from the REAL filesystem rather than hard-coded, so a root we
/// have never heard of is denied by default instead of silently readable.
///
/// Denying `(subpath "/")` outright is NOT viable: it denies the root directory itself
/// and path resolution dies before `main()`. Enumerating the top level avoids that.
fn host_roots_outside(allowed: &[&str]) -> Vec<String> {
    let allowed: Vec<String> = allowed.iter().map(|r| canonical(Path::new(r))).collect();
    let mut out = Vec::new();
    match std::fs::read_dir("/") {
        Ok(entries) => {
            for e in entries.flatten() {
                let c = canonical(&e.path());
                if !allowed.contains(&c) && !out.contains(&c) {
                    out.push(c);
                }
            }
        }
        // Can't enumerate the root: fall back to the known user-data roots rather than
        // emitting nothing, which would silently leave reads wide open in confined mode.
        // Fail closed — a missed root here is an unnoticed hole.
        Err(_) => {
            for r in FALLBACK_DENY_ROOTS {
                let c = canonical(Path::new(r));
                if !allowed.contains(&c) {
                    out.push(c);
                }
            }
        }
    }
    out
}

/// Used only when `/` can't be enumerated (see `host_roots_outside`): the standard
/// macOS roots that hold user or third-party data.
const FALLBACK_DENY_ROOTS: &[&str] = &[
    "/Users",
    "/Volumes",
    "/opt",
    "/Library",
    "/Applications",
    "/private",
    "/home",
    "/cores",
];

/// Every ancestor directory of the given paths (nearest first, `/` excluded).
fn ancestors_of<'a>(paths: impl Iterator<Item = &'a std::path::PathBuf>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for path in paths {
        let c = canonical(path);
        let mut cur = Path::new(&c).parent();
        while let Some(a) = cur {
            let s = a.to_string_lossy().into_owned();
            if s.is_empty() || s == "/" {
                break;
            }
            if !out.contains(&s) {
                out.push(s);
            }
            cur = a.parent();
        }
    }
    out
}

/// Whether `path` is `granted` or lives underneath it (both already canonical).
fn is_within(path: &str, granted: &str) -> bool {
    path == granted || path.starts_with(&format!("{}/", granted.trim_end_matches('/')))
}

/// Grant read on the dir dsbx stages its bind interposer in. dsbx injects that dylib itself
/// via DYLD_INSERT_LIBRARIES, so a confined profile that denies it aborts the process before
/// `main()`. Costs nothing in the threat model: the dir is 0700, uid-owned, written
/// O_EXCL+rename (see interpose.rs).
///
/// MUST canonicalize — Seatbelt matches the symlink-RESOLVED path and the state root sits under
/// `/var` -> `/private/var`, so an unresolved grant silently matches nothing.
fn allow_interposer(p: &mut String, stage_dir: &Path) {
    allow_read_path(p, &canonical(stage_dir));
}

/// Grant reads (content + metadata) of a subpath.
fn allow_read_path(p: &mut String, path: &str) {
    let c = sbpl_str(path);
    p.push_str(&format!("(allow file-read* (subpath {c}))\n"));
    p.push_str(&format!("(allow file-read-metadata (subpath {c}))\n"));
}

/// Emit a read denial for `path`: contents AND metadata. Both are required — see the
/// note at the `deny_read` loop; metadata alone leaks existence, size and mtime, and
/// lets a parent directory be listed.
fn deny_read_path(p: &mut String, path: &str) {
    let c = sbpl_str(path);
    p.push_str(&format!("(deny file-read* (subpath {c}))\n"));
    p.push_str(&format!("(deny file-read-metadata (subpath {c}))\n"));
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

    /// THE security model: a policy file cannot widen its own sandbox. Whatever it
    /// declares, only the launcher's allowed set is granted.
    #[test]
    fn policy_file_cannot_widen_the_allowed_set() {
        let hostile = Isolation {
            // What an untrusted policy file would declare to escape:
            allow_write: vec!["/Users".into()],
            // A launcher declared an allowed set, so the strict model is on.
            allow_rw: vec!["/tmp/sandbox-own".into()],
            ..Default::default()
        };
        let p = build_profile(&hostile, Path::new("/bin/echo"));
        assert!(
            !p.contains(r#"  (subpath "/Users")"#),
            "a write outside the allowed set must not be granted"
        );
        assert!(
            p.contains(r#"(deny file-read* (subpath "/Users"))"#),
            "/Users is denied by default"
        );
        // The same declaration INSIDE a granted set is honoured.
        let ok = Isolation {
            allow_write: vec!["/Users/me/work/out".into()],
            allow_rw: vec!["/Users/me/work".into()],
            ..Default::default()
        };
        let p = build_profile(&ok, Path::new("/bin/echo"));
        assert!(p.contains(r#"  (subpath "/Users/me/work")"#));
    }

    /// Denials cover existence, not just content: `file-read*` does NOT subsume
    /// `file-read-metadata` here, so without the explicit rule a denied path could
    /// still be stat'ed and its parent listed.
    #[test]
    fn denials_hide_existence_too() {
        let iso = Isolation {
            allow_rw: vec!["/tmp/sandbox-own".into()],
            ..Default::default()
        };
        let p = build_profile(&iso, Path::new("/bin/echo"));
        let meta_allow = p.find("(allow file-read-metadata)").unwrap();
        let deny = p
            .find(r#"(deny file-read-metadata (subpath "/Users"))"#)
            .expect("a denied root must also deny metadata");
        assert!(deny > meta_allow, "must follow the global metadata allow");
    }

    /// A restriction must win over every grant, whatever its source. A `deny_read` the
    /// launcher's allowed set silently overrode would be worse than none — the caller
    /// would believe a path was protected when it was readable.
    #[test]
    fn policy_restrictions_win_over_launcher_grants() {
        let iso = Isolation {
            deny_read: vec!["/data/secrets".into()],
            allow_ro: vec!["/data".into()],
            ..Default::default()
        };
        let p = build_profile(&iso, Path::new("/bin/echo"));
        let grant = p.find(r#"(allow file-read* (subpath "/data"))"#).unwrap();
        let deny = p
            .find(r#"(deny file-read* (subpath "/data/secrets"))"#)
            .unwrap();
        assert!(deny > grant, "deny_read must be emitted after the grant");
    }

    /// `command` comes from the policy file, so deriving a grant from it would let the
    /// policy widen its own sandbox by pointing at a binary in a sensitive directory.
    #[test]
    fn command_directory_is_not_auto_granted() {
        let iso = Isolation {
            allow_ro: vec!["/data".into()],
            ..Default::default()
        };
        let p = build_profile(&iso, Path::new("/usr/bin/true"));
        assert!(
            !p.contains(r#"(allow file-read* (subpath "/usr/bin"))"#),
            "the command's directory must not become an implicit grant"
        );
    }

    /// A unix socket is a filesystem object, but `connect()` to one is a NETWORK
    /// operation — so blanket network access would reach every daemon socket on the
    /// host even though the sandbox can't stat or list the path. Sockets follow the
    /// same allowed set as files; DNS is the one always-permitted exception.
    #[test]
    fn unix_sockets_follow_the_allowed_set() {
        let confined = Isolation {
            allow_network: true,
            allow_rw: vec!["/tmp/mine".into()],
            ..Default::default()
        };
        let p = build_profile(&confined, Path::new("/bin/echo"));
        let deny = p
            .find("(deny network-outbound (remote unix-socket))")
            .expect("blanket network must not reach every socket");
        let blanket = p.find("(allow network*)").unwrap();
        assert!(deny > blanket, "the take-back must follow (allow network*)");
        // Granted paths, and DNS, come after the deny so they win.
        assert!(p.rfind("/tmp/mine").unwrap() > deny);
        assert!(
            p.rfind(DNS_SOCKET).unwrap() > deny,
            "DNS must stay reachable"
        );

        // Unconfined (no allowed set): standalone behaviour is untouched.
        let open = Isolation {
            allow_network: true,
            ..Default::default()
        };
        let p = build_profile(&open, Path::new("/bin/echo"));
        assert!(!p.contains("(deny network-outbound (remote unix-socket))"));
    }

    /// A granted path deep inside a denied root must be reachable by `chdir()`, which
    /// needs each ANCESTOR traversable. Those allows must be `literal` (that one
    /// directory entry) and never `subpath`, or granting `~/x` would re-open `$HOME`.
    #[test]
    fn ancestors_are_traversable_but_not_readable() {
        let iso = Isolation {
            allow_rw: vec!["/Users/me/.cache/app".into()],
            ..Default::default()
        };
        let p = build_profile(&iso, Path::new("/bin/echo"));
        for anc in ["/Users/me/.cache", "/Users/me"] {
            assert!(
                p.contains(&format!("(allow file-read-metadata (literal \"{anc}\"))")),
                "ancestor {anc} must be traversable"
            );
            assert!(
                !p.contains(&format!("(allow file-read* (subpath \"{anc}\"))")),
                "ancestor {anc} must NOT become readable"
            );
        }
        assert!(p.contains(r#"(allow file-read* (subpath "/Users/me/.cache/app"))"#));
    }

    /// The allowed set is a *permission*, so it must never be expressible in the
    /// policy file — only through the trusted channel (CLI).
    #[test]
    fn allowed_set_is_not_deserializable_from_policy_toml() {
        let toml = r#"
            deny_read = ["/x"]
            allow_ro = ["/Users"]
            allow_rw = ["/Users"]
        "#;
        let iso: Isolation = toml::from_str(toml).expect("parses");
        assert_eq!(iso.deny_read.len(), 1, "restrictions may be declared");
        assert!(
            iso.allow_ro.is_empty() && iso.allow_rw.is_empty(),
            "a policy file must NOT be able to grant itself access"
        );
    }

    /// A confined profile MUST grant read on the interposer staging dir. dsbx injects that
    /// dylib itself via DYLD_INSERT_LIBRARIES, so denying it aborts every sandbox before
    /// main() with "blocked by sandbox" — which is what broke every overlay-networked
    /// workload when confinement first shipped.
    #[test]
    fn confined_profile_grants_the_interposer_it_injects() {
        let stage = canonical(&crate::interpose::stage_dir());

        let unconfined = build_profile(&Isolation::default(), Path::new("/bin/echo"));
        assert!(
            !unconfined.contains("(deny file-read*"),
            "no allowed set declared -> reads stay open, nothing to grant"
        );

        let confined = build_profile(
            &Isolation {
                allow_ro: vec![std::path::PathBuf::from("/Users")],
                ..Default::default()
            },
            Path::new("/bin/echo"),
        );
        assert!(
            confined.contains(&format!("(allow file-read* (subpath \"{stage}\"))")),
            "confined profile must grant the interposer dir {stage}, else dyld aborts"
        );
    }

    /// `/private/etc` must be granted FILE BY FILE. Granting the directory hands every sandbox
    /// whatever else lives there — `/etc/master.passwd`, `/etc/ssh`, and any credentials an
    /// operator keeps under `/etc`. Sandboxes often run as root, so file permissions gate none
    /// of it and this profile is the only control.
    #[test]
    fn confined_profile_does_not_grant_all_of_etc() {
        let confined = build_profile(
            &Isolation {
                allow_ro: vec![std::path::PathBuf::from("/Users")],
                ..Default::default()
            },
            Path::new("/bin/echo"),
        );
        assert!(
            !confined.contains("(allow file-read* (subpath \"/private/etc\"))"),
            "must not grant all of /private/etc"
        );
        for needed in [
            "/private/etc/hosts",
            "/private/etc/resolv.conf",
            "/private/etc/ssl",
        ] {
            assert!(
                confined.contains(&format!("(subpath \"{needed}\")")),
                "still needs {needed} to resolve names / verify TLS"
            );
        }
        for secret in ["/private/etc/master.passwd", "/private/etc/ssh"] {
            assert!(!confined.contains(secret), "{secret} must never be granted");
        }
    }

    /// The grant must be emitted CANONICALLY. Seatbelt matches the symlink-resolved path, so a
    /// grant naming `/var/root/.dsbx/cache` never matches the real `/private/var/...` — the
    /// profile looks correct and the sandbox still dies. Uses a dir under `/tmp` (a symlink to
    /// `/private/tmp`) so raw and resolved genuinely differ; `~/.dsbx` on a dev machine is under
    /// `/Users`, which is NOT symlinked, so testing the default path would prove nothing.
    #[test]
    fn interposer_grant_is_canonicalized() {
        let raw = std::env::temp_dir().join(format!("dsbx-canon-{}", std::process::id()));
        std::fs::create_dir_all(&raw).unwrap();
        let resolved = std::fs::canonicalize(&raw).unwrap();
        assert_ne!(
            raw, resolved,
            "test needs a path where raw != resolved (macOS /tmp -> /private/tmp)"
        );

        let mut p = String::new();
        allow_interposer(&mut p, &raw);

        assert!(
            p.contains(&format!("(subpath \"{}\")", resolved.display())),
            "must grant the RESOLVED path"
        );
        assert!(
            !p.contains(&format!("(subpath \"{}\")", raw.display())),
            "must NOT grant the unresolved path — Seatbelt would never match it"
        );
        let _ = std::fs::remove_dir_all(&raw);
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
}
