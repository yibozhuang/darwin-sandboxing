// SPDX-License-Identifier: MIT

//! Bind-interposer injection. When a sandbox's env sets `DSBX_BIND_IP`, we make its
//! processes bind that IP instead of the wildcard, so many sandboxes co-locate on a
//! node without colliding on a shared port (the macOS stand-in for a per-sandbox IP).
//! The interposer dylib is compiled by `build.rs` from `bindshim.rs` and embedded here; we drop it to a
//! stable temp path once and point `DYLD_INSERT_LIBRARIES` at it before exec.

use std::io::Write;
use std::path::PathBuf;

const INTERPOSE_DYLIB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/libdsbxbind.dylib"));

/// The env var an image/caller sets to request per-sandbox binding.
pub const BIND_IP_VAR: &str = "DSBX_BIND_IP";

/// Materialize the embedded interposer to a stable path (idempotent, content-length
/// suffixed so a rebuilt dylib gets a fresh file). Returns its path.
///
/// Staged under the **per-user** state dir (default `~/.dsbx`, `0700`), never a
/// world-writable shared temp. A predictable `/tmp/dsbx-bind-interpose-*.dylib` reused on
/// mere existence let another local user pre-plant a malicious dylib that we would then load
/// via `DYLD_INSERT_LIBRARIES` into *this* user's sandbox — cross-user code injection. Here
/// an existing file is trusted only if the current uid owns it; otherwise it is rewritten,
/// and the write goes through an `O_EXCL` temp + rename so we never follow a planted symlink.
/// Where a root launcher stages the interposer so a **privilege-dropped** sandbox can still
/// load it. Root-owned and `0755`: traversable by anyone, writable only by root.
const SYSTEM_STAGE: &str = "/var/db/dsbx/cache";

/// Directory the interposer is staged in. Public because [`crate::sandbox`] must grant
/// read on it: a confined profile denies dsbx's own state root, and dyld cannot load a
/// library it can't read — the process then aborts before `main()`.
///
/// Running as root, this is a **system** path rather than one under the state root. The
/// state root lives in `$HOME`, and root's home is `/var/root`, mode `0750` — a sandbox that
/// dropped to its own uid cannot traverse it, so dyld would silently skip the interposer and
/// the sandbox would run with none of the per-sandbox binding it was promised. Silently is
/// the problem: nothing fails, the app just binds the wildcard again.
///
/// Unprivileged, the per-user path is kept: without root there is no uid drop, so the
/// process that loads the dylib is the same user that staged it, and `0700` is free.
pub fn stage_dir() -> PathBuf {
    if unsafe { libc::geteuid() } == 0 {
        return PathBuf::from(SYSTEM_STAGE);
    }
    crate::state::root().join("cache")
}

fn dylib_path() -> std::io::Result<PathBuf> {
    stage_dylib(&stage_dir())
}

/// Stage the embedded interposer into `dir` (created `0700`) and return its path. Split out
/// from [`dylib_path`] so it can be tested against a scratch dir without touching the shared
/// state root.
fn stage_dylib(dir: &std::path::Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    std::fs::create_dir_all(dir)?;
    // As root the sandbox may run as a DIFFERENT uid, and dyld has to read this library
    // from that uid — so the path is traversable and the file readable, while staying
    // root-owned so only root can write it. Being readable was never the risk: the threat
    // is another user *planting* a dylib we would then inject, which write permission is
    // what governs. Unprivileged, nobody else needs to read it, so it stays 0700.
    let as_root = unsafe { libc::geteuid() } == 0;
    let (dir_mode, file_mode) = if as_root {
        (0o755, 0o644)
    } else {
        (0o700, 0o600)
    };
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(dir_mode))?;
    let path = dir.join(format!(
        "dsbx-bind-interpose-{}.dylib",
        INTERPOSE_DYLIB.len()
    ));

    // Reuse only a regular file the current user owns (not a symlink, not another user's
    // file). Anything else is discarded and rewritten.
    let me = unsafe { libc::getuid() };
    let trusted = std::fs::symlink_metadata(&path)
        .ok()
        .is_some_and(|m| m.is_file() && m.uid() == me && m.len() == INTERPOSE_DYLIB.len() as u64);
    if !trusted {
        let _ = std::fs::remove_file(&path);
        // A per-(pid, nonce) temp name so concurrent first-time launches don't collide on
        // the same O_EXCL create (which would fail one of them and skip its injection).
        static NONCE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let tmp = dir.join(format!(
            "dsbx-bind-interpose-{}-{}.tmp",
            std::process::id(),
            NONCE.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_file(&tmp);
        {
            // create_new (O_EXCL | O_CREAT) fails rather than following/clobbering an
            // existing path — the write can't be redirected through a planted symlink.
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(INTERPOSE_DYLIB)?;
        }
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(file_mode))?;
        std::fs::rename(&tmp, &path)?;
    }
    Ok(path)
}

/// If `env` requests per-sandbox binding (`DSBX_BIND_IP=...`), set
/// `DYLD_INSERT_LIBRARIES` (appending to any existing value) so the child inherits
/// the interposer through exec. No-op otherwise — sandboxes that don't opt in are
/// completely unaffected. Called after the policy env is applied, before exec.
pub fn maybe_inject(env: &[String]) {
    if !env
        .iter()
        .any(|kv| kv.starts_with(&format!("{BIND_IP_VAR}=")))
    {
        return;
    }
    let dylib = match dylib_path() {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(e) => {
            eprintln!("dsbx: could not stage bind interposer: {e}");
            return;
        }
    };
    let val = match std::env::var("DYLD_INSERT_LIBRARIES") {
        Ok(cur) if !cur.is_empty() => format!("{cur}:{dylib}"),
        _ => dylib,
    };
    std::env::set_var("DYLD_INSERT_LIBRARIES", val);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn scratch() -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        std::env::temp_dir().join(format!(
            "dsbx-interpose-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ))
    }

    #[test]
    fn stages_an_owner_only_dylib_and_is_idempotent() {
        let dir = scratch().join("cache");
        let p1 = stage_dylib(&dir).unwrap();
        assert!(p1.is_file());
        // The staged file is owned by us and has the exact embedded contents.
        let m = std::fs::metadata(&p1).unwrap();
        assert_eq!(m.uid(), unsafe { libc::getuid() }, "must be owned by us");
        assert_eq!(m.len(), INTERPOSE_DYLIB.len() as u64);
        // The containing dir is owner-only (no group/other access to a library we inject).
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "cache dir must be 0700, got {dir_mode:o}");
        // Idempotent: a second call trusts and reuses the same path, unchanged.
        let p2 = stage_dylib(&dir).unwrap();
        assert_eq!(p1, p2);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn a_planted_file_of_the_wrong_size_is_rewritten() {
        // A file we own but with unexpected contents (a stand-in for tampering) is not
        // trusted: it's discarded and the real dylib written. The length check is a proxy;
        // the load-bearing guard is the ownership check, exercised above.
        let dir = scratch().join("cache");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!(
            "dsbx-bind-interpose-{}.dylib",
            INTERPOSE_DYLIB.len()
        ));
        std::fs::write(&path, b"not the real dylib").unwrap();
        let staged = stage_dylib(&dir).unwrap();
        assert_eq!(staged, path);
        assert_eq!(
            std::fs::read(&staged).unwrap(),
            INTERPOSE_DYLIB,
            "a mismatched file must be replaced with the genuine dylib"
        );
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
