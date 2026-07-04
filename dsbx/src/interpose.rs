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
fn dylib_path() -> std::io::Result<PathBuf> {
    let path = std::env::temp_dir().join(format!(
        "dsbx-bind-interpose-{}.dylib",
        INTERPOSE_DYLIB.len()
    ));
    if !path.exists() {
        // Write atomically so concurrent launches don't see a partial file.
        let tmp = path.with_extension("tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(INTERPOSE_DYLIB)?;
        }
        let _ = std::fs::rename(&tmp, &path);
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
