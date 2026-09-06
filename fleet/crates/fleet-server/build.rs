// SPDX-License-Identifier: MIT

//! Guarantee `fleet/ui/dist` exists before `include_dir!` reads it at compile time.
//!
//! The dashboard is a TypeScript SPA built by `make ui`, and its output is gitignored —
//! so on a fresh clone, or in any build that hasn't run `make ui`, the directory simply
//! isn't there and `include_dir!` would fail to compile. Writing a placeholder here keeps the
//! node toolchain a requirement of `make ui` alone: `cargo build` and `cargo test` work
//! on a machine with no npm at all, and the binary they produce serves a page that says
//! exactly why it is a placeholder rather than 404ing or, worse, failing to build.
//!
//! A real `make ui` overwrites `index.html` and `assets/`, so this never masks a build.

use std::path::Path;

fn main() {
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/dist");
    // Rebuild when the SPA is rebuilt. `include_dir!` reads the tree at macro expansion,
    // and without this cargo has no idea those files are inputs — you would `make ui`
    // and get the previous bundle baked into the binary.
    println!("cargo:rerun-if-changed={}", dist.display());

    let index = dist.join("index.html");
    if index.exists() {
        return;
    }
    if std::fs::create_dir_all(&dist).is_err() {
        return; // a read-only build tree: the include_dir! below will report it properly
    }
    let _ = std::fs::write(&index, PLACEHOLDER);
}

/// Deliberately dependency-free and tiny: it is compiled into every binary built
/// without a prior `make ui`, including every developer's debug build.
const PLACEHOLDER: &str = r##"<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>fleet — dashboard not built</title>
<style>
  :root { color-scheme: light dark; }
  body { margin:0; display:grid; place-items:center; min-height:100vh;
         font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  main { max-width:32rem; padding:2rem; }
  h1 { font-size:1.25rem; margin:0 0 .5rem; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
         background:color-mix(in srgb, currentColor 10%, transparent);
         padding:.15em .4em; border-radius:4px; }
  p { opacity:.8; }
</style>
<main>
  <h1>The dashboard hasn't been built</h1>
  <p>This control plane is running, but its web UI was not compiled into the binary.
     Build it with <code>make ui</code> and rebuild, or use the
     <a href="/api/v1/kinds">REST API</a> and the <code>fleet</code> CLI.</p>
  <p>The API itself is unaffected — only this page is a placeholder.</p>
</main>
"##;
