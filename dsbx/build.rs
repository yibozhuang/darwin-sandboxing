// SPDX-License-Identifier: MIT

// Compile the bind() interposer (bindshim.rs, a no_std cdylib) at build time and
// dsbx embeds the bytes (include_bytes!) to inject at runtime — so dsbx stays a
// self-contained binary with no external dylib to ship.
//
// We build it universal (arm64 + x86_64) via `rustc` per target + `lipo`, so the
// interposer matches the sandboxed process whether it runs native or under Rosetta.
// A target that isn't installed is skipped with a warning (build still succeeds,
// single-arch); add both with: rustup target add aarch64-apple-darwin x86_64-apple-darwin

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bindshim.rs");
    // The container-based sandbox API (sandbox_compile_string / sandbox_apply, used in
    // sys.rs) lives in libsandbox, which libSystem does NOT reexport (unlike the legacy
    // sandbox_init). Link it explicitly.
    println!("cargo:rustc-link-lib=sandbox");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());

    let mut slices: Vec<PathBuf> = Vec::new();
    for target in ["aarch64-apple-darwin", "x86_64-apple-darwin"] {
        let slice = out.join(format!("bindshim-{target}.dylib"));
        let ok = Command::new(&rustc)
            .args([
                "--edition",
                "2021",
                "--target",
                target,
                "--crate-type",
                "cdylib",
                "-Copt-level=z",
                "-Cpanic=abort",
                "-Cstrip=symbols",
                "-Clto=yes",
                "-Clink-arg=-lSystem",
                "-o",
            ])
            .arg(&slice)
            .arg("bindshim.rs")
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            slices.push(slice);
        } else {
            println!(
                "cargo:warning=skipping interposer arch {target} (for universal: rustup target add {target})"
            );
        }
    }
    assert!(
        !slices.is_empty(),
        "failed to build the bind interposer for any architecture"
    );

    let dylib = out.join("libdsbxbind.dylib");
    let status = Command::new("lipo")
        .arg("-create")
        .args(&slices)
        .arg("-o")
        .arg(&dylib)
        .status()
        .expect("run lipo to assemble the interposer");
    assert!(status.success(), "lipo failed to assemble the interposer");
}
