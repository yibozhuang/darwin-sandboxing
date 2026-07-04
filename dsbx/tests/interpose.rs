//! Root-gated integration test for the bind() interposer (networking Layer 0).
//! Proves the whole chain — build.rs's universal dylib, injection at exec, and the
//! interposition itself — by running a wildcard-binding process under dsbx with
//! DSBX_BIND_IP set and asserting it bound the assigned IP, not 0.0.0.0.
//!
//! Needs root (to alias a loopback IP), so it's #[ignore] by default. Run with:
//!   sudo -E cargo test -p dsbx --test interpose -- --ignored

use std::process::Command;

const DSBX: &str = env!("CARGO_BIN_EXE_dsbx");

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

#[test]
#[ignore = "needs root; run: sudo -E cargo test -p dsbx --test interpose -- --ignored"]
fn interposer_rebinds_wildcard_to_assigned_ip() {
    if !is_root() {
        eprintln!("skipping interposer test: not root");
        return;
    }
    let ip = "100.64.200.2";
    let port = "18080";
    let _ = Command::new("ifconfig")
        .args(["lo0", "alias", ip, "up"])
        .status();

    // A dsbx policy that runs the hidden `__bindprobe` (binds 0.0.0.0:<port>) with the
    // per-sandbox bind IP set — dsbx injects the interposer because DSBX_BIND_IP is set.
    let dir = std::env::temp_dir().join("dsbx-interpose-it");
    std::fs::create_dir_all(&dir).unwrap();
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        format!(
            "command = \"{DSBX}\"\n\
             args = [\"__bindprobe\", \"{port}\"]\n\
             env = [\"DSBX_BIND_IP={ip}\", \"PATH=/usr/bin:/bin\"]\n\n\
             [isolation]\n\
             allow_network = true\n"
        ),
    )
    .unwrap();

    let out = Command::new(DSBX)
        .args(["run", "-p"])
        .arg(&policy)
        .output()
        .expect("run dsbx");

    let _ = Command::new("ifconfig")
        .args(["lo0", "-alias", ip])
        .status();
    let _ = std::fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains(&format!("bound {ip}:{port}")),
        "interposer should rebind 0.0.0.0 -> {ip}; got stdout={stdout:?} stderr={stderr:?}"
    );
}
