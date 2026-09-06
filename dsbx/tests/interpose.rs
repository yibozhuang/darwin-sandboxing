// SPDX-License-Identifier: MIT

//! Integration tests for the bind() interposer (networking Layer 0).
//!
//! They prove the whole chain — build.rs's universal dylib, injection at exec, and the
//! interposition itself — by running a wildcard-binding process under dsbx with
//! `DSBX_BIND_IP` set and asserting what it actually bound.
//!
//! Most of these need **no root**: `127.0.0.1` already exists, so the rewrite can be
//! observed without aliasing anything. That matters — the IPv6 case below is the one that
//! silently broke co-located sandboxes, and a test only root can run is a test CI never
//! runs. The root-gated test at the bottom additionally covers a real per-sandbox alias.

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

fn unique_dir(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "dsbx-interpose-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Run `__bindprobe <port> <family>` under dsbx with the given env, and return what it
/// printed — `bound <addr>` when the bind succeeded.
fn probe(tag: &str, family: &str, port: u16, env: &[&str]) -> String {
    let dir = unique_dir(tag);
    let policy = dir.join("policy.toml");
    let env_list: Vec<String> = env
        .iter()
        .chain(["PATH=/usr/bin:/bin"].iter())
        .map(|e| format!("\"{e}\""))
        .collect();
    std::fs::write(
        &policy,
        format!(
            "command = \"{DSBX}\"\n\
             args = [\"__bindprobe\", \"{port}\", \"{family}\"]\n\
             env = [{}]\n\n\
             [isolation]\n\
             allow_network = true\n",
            env_list.join(", ")
        ),
    )
    .unwrap();
    let out = Command::new(DSBX)
        .args(["run", "-p"])
        .arg(&policy)
        // Its own state root, so the staged dylib and any concurrent test don't interact.
        .env("DSBX_ROOT", dir.join("root"))
        .output()
        .expect("run dsbx");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        stdout.contains("bound "),
        "probe {family}:{port} did not bind: stdout={stdout:?} stderr={stderr:?}"
    );
    stdout
        .lines()
        .find(|l| l.starts_with("bound "))
        .unwrap()
        .to_string()
}

/// Run `__bindprobe` with extra `[isolation]` lines, and report whether the bind succeeded
/// rather than asserting it did — these tests are about binds that must be *refused*.
fn try_probe(tag: &str, family: &str, port: u16, env: &[&str], iso: &str) -> (bool, String) {
    try_probe_cmd(tag, &["__bindprobe", &port.to_string(), family], env, iso)
}

/// The same, for a probe that takes its own argument list.
fn try_probe_cmd(tag: &str, args: &[&str], env: &[&str], iso: &str) -> (bool, String) {
    let dir = unique_dir(tag);
    let policy = dir.join("policy.toml");
    let env_list: Vec<String> = env
        .iter()
        .chain(["PATH=/usr/bin:/bin"].iter())
        .map(|e| format!("\"{e}\""))
        .collect();
    let arg_list: Vec<String> = args.iter().map(|a| format!("\"{a}\"")).collect();
    std::fs::write(
        &policy,
        format!(
            "command = \"{DSBX}\"\n\
             args = [{}]\n\
             env = [{}]\n\n\
             [isolation]\n\
             allow_network = true\n\
             {iso}\n",
            arg_list.join(", "),
            env_list.join(", ")
        ),
    )
    .unwrap();
    let out = Command::new(DSBX)
        .args(["run", "-p"])
        .arg(&policy)
        .env("DSBX_ROOT", dir.join("root"))
        .output()
        .expect("run dsbx");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
    let bound = all
        .lines()
        .find(|l| l.starts_with("bound "))
        .map(str::to_string);
    match bound {
        Some(b) => (true, b),
        None => (false, all),
    }
}

/// **A managed sandbox cannot bind, on any address — its own included.**
///
/// This is the enforced half of the per-sandbox address. Seatbelt cannot filter a bind by
/// address, so the operation is taken away entirely and the sandbox's own ports are handed
/// to it already bound. `127.0.0.1` here stands in for a neighbour's address: the point is
/// that naming an address explicitly — the case the wildcard rewrite deliberately ignores —
/// no longer gets you the port.
#[test]
fn a_reserved_port_cannot_be_bound_by_the_process() {
    let (ok, out) = try_probe(
        "denied",
        "127.0.0.1",
        18140,
        &["DSBX_BIND_IP=127.0.0.1"],
        "listen_ports = []",
    );
    assert!(!ok, "the bind should have been refused, got {out:?}");
}

/// **The hole this closes: a port nobody declared.**
///
/// Reserving only the declared ports left every other one free — a sandbox could take an
/// undeclared port on a co-located neighbour's address and receive its traffic. A managed
/// sandbox now cannot bind at all, so an undeclared port is refused exactly like a declared
/// one. If this test ever passes, that hole is back.
#[test]
fn an_undeclared_port_cannot_be_bound_either() {
    let (ok, out) = try_probe(
        "undeclared",
        "127.0.0.1",
        18144,
        &["DSBX_BIND_IP=127.0.0.1"],
        // Managed, and 18144 is deliberately NOT in the list. The declared port here must be
        // one no other test uses: declaring it PRE-BINDS it, and these run in parallel.
        "listen_ports = [18146]",
    );
    assert!(
        !ok,
        "an undeclared port must be refused, not quietly bound: {out:?}"
    );
}

/// …and the same for a wildcard, which is the cheaper attack: it takes the port on EVERY
/// address at once, so it never needs to know a neighbour's.
#[test]
fn an_undeclared_wildcard_bind_is_refused() {
    let (ok, out) = try_probe(
        "undeclared-wild",
        "v4",
        18145,
        &["DSBX_BIND_IP=127.0.0.1"],
        "listen_ports = []",
    );
    assert!(!ok, "a wildcard sweep must be refused: {out:?}");
}

/// **Pre-binding a declared port is what defends it — not the bind deny alone.**
///
/// `(deny network-bind)` removes `bind()`, but not every route to a port: `connectx` takes a
/// source *port*, and Seatbelt classes it as `network-outbound`, so the deny does not reach
/// it. Measured: a sandbox can claim an unheld UDP port that way, disconnect, and receive
/// datagrams addressed to it on any local address.
///
/// What stops it is that the port is already taken — `spawn::prebind` binds every declared
/// port (SOCK_DGRAM as well as SOCK_STREAM) before the sandbox is confined, and the claim
/// then fails with `EADDRINUSE`. This pins that, in both directions: **declared refuses,
/// undeclared succeeds.** The second half is not a wish — it is the residual, and a test
/// that pretends otherwise would be lying about the model.
#[test]
fn a_declared_udp_port_resists_a_connectx_claim() {
    let declared = 18160u16;
    let undeclared = 18161u16;
    let dir = unique_dir("claim");
    let policy = dir.join("policy.toml");
    let write = |port: u16| {
        std::fs::write(
            &policy,
            format!(
                "command = \"{DSBX}\"\n\
                 args = [\"__claimprobe\", \"{port}\"]\n\
                 env = [\"PATH=/usr/bin:/bin\", \"DSBX_BIND_IP=127.0.0.1\"]\n\n\
                 [isolation]\n\
                 allow_network = true\n\
                 listen_ports = [{declared}]\n"
            ),
        )
        .unwrap();
    };
    let run = || {
        let out = Command::new(DSBX)
            .args(["run", "-p"])
            .arg(&policy)
            .env("DSBX_ROOT", dir.join("root"))
            .output()
            .expect("run dsbx");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };

    write(declared);
    let held = run();
    assert!(
        held.contains("Address already in use"),
        "a declared port must already be held, so the claim is refused: {held}"
    );

    // The residual, stated honestly: nothing holds an undeclared port, so it can be claimed.
    // If this ever starts failing, the model got STRONGER — reread it before "fixing".
    write(undeclared);
    let free = run();
    assert!(
        free.contains("claimed"),
        "expected the documented residual (an undeclared UDP port is claimable): {free}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// **The owner of a specific address keeps its traffic, even when a sandbox holds the
/// wildcard on the same port.**
///
/// This is the property the whole listening defence now rests on, and it is subtler than
/// "the port is taken". A plain `connectx` claim loses to a bound port with `EADDRINUSE` —
/// but with `SO_REUSEADDR` the claim *succeeds*, sitting on `0.0.0.0:<port>` beside the
/// owner's `<addr>:<port>`. Measured: macOS still delivers to the most specific match, so
/// the owner receives and the wildcard holder gets only traffic for addresses nobody claimed
/// specifically.
///
/// That is exactly why `spawn::prebind` binds the sandbox's **own address** rather than the
/// wildcard. If it were ever changed to bind `0.0.0.0`, this delivery rule would stop
/// protecting anyone and the change would otherwise look harmless — so it is pinned here.
#[test]
fn the_specific_address_owner_still_receives_despite_a_wildcard_claim() {
    let port = 18170u16;
    // Stand in for the pre-bound socket: specific address, SO_REUSEADDR, exactly as
    // `prebind` creates it.
    let victim = std::net::UdpSocket::bind(("127.0.0.1", port)).expect("victim bind");
    victim
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();

    let dir = unique_dir("wildcard-claim");
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        format!(
            "command = \"{DSBX}\"\n\
             args = [\"__claimprobe\", \"{port}\", \"reuse\", \"4000\"]\n\
             env = [\"PATH=/usr/bin:/bin\", \"DSBX_BIND_IP=127.0.0.1\"]\n\n\
             [isolation]\n\
             allow_network = true\n\
             listen_ports = []\n"
        ),
    )
    .unwrap();
    let mut attacker = Command::new(DSBX)
        .args(["run", "-p"])
        .arg(&policy)
        .env("DSBX_ROOT", dir.join("root"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("run dsbx");
    std::thread::sleep(std::time::Duration::from_millis(1200));

    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .send_to(b"for-the-owner", ("127.0.0.1", port))
        .expect("send");

    let mut buf = [0u8; 32];
    let got = victim.recv_from(&mut buf).map(|(n, _)| buf[..n].to_vec());
    let _ = attacker.kill();
    let _ = attacker.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        got.ok().as_deref(),
        Some(&b"for-the-owner"[..]),
        "a sandbox holding the wildcard must not take traffic addressed to the owner"
    );
}

/// **If dsbx cannot reserve a declared port, the sandbox fails CLOSED.**
///
/// `prebind` is best-effort per port — something else on the host may already hold it. The
/// dangerous outcome would be a fallback: no pre-bound socket to hand over, so the process
/// performs its own bind and lands on the wildcard, taking the port on every address. It
/// does not. The profile denies the bind regardless of whether the reservation succeeded, so
/// an unreservable port surfaces as a refusal the workload can see rather than as silent
/// over-broad exposure.
#[test]
fn an_unreservable_port_refuses_rather_than_falling_back() {
    let port = 18181u16;
    // Stand in for a host daemon that got there first.
    let _squatter = std::net::TcpListener::bind(("127.0.0.1", port)).expect("squatter bind");
    let (ok, out) = try_probe(
        "unreservable",
        "v4",
        port,
        &["DSBX_BIND_IP=127.0.0.1"],
        &format!("listen_ports = [{port}]"),
    );
    assert!(
        !ok,
        "a port dsbx could not reserve must be refused, never bound on the wildcard: {out}"
    );
}

/// **Abusing the handover never widens the sandbox's reach.**
///
/// The handover is a convenience; the profile's blanket bind deny is the enforcement. So the
/// bar for every one of these is the same: end refused, or end on the sandbox's own address.
/// A wildcard would mean the workload had taken the port on *every* address — its
/// neighbours' included — which is the outcome the whole mechanism exists to prevent.
///
/// `corrupt` is the one with teeth: the interposer reads `DSBX_LISTEN_FDS` with `getenv` at
/// bind time, and a workload owns its own environment, so it can point that variable
/// anywhere. It must not be trusted into a fallback bind.
#[test]
fn abusing_the_handover_never_yields_a_wildcard() {
    // Distinct ports — declaring one pre-binds it, and tests run in parallel.
    for (case, port) in [("options", 18190u16), ("double", 18191), ("closed", 18193)] {
        let (ok, out) = try_probe_cmd(
            &format!("abuse-{case}"),
            &["__handoverprobe", &port.to_string(), case],
            &["DSBX_BIND_IP=127.0.0.1"],
            &format!("listen_ports = [{port}]"),
        );
        assert!(ok, "{case}: expected a successful bind, got {out}");
        assert_eq!(
            out,
            format!("bound 127.0.0.1:{port}"),
            "{case}: must land on the sandbox's own address, never the wildcard"
        );
    }

    // A forged DSBX_LISTEN_FDS must fail closed rather than fall back to a real bind.
    let (ok, out) = try_probe_cmd(
        "abuse-corrupt",
        &["__handoverprobe", "18192", "corrupt"],
        &["DSBX_BIND_IP=127.0.0.1"],
        "listen_ports = [18192]",
    );
    assert!(
        !ok,
        "a forged DSBX_LISTEN_FDS must be refused, not fall back to a bind: {out}"
    );
}

/// **A workload CAN forge its source address past the interposer — pf is what stops it.**
///
/// The interposer pins a datagram's source only when the caller brings no control data of
/// its own; a caller that supplies its own `IP_PKTINFO` is left alone, because merging into
/// an arbitrary control buffer needs an allocator `no_std` does not have. This asserts the
/// consequence rather than describing it: the forged source reaches the receiver.
///
/// So the interposer is **not** the boundary for outbound identity, and nothing here should
/// ever be written as though it were. The boundary is the pf rule keyed on the sandbox's
/// uid (`block drop out quick inet from ! <ip> to <overlay> user <uid>`), which a workload
/// cannot influence. Two things follow, and both matter:
///   * a deployment without those pf rules loaded has **no** defence against this;
///   * this test failing means the interposer started rewriting caller-supplied control
///     data — read it before "fixing", because the assertion is the honest state of the
///     model, not a wish.
#[test]
fn a_workload_can_forge_its_source_past_the_interposer() {
    let Some(lan) = a_non_loopback_v4() else {
        eprintln!("skipping: no non-loopback IPv4 to forge");
        return;
    };
    let rx = std::net::UdpSocket::bind("0.0.0.0:0").expect("receiver");
    rx.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let port = rx.local_addr().unwrap().port();

    // The sandbox's own address is 127.0.0.1; it claims `lan` instead.
    let (_ok, _out) = try_probe_cmd(
        "forge",
        &["__forgeprobe", &port.to_string(), &lan],
        &["DSBX_BIND_IP=127.0.0.1", "DSBX_BIND_NET=127.0.0.0/8"],
        "listen_ports = []",
    );
    let mut buf = [0u8; 16];
    let (_, from) = rx.recv_from(&mut buf).expect("no datagram arrived");
    assert_eq!(
        from.ip().to_string(),
        lan,
        "the interposer is documented as stepping aside here; if the source is now the \
         sandbox's own, the behaviour changed and the docs saying pf is the boundary need \
         revisiting"
    );
}

/// **A squatter on the wildcard must not stop a sandbox reserving its own port.**
///
/// The availability side of the same coin. A workload can hold `0.0.0.0:<port>` — by
/// releasing its own reservation and re-taking it, or via a `connectx` claim — and on BSD a
/// later bind of `<addr>:<port>` normally loses to that with `EADDRINUSE`. Combined with the
/// fail-closed rule (a port dsbx cannot reserve is refused outright), one sandbox could stop
/// every future neighbour on the node from ever listening on that port.
///
/// It cannot, and the reason is narrow: `prebind` sets `SO_REUSEADDR`, which makes the
/// specific-address reservation win regardless of the squatter. Measured — with the flag the
/// bind succeeds against a squatter, without it the bind is refused.
///
/// That flag reads like a TIME_WAIT convenience, so this test exists to catch its removal:
/// dropping it would silently hand every workload a denial-of-service against its
/// neighbours, and nothing else in the suite would notice.
#[test]
fn a_wildcard_squatter_cannot_deny_a_sandbox_its_declared_port() {
    let port = 18200u16;
    // The attacker: holds the wildcard, deliberately WITHOUT SO_REUSEADDR, which is the
    // combination that refuses a plain competing bind.
    let squatter = std::net::TcpListener::bind(("0.0.0.0", port)).expect("squatter bind");

    let (ok, out) = try_probe(
        "squatted",
        "v4",
        port,
        &["DSBX_BIND_IP=127.0.0.1"],
        &format!("listen_ports = [{port}]"),
    );
    drop(squatter);
    assert!(
        ok,
        "a squatter on the wildcard must not deny the sandbox its own address: {out}"
    );
    assert_eq!(
        out,
        format!("bound 127.0.0.1:{port}"),
        "and it must still land on its own address"
    );
}

/// **A sandbox cannot dial a socket under the runtime's state root — live.**
///
/// The profile test asserts the rule is written; this asserts the kernel enforces it. That
/// distinction earned its place: a unix socket is reached by a *network* rule, not a file
/// rule, so a sandbox that can neither stat nor list a socket path can still `connect()` to
/// it. The socket in question (`control.sock`) execs caller-supplied argv inside the sandbox
/// group, so reaching one belonging to *another* sandbox is code execution.
///
/// Deliberately run **unconfined** — no `--allow-ro`/`--allow-rw`. A confined sandbox was
/// already covered by the blanket unix-socket deny; unconfined was the case that connected
/// before this rule existed, so it is the case worth guarding.
#[test]
fn a_sandbox_cannot_dial_a_socket_in_the_state_root() {
    let dir = unique_dir("ctlsock");
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    // Short path: macOS caps sun_path at 104 bytes, and overrunning it fails with an errno
    // that looks nothing like a policy refusal.
    let sock_dir = std::path::PathBuf::from(format!("/tmp/dsbx-ctl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sock_dir);
    std::fs::create_dir_all(&sock_dir).unwrap();
    let sock = sock_dir.join("control.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind test socket");

    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        format!(
            "command = \"{DSBX}\"\n\
             args = [\"__unixprobe\", \"{}\"]\n\
             env = [\"PATH=/usr/bin:/bin\"]\n\n\
             [isolation]\n\
             allow_network = true\n",
            sock.display()
        ),
    )
    .unwrap();
    let out = Command::new(DSBX)
        .args(["run", "-p"])
        .arg(&policy)
        // The rule covers whatever DSBX_ROOT points at, so point it at the socket's dir.
        .env("DSBX_ROOT", &sock_dir)
        .output()
        .expect("run dsbx");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    drop(listener);
    let _ = std::fs::remove_dir_all(&sock_dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !all.contains("connected"),
        "a sandbox reached a socket in the state root — that is an exec primitive: {all}"
    );
    assert!(
        all.contains("refused"),
        "expected an explicit refusal, got: {all}"
    );
}

/// **A confined sandbox cannot read another sandbox's private `$TMPDIR`.**
///
/// This is the guarantee keg and fleet rely on — they always launch with an allowed set, so
/// everything outside it is denied and one workload's scratch space is unreadable by the
/// next. Worth pinning precisely because the neighbouring claim is *not* true: without an
/// allowed set, reads are open by design and a co-located sandbox under the same uid can
/// read that directory despite its `0700` mode. Measured both ways; only the confined half
/// is a property anyone should depend on.
#[test]
fn a_confined_sandbox_cannot_read_another_sandboxs_private_tmp() {
    let dir = unique_dir("tmpsnoop");
    let allowed = dir.join("allowed");
    std::fs::create_dir_all(&allowed).unwrap();

    // Sandbox A: gets a private TMPDIR, writes a secret, and reports where it went.
    let a = dir.join("a.toml");
    std::fs::write(
        &a,
        "command = \"/bin/sh\"\n\
         args = [\"-c\", \"echo SECRET > $TMPDIR/s; echo $TMPDIR\"]\n\
         env = [\"PATH=/usr/bin:/bin\"]\n\n\
         [isolation]\n\
         private_tmp = true\n\
         allow_exec = true\n",
    )
    .unwrap();
    let out = Command::new(DSBX)
        .args(["run", "-p"])
        .arg(&a)
        .env("DSBX_ROOT", dir.join("root"))
        .output()
        .expect("run A");
    let tmp_a = String::from_utf8_lossy(&out.stdout)
        .lines()
        .rfind(|l| l.contains("dsbx-tmp-"))
        .map(str::to_string)
        .expect("A did not report its TMPDIR");
    assert!(
        std::path::Path::new(&format!("{tmp_a}/s")).exists(),
        "A's secret was not written; the test would prove nothing"
    );

    // Sandbox B: confined to an unrelated directory, tries to read it.
    let b = dir.join("b.toml");
    std::fs::write(
        &b,
        format!(
            "command = \"/bin/sh\"\n\
             args = [\"-c\", \"cat {tmp_a}/s\"]\n\
             env = [\"PATH=/usr/bin:/bin\"]\n\n\
             [isolation]\n\
             allow_exec = true\n"
        ),
    )
    .unwrap();
    let out = Command::new(DSBX)
        .args(["run", "--allow-rw"])
        .arg(&allowed)
        .arg("-p")
        .arg(&b)
        .env("DSBX_ROOT", dir.join("root"))
        .output()
        .expect("run B");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&tmp_a);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !all.contains("SECRET"),
        "a confined sandbox read another's private temp: {all}"
    );
}

/// **A sandbox cannot widen its own confinement by nesting the runtime inside itself.**
///
/// The most complete escape available if it worked: a confined workload that may `exec`
/// re-runs `dsbx` with `--allow-rw /` and gets a child holding permissions its parent was
/// denied. It does not — the nested `sandbox_apply` is itself refused, so the inner command
/// never runs at all. Fail-closed, rather than quietly running under the outer profile.
///
/// Pinned because the failure mode is the fragile part: making a `sandbox_apply` error
/// non-fatal would look like robustness ("the profile is already applied, carry on") and
/// would turn this into a working escape.
#[test]
fn a_nested_sandbox_cannot_widen_confinement() {
    let dir = unique_dir("nested");
    let allowed = dir.join("allowed");
    std::fs::create_dir_all(&allowed).unwrap();
    let secret = dir.join("outside-secret");
    std::fs::write(&secret, "OUTSIDE-SECRET").unwrap();

    let inner = allowed.join("inner.toml");
    std::fs::write(
        &inner,
        format!(
            "command = \"/bin/sh\"\nargs = [\"-c\", \"cat {}\"]\n\
             env = [\"PATH=/usr/bin:/bin\"]\n\n[isolation]\nallow_exec = true\n",
            secret.display()
        ),
    )
    .unwrap();
    let script = allowed.join("attack.sh");
    std::fs::write(
        &script,
        format!(
            "cat {}\n{DSBX} run --allow-rw / -p {}\n",
            secret.display(),
            inner.display()
        ),
    )
    .unwrap();
    let outer = dir.join("outer.toml");
    std::fs::write(
        &outer,
        format!(
            "command = \"/bin/sh\"\nargs = [\"{}\"]\n\
             env = [\"PATH=/usr/bin:/bin\", \"DSBX_ROOT={}\"]\n\n\
             [isolation]\nallow_exec = true\n",
            script.display(),
            dir.join("root").display()
        ),
    )
    .unwrap();

    let out = Command::new(DSBX)
        .args(["run", "--allow-rw"])
        .arg(&allowed)
        .arg("-p")
        .arg(&outer)
        .env("DSBX_ROOT", dir.join("root"))
        .output()
        .expect("run outer");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !all.contains("OUTSIDE-SECRET"),
        "a nested dsbx widened the sandbox's reach: {all}"
    );
    // The absence of the secret is only meaningful if the attempt actually happened — this
    // would otherwise pass just as happily on a sandbox that failed to start.
    assert!(
        all.contains("Operation not permitted"),
        "expected the refusals that prove the attack ran; got: {all}"
    );
}

/// **`connectx` is pinned too — `connect` is not the only way to open a connection.**
///
/// Found in the field, not here, which is the point of the test. The interposer covered
/// `connect`/`sendto`/`sendmsg` but not `connectx`, so anything using it — macOS's own `nc`,
/// and by extension Network.framework — went out under the *route's* address instead of the
/// sandbox's. On a node with the anti-spoof rule loaded that traffic is then dropped by the
/// sandbox's own rule, and `block drop` sends no RST, so the app just hangs until it times
/// out. Nothing in the suite noticed, because every existing test drove `connect`.
///
/// Measured at a receiver, since a `connectx`-pinned socket reports its source through
/// `getsockname` only after the association is set up.
#[test]
fn a_connectx_connection_is_pinned_like_connect() {
    let Some(lan) = a_non_loopback_v4() else {
        eprintln!("skipping: no non-loopback IPv4 to distinguish a pinned source");
        return;
    };
    let rx = std::net::UdpSocket::bind("0.0.0.0:0").expect("receiver");
    rx.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let port = rx.local_addr().unwrap().port();

    // Pin to `lan` while the destination is loopback, so the route's own choice (127.0.0.1)
    // is distinguishable from a source the interposer actually selected.
    try_probe_cmd(
        "connectx-pin",
        &["__connectxprobe", "127.0.0.1", &port.to_string()],
        &[&format!("DSBX_BIND_IP={lan}"), "DSBX_BIND_NET=127.0.0.0/8"],
        "",
    );
    let mut buf = [0u8; 8];
    let (_, from) = rx.recv_from(&mut buf).expect("no datagram arrived");
    assert_eq!(
        from.ip().to_string(),
        lan,
        "a connectx connection was not pinned to the sandbox's address — on a node with the \
         anti-spoof rule loaded its traffic is dropped, and `block drop` sends no RST, so the \
         app just hangs until it times out"
    );
}

/// **A SIP-protected entrypoint is called out at launch, instead of hanging later.**
///
/// macOS strips `DYLD_INSERT_LIBRARIES` from a restricted binary and everything it execs, so
/// a sandbox entered through `/bin/sh` gets no source pinning at all. The firewall then drops
/// its traffic to the pinned range — and a dropped packet produces no error, so the workload
/// hangs with nothing to explain it. That cost several passes to attribute on a live node,
/// which is the whole argument for saying it once at startup.
///
/// Deliberately a warning, not a refusal: a sandbox that never touches the pinned range works
/// fine this way, and failing it would break working configurations.
#[test]
fn a_sip_protected_entrypoint_is_warned_about() {
    let dir = unique_dir("sipwarn");
    let policy = dir.join("policy.toml");
    let write = |env: &str| {
        std::fs::write(
            &policy,
            format!(
                "command = \"/bin/sh\"\n\
                 args = [\"-c\", \"echo ran\"]\n\
                 env = [{env}]\n\n\
                 [isolation]\n\
                 allow_exec = true\n"
            ),
        )
        .unwrap();
    };
    let run = || {
        let out = Command::new(DSBX)
            .args(["run", "-p"])
            .arg(&policy)
            .env("DSBX_ROOT", dir.join("root"))
            .output()
            .expect("run dsbx");
        String::from_utf8_lossy(&out.stderr).to_string()
    };

    write("\"PATH=/usr/bin:/bin\", \"DSBX_BIND_IP=127.0.0.1\"");
    let warned = run();
    assert!(
        warned.contains("SIP-protected") && warned.contains("DYLD_INSERT_LIBRARIES"),
        "a restricted entrypoint with per-sandbox networking must be called out: {warned}"
    );

    // Without a per-sandbox address nothing depends on the injection, so staying silent is
    // the point — a warning on every plain `dsbx run` would train people to ignore it.
    write("\"PATH=/usr/bin:/bin\"");
    let quiet = run();
    assert!(
        !quiet.contains("SIP-protected"),
        "must not warn when no per-sandbox address is configured: {quiet}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A disconnected UDP claim cannot receive unsolicited datagrams on an undeclared port.
/// `connectx` selects the source port through `network-outbound`; after disconnecting,
/// delivery is subject to `network-inbound`. The connected case is tested separately below.
#[test]
fn a_disconnected_claim_receives_nothing() {
    let declared = 18530u16;
    let target = 18531u16; // deliberately NOT declared
    let dir = unique_dir("claim-recv");
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        format!(
            "command = \"{DSBX}\"\n\
             args = [\"__claimprobe\", \"{target}\", \"reuse\", \"3000\"]\n\
             env = [\"PATH=/usr/bin:/bin\", \"DSBX_BIND_IP=127.0.0.1\"]\n\n\
             [isolation]\n\
             allow_network = true\n\
             listen_ports = [{declared}]\n"
        ),
    )
    .unwrap();
    let child = Command::new(DSBX)
        .args(["run", "-p"])
        .arg(&policy)
        .env("DSBX_ROOT", dir.join("root"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("run dsbx");

    // Give it time to claim, then send exactly what an attacker would be trying to steal.
    std::thread::sleep(std::time::Duration::from_millis(1200));
    let _ = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .send_to(b"VICTIM-TRAFFIC", ("127.0.0.1", target));

    let out = child.wait_with_output().expect("probe");
    let all = String::from_utf8_lossy(&out.stdout).to_string();
    let _ = std::fs::remove_dir_all(&dir);

    // The claim itself is expected to succeed — that is not the vulnerability.
    assert!(
        all.contains("claim-held") || all.contains("claimed"),
        "the probe never claimed the port, so this proves nothing: {all}"
    );
    assert!(
        !all.contains("VICTIM-TRAFFIC"),
        "a claimed port received traffic — the inbound allow-list is not holding: {all}"
    );
}

#[test]
fn a_connected_claim_cannot_steal_a_wildcard_listeners_datagrams() {
    use std::io::{BufRead, BufReader, Read};
    use std::net::UdpSocket;
    use std::process::Stdio;
    use std::time::Duration;

    for (managed, injected) in [(false, true), (true, true), (true, false)] {
        let victim = UdpSocket::bind("0.0.0.0:0").unwrap();
        victim
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = victim.local_addr().unwrap().port();
        let peer = sender.local_addr().unwrap().port();
        let dir = unique_dir("connected-claim");
        let policy = dir.join("policy.toml");
        std::fs::write(&policy, format!(
            "command = {DSBX:?}\nargs = [\"__claimprobe\", \"{target}\", \"reuse\", \"1500\", \"{peer}\"]\n\
             env = [{}]\n[isolation]\nallow_network = true\n{}",
            if injected { "\"DSBX_BIND_IP=127.0.0.1\"" } else { "" },
            if managed { "listen_ports = []\n" } else { "" }
        )).unwrap();
        let mut child = Command::new(DSBX)
            .args(["run", "-p"])
            .arg(&policy)
            .env("DSBX_ROOT", dir.join("root"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut output = String::new();
        stdout.read_line(&mut output).unwrap();
        sender
            .send_to(b"VICTIM-TRAFFIC", ("127.0.0.1", target))
            .unwrap();
        stdout.read_to_string(&mut output).unwrap();
        let result = child.wait_with_output().unwrap();
        let mut buf = [0; 64];
        let received = victim.recv(&mut buf).ok();
        if managed {
            assert!(!result.status.success(), "claim succeeded: {output}");
            assert!(String::from_utf8_lossy(&result.stderr).contains("Address already in use"));
            assert_eq!(
                received.map(|n| &buf[..n]),
                Some(b"VICTIM-TRAFFIC".as_slice())
            );
        } else {
            assert!(result.status.success(), "control failed: {output}");
            assert!(output.contains("claim-received VICTIM-TRAFFIC"), "{output}");
            assert!(received.is_none(), "control did not intercept the datagram");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// **A handed-over socket must actually serve, not merely exist.**
///
/// Under handover the process is given a descriptor dsbx bound, in dsbx's family — an app
/// that asked for `[::]`, or even for IPv6 *exclusively*, receives an `AF_INET` socket,
/// because the sandbox's address is IPv4. Binding only proves the substitution happened;
/// a socket that binds and reports an address while refusing every connection is a silent
/// outage, which is worse than a refusal. So each family serves a real client.
#[test]
fn a_handed_over_socket_serves_a_real_client() {
    use std::io::{Read, Write};
    // Distinct ports: declaring one PRE-BINDS it, and these tests run in parallel.
    for (family, port) in [("v4", 18150u16), ("v6", 18151), ("v6only", 18152)] {
        let dir = unique_dir(&format!("serve-{family}"));
        let policy = dir.join("policy.toml");
        std::fs::write(
            &policy,
            format!(
                "command = \"{DSBX}\"\n\
                 args = [\"__serveprobe\", \"{port}\", \"{family}\"]\n\
                 env = [\"PATH=/usr/bin:/bin\", \"DSBX_BIND_IP=127.0.0.1\"]\n\n\
                 [isolation]\n\
                 allow_network = true\n\
                 listen_ports = [{port}]\n"
            ),
        )
        .unwrap();
        let mut child = Command::new(DSBX)
            .args(["run", "-p"])
            .arg(&policy)
            .env("DSBX_ROOT", dir.join("root"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("run dsbx");

        // Retry the dial: the sandbox has to get all the way to `accept` first.
        let mut echoed: Option<Vec<u8>> = None;
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
                continue;
            };
            c.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut b = [0u8; 4];
            if c.write_all(b"ping").is_ok() && c.read_exact(&mut b).is_ok() {
                echoed = Some(b.to_vec());
            }
            break;
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            echoed.as_deref(),
            Some(&b"ping"[..]),
            "{family}: a handed-over socket must serve a real client, not just bind"
        );
    }
}

/// **…and the deny does not depend on the interposer being loaded.**
///
/// Without `DSBX_BIND_IP` no dylib is injected at all, so this is the bind the process makes
/// on its own — the same position it reaches by clearing its environment, re-execing, or
/// issuing a raw `syscall`. Seatbelt checks in the kernel, so the port is refused anyway.
/// If this ever passes, the enforcement has silently become cooperative again.
#[test]
fn the_deny_holds_with_no_interposer_injected() {
    let (ok, out) = try_probe(
        "denied-noshim",
        "127.0.0.1",
        18141,
        &[],
        "listen_ports = []",
    );
    assert!(!ok, "the bind should have been refused, got {out:?}");
}

/// **The sandbox still gets its own declared port — through the socket dsbx pre-bound.**
///
/// The pair with the test above is the proof that a handover happened: the profile denies
/// 18142 either way, so a bind that *succeeds* cannot have been performed by the process. It
/// got a descriptor that was bound before the sandbox was confined, to an address it never
/// chose.
#[test]
fn a_declared_port_is_served_by_the_pre_bound_socket() {
    let (ok, out) = try_probe(
        "handover",
        "127.0.0.1",
        18142,
        &["DSBX_BIND_IP=127.0.0.1"],
        "listen_ports = [18142]",
    );
    assert!(
        ok,
        "the pre-bound socket should have been handed over: {out}"
    );
    assert_eq!(out, "bound 127.0.0.1:18142");
}

/// A wildcard bind of a declared port goes through the same handover, so the ordinary case
/// (an unmodified server listening on `0.0.0.0`) keeps working once the port is denied.
#[test]
fn a_wildcard_bind_of_a_declared_port_still_lands_on_the_sandbox_ip() {
    let (ok, out) = try_probe(
        "handover-wild",
        "v4",
        18143,
        &["DSBX_BIND_IP=127.0.0.1"],
        "listen_ports = [18143]",
    );
    assert!(ok, "wildcard bind of a declared port must work: {out}");
    assert_eq!(out, "bound 127.0.0.1:18143");
}

/// The original case: an app binding `0.0.0.0` lands on the sandbox's own address.
#[test]
fn an_ipv4_wildcard_is_rebound_to_the_sandbox_ip() {
    let got = probe("v4", "v4", 18131, &["DSBX_BIND_IP=127.0.0.1"]);
    assert_eq!(got, "bound 127.0.0.1:18131");
}

/// **The IPv6 case, and the reason it is not optional.**
///
/// macOS sockets are dual-stack by default (`net.inet6.ip6.v6only = 0`), so a socket bound
/// to `[::]` also receives IPv4 traffic — for every address on the node. Go's
/// `net.Listen("tcp", ":p")` and Node's `server.listen(p)` both bind `[::]`, so before this
/// was handled those sandboxes captured their co-located siblings' ports and received
/// traffic addressed to the siblings' IPs. The rewrite pins them to their own address, in
/// the family that address is in (v4), via the v4-mapped form.
#[test]
fn an_ipv6_wildcard_is_pinned_to_the_sandbox_ip_as_v4_mapped() {
    let got = probe("v6", "v6", 18132, &["DSBX_BIND_IP=127.0.0.1"]);
    assert_eq!(
        got, "bound [::ffff:127.0.0.1]:18132",
        "a dual-stack wildcard must be pinned to this sandbox's address, not left on [::]"
    );
}

/// A dual-stack socket can only hold ONE address, so it is bound in the family the sandbox
/// is reachable over — the v4 address wins in its v4-mapped form even when an IPv6 address
/// is also on offer, since only a socket that asked for IPv6 exclusively needs the latter.
#[test]
fn a_dual_stack_socket_prefers_the_reachable_v4_address() {
    let got = probe(
        "both",
        "v6",
        18133,
        &["DSBX_BIND_IP=127.0.0.1", "DSBX_BIND_IP6=::1"],
    );
    assert_eq!(got, "bound [::ffff:127.0.0.1]:18133");
}

/// An IPv6-ONLY socket cannot take a v4-mapped address at all, so it gets the sandbox's
/// IPv6 address when one is assigned. (Nothing sets `DSBX_BIND_IP6` today — this is the
/// seam for an IPv6 overlay.)
#[test]
fn an_ipv6_only_socket_takes_the_ipv6_address_when_there_is_one() {
    let got = probe(
        "v6only",
        "v6only",
        18134,
        &["DSBX_BIND_IP=127.0.0.1", "DSBX_BIND_IP6=::1"],
    );
    assert_eq!(got, "bound [::1]:18134");
}

/// …and is left alone when there is none: with an IPv4-only overlay such a socket has no
/// reach either way, and binding it somewhere arbitrary would be worse than honest.
#[test]
fn an_ipv6_only_socket_is_left_alone_without_an_ipv6_address() {
    let got = probe("v6onlynone", "v6only", 18135, &["DSBX_BIND_IP=127.0.0.1"]);
    assert_eq!(got, "bound [::]:18135");
}

/// A sandbox that never asked for per-sandbox binding is untouched — the interposer is not
/// even injected. This is what keeps plain `dsbx run` unaffected by any of the above.
#[test]
fn without_a_bind_ip_the_interposer_is_inert() {
    assert_eq!(probe("none4", "v4", 18136, &[]), "bound 0.0.0.0:18136");
    assert_eq!(probe("none6", "v6", 18137, &[]), "bound [::]:18137");
}

// ---- connect(): the sandbox's OUTBOUND identity ------------------------------------
//
// These use `127.0.0.1` as the stand-in for a per-sandbox IP and a destination the host
// routes elsewhere, so the assertion is "the source is the one we pinned" — true only when
// the shim acted, and independent of whatever address this machine happens to have.

/// Run `__connectprobe <dest> <family>` and return the source address the kernel used.
fn source_for(tag: &str, dest: &str, family: &str, env: &[&str]) -> String {
    source_via(tag, dest, family, "connect", env)
}

/// As above, choosing how the datagram leaves the socket (`connect` or `sendto`).
/// Any local IPv4 that isn't loopback, so a *chosen* source can be told from the route's
/// default. `None` on a machine with no such address — the caller skips rather than
/// asserting something the environment cannot show.
fn a_non_loopback_v4() -> Option<String> {
    let out = Command::new("ifconfig").arg("-a").output().ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1).filter(|_| l.contains("inet ")))
        .find(|a| !a.starts_with("127.") && a.parse::<std::net::Ipv4Addr>().is_ok())
        .map(str::to_string)
}

/// Run `__connectprobe` against a specific destination port and ignore what it prints — the
/// assertion lives at the receiving end.
fn send_probe(tag: &str, dest: &str, family: &str, mode: &str, env: &[&str], port: u16) {
    let dir = unique_dir(tag);
    let policy = dir.join("policy.toml");
    let env_list: Vec<String> = env
        .iter()
        .chain(["PATH=/usr/bin:/bin"].iter())
        .map(|e| format!("\"{e}\""))
        .collect();
    std::fs::write(
        &policy,
        format!(
            "command = \"{DSBX}\"\n\
             args = [\"__connectprobe\", \"{dest}\", \"{family}\", \"{mode}\", \"{port}\"]\n\
             env = [{}]\n\n\
             [isolation]\n\
             allow_network = true\nlisten_ports = []\n",
            env_list.join(", ")
        ),
    )
    .unwrap();
    let _ = Command::new(DSBX)
        .args(["run", "-p"])
        .arg(&policy)
        .env("DSBX_ROOT", dir.join("root"))
        .output()
        .expect("run dsbx");
    let _ = std::fs::remove_dir_all(&dir);
}

fn source_via(tag: &str, dest: &str, family: &str, mode: &str, env: &[&str]) -> String {
    let dir = unique_dir(tag);
    let policy = dir.join("policy.toml");
    let env_list: Vec<String> = env
        .iter()
        .chain(["PATH=/usr/bin:/bin"].iter())
        .map(|e| format!("\"{e}\""))
        .collect();
    std::fs::write(
        &policy,
        format!(
            "command = \"{DSBX}\"\n\
             args = [\"__connectprobe\", \"{dest}\", \"{family}\", \"{mode}\"]\n\
             env = [{}]\n\n\
             [isolation]\n\
             allow_network = true\n",
            env_list.join(", ")
        ),
    )
    .unwrap();
    let out = Command::new(DSBX)
        .args(["run", "-p"])
        .arg(&policy)
        .env("DSBX_ROOT", dir.join("root"))
        .output()
        .expect("run dsbx");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let _ = std::fs::remove_dir_all(&dir);
    let line = stdout
        .lines()
        .find(|l| l.starts_with("source "))
        .unwrap_or_else(|| panic!("connectprobe {dest} failed: {stdout:?} / {stderr:?}"));
    // "source 1.2.3.4:5678" -> just the address half.
    let addr = line.trim_start_matches("source ");
    match addr.rsplit_once(':') {
        Some((host, _)) => host.trim_matches(['[', ']']).to_string(),
        None => addr.to_string(),
    }
}

/// A connection headed **into the overlay** carries the sandbox's own address, so a peer —
/// and every `NetworkPolicy` rule matching a source IP — sees which sandbox is calling.
/// Without this the source is whatever the route picks, which on a real node is the overlay
/// gateway shared by every sandbox on that machine.
#[test]
fn an_overlay_bound_connection_is_sourced_from_the_sandbox_ip() {
    let src = source_for(
        "conn-in",
        "100.64.5.9",
        "v4",
        &["DSBX_BIND_IP=127.0.0.1", "DSBX_BIND_NET=100.64.0.0/10"],
    );
    assert_eq!(src, "127.0.0.1", "an in-overlay destination must be pinned");
}

/// …and a connection leaving for the internet is NOT touched. This is the load-bearing
/// half of the scope: an overlay source address on a packet going out the physical
/// interface has no return path, so pinning everything would break egress outright.
#[test]
fn egress_outside_the_overlay_keeps_the_routes_own_source() {
    let src = source_for(
        "conn-out",
        "1.1.1.1",
        "v4",
        &["DSBX_BIND_IP=127.0.0.1", "DSBX_BIND_NET=100.64.0.0/10"],
    );
    assert_ne!(
        src, "127.0.0.1",
        "a destination outside the overlay must keep the source the route chose"
    );
}

/// Dual-stack sockets reach the overlay through v4-mapped addresses, so they are pinned
/// the same way — and left alone outside it, exactly like the plain IPv4 path.
#[test]
fn a_dual_stack_connection_into_the_overlay_is_pinned_too() {
    let env = ["DSBX_BIND_IP=127.0.0.1", "DSBX_BIND_NET=100.64.0.0/10"];
    assert_eq!(
        source_for("conn-v6in", "::ffff:100.64.5.9", "v6", &env),
        "::ffff:127.0.0.1"
    );
    assert_ne!(
        source_for("conn-v6out", "::ffff:1.1.1.1", "v6", &env),
        "::ffff:127.0.0.1"
    );
}

/// A datagram socket usually never calls `connect` at all — `sendto` on an unbound socket
/// is what a DNS client or a gossip protocol does. Interposing `connect` alone would leave
/// every one of those sourced from the node's address instead of the sandbox's, which is
/// exactly the traffic UDP network policy has to match on.
///
/// **Measured at a receiver, not with `getsockname`.** A datagram is pinned with an
/// `IP_PKTINFO` control message, which selects the source per message and leaves the socket
/// UNBOUND — so `getsockname` reports `0.0.0.0` however well the pin worked. The address
/// that reaches a peer is the one pf matches on, and the only one worth asserting.
#[test]
fn a_datagram_sent_without_connect_is_pinned_too() {
    let Some(lan) = a_non_loopback_v4() else {
        eprintln!("skipping: no non-loopback IPv4 to distinguish a pinned source from the default");
        return;
    };
    // Pin to the LAN address while sending to loopback. The route would pick 127.0.0.1, so
    // seeing `lan` at the receiver proves the source was chosen rather than defaulted —
    // a distinction a same-address test cannot make.
    let rx = std::net::UdpSocket::bind("0.0.0.0:0").expect("receiver");
    rx.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let port = rx.local_addr().unwrap().port();
    let env = [
        format!("DSBX_BIND_IP={lan}"),
        "DSBX_BIND_NET=127.0.0.0/8".to_string(),
    ];
    let env: Vec<&str> = env.iter().map(String::as_str).collect();
    send_probe("sendto-wire", "127.0.0.1", "v4", "sendto", &env, port);
    let mut buf = [0u8; 8];
    let (_, from) = rx.recv_from(&mut buf).expect("no datagram arrived");
    assert_eq!(
        from.ip().to_string(),
        lan,
        "sendto into the pinned range must carry the sandbox's address on the wire"
    );

    let env = ["DSBX_BIND_IP=127.0.0.1", "DSBX_BIND_NET=100.64.0.0/10"];
    // …and the scope still holds: a datagram leaving the cluster keeps the route's source.
    assert_ne!(
        source_via("sendto-out", "1.1.1.1", "v4", "sendto", &env),
        "127.0.0.1"
    );
}

#[test]
fn every_datagram_on_the_same_socket_keeps_its_source() {
    let Some(lan) = a_non_loopback_v4() else {
        eprintln!("skipping: no non-loopback IPv4 for a distinct source");
        return;
    };
    for mode in ["sendto-twice", "sendmsg-twice"] {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let pin = format!("DSBX_BIND_IP={lan}");
        send_probe(
            mode,
            "127.0.0.1",
            "v4",
            mode,
            &[&pin, "DSBX_BIND_NET=127.0.0.0/8"],
            rx.local_addr().unwrap().port(),
        );
        let mut first = None;
        for n in 1..=2 {
            let (_, from) = rx.recv_from(&mut [0u8; 8]).unwrap();
            assert_eq!(from.ip().to_string(), lan, "{mode} datagram {n}");
            if let Some(port) = first {
                assert_eq!(from.port(), port, "both sends must use the same socket");
            }
            first = Some(from.port());
        }
    }
}

#[test]
fn socket_handover_keeps_nonblocking_and_close_on_exec() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (ok, out) = try_probe_cmd(
        "handover-flags",
        &["__handoverprobe", &port.to_string(), "flags"],
        &["DSBX_BIND_IP=127.0.0.1"],
        &format!("listen_ports = [{port}]"),
    );
    assert!(ok, "{out}");
    assert!(
        out.contains("nonblocking=true close_on_exec=true accept=WouldBlock"),
        "{out}"
    );
}

#[test]
fn udp_handover_cannot_restore_sharing_and_tcp_reuse_still_works() {
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (ok, out) = try_probe_cmd(
        "udp-sharing",
        &["__handoverprobe", &port.to_string(), "udp-sharing"],
        &["DSBX_BIND_IP=127.0.0.1"],
        &format!("listen_ports = [{port}]"),
    );
    assert!(
        ok && out.contains("udp-sharing=denied tcp-reuse=allowed"),
        "{out}"
    );
}

#[test]
fn a_managed_udp_client_still_receives_its_reply() {
    let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let echo = std::thread::spawn(move || {
        let mut buf = [0; 4];
        let (n, peer) = server.recv_from(&mut buf).unwrap();
        server.send_to(&buf[..n], peer).unwrap();
    });
    let (ok, out) = try_probe_cmd(
        "udp-reply",
        &["__handoverprobe", &port.to_string(), "udp-reply"],
        &["DSBX_BIND_IP=127.0.0.1"],
        "listen_ports = []",
    );
    echo.join().unwrap();
    assert!(ok && out.contains("udp-reply=echo"), "{out}");
}

/// The pinning is opt-in and fails safe: no scope, or one that doesn't parse, means the
/// connection is left exactly as the app made it rather than sourced from a guess.
#[test]
fn source_pinning_is_opt_in_and_ignores_a_malformed_scope() {
    for env in [
        vec!["DSBX_BIND_IP=127.0.0.1"],
        vec!["DSBX_BIND_IP=127.0.0.1", "DSBX_BIND_NET=garbage"],
        vec!["DSBX_BIND_IP=127.0.0.1", "DSBX_BIND_NET=100.64.0.0/99"],
    ] {
        let src = source_for("conn-off", "100.64.5.9", "v4", &env);
        assert_ne!(src, "127.0.0.1", "must not pin with {env:?}");
    }
}

/// A port may be **reached** on one number and **bound** on another.
///
/// This is what lets two sandboxes that publish the same port share a node: the second one's
/// socket is placed somewhere free, and the launcher redirects the published port to it. The
/// workload is not involved — it asks for the port it has always asked for and is handed a
/// socket, which is the whole point, since a workload that cannot be injected into is also
/// one that cannot be told anything.
#[test]
fn a_listen_port_may_be_bound_somewhere_else() {
    // Distinct ports: declaring one PRE-BINDS it, and these tests run in parallel. Check for
    // a clash with `grep -E '\b(1[0-9]{4}|2[0-9]{4})(u16)?\b'` — a plain `\b18171\b` does not
    // match `18171u16`, which is how two of these ports got double-booked once already.
    let (published, bound) = (18171u16, 20171u16);
    let (ok, out) = try_probe(
        "portmap",
        "v4",
        published,
        &["DSBX_BIND_IP=127.0.0.1"],
        &format!("listen_ports = [{{ port = {published}, bind = {bound} }}]"),
    );
    assert!(ok, "asking for the published port should succeed: {out}");
    assert_eq!(
        out,
        format!("bound 127.0.0.1:{bound}"),
        "the socket must sit on the bind port, not the one the workload asked for"
    );
}

/// A bare number keeps meaning what it always did. Policy files in the wild are written this
/// way, and the mapped form must be an addition rather than a change.
#[test]
fn a_bare_listen_port_still_binds_that_port() {
    let port = 18172u16;
    let (ok, out) = try_probe(
        "portmap-bare",
        "v4",
        port,
        &["DSBX_BIND_IP=127.0.0.1"],
        &format!("listen_ports = [{port}]"),
    );
    assert!(ok, "{out}");
    assert_eq!(out, format!("bound 127.0.0.1:{port}"));
}

/// **`listen_mode = "self"`: the process binds, but only what it was granted.**
///
/// This is the mode for a workload the interposer cannot reach. Under the default the only
/// way to get a listening socket is the handover, which arrives through the injected dylib —
/// so a binary macOS strips the injection from cannot listen at all. Here it binds for
/// itself, and the profile is what bounds it.
///
/// Both halves matter and both are asserted: the granted port must work, and anything else
/// must be refused. A mode that only did the first would be a hole, not a feature.
#[test]
fn self_bind_allows_the_granted_port_and_nothing_else() {
    // Distinct ports: see the note on `a_listen_port_may_be_bound_somewhere_else`.
    let granted = 20175u16;
    let published = 18175u16;
    let other = 18176u16;

    let iso = format!(
        "listen_ports = [{{ port = {published}, bind = {granted} }}]\n\
         listen_mode = \"self\"\n"
    );
    let (ok, out) = try_probe(
        "selfbind-granted",
        "v4",
        granted,
        &["DSBX_BIND_IP=127.0.0.1"],
        &iso,
    );
    assert!(
        ok,
        "the granted port must be bindable by the process: {out}"
    );
    assert_eq!(out, format!("bound 127.0.0.1:{granted}"));

    let (ok2, out2) = try_probe(
        "selfbind-other",
        "v4",
        other,
        &["DSBX_BIND_IP=127.0.0.1"],
        &iso,
    );
    assert!(
        !ok2,
        "a port that was not granted must still be refused, or the mode is a hole: {out2}"
    );

    // The port a caller uses is NOT the one the process may bind — pf redirects it to the
    // granted one. Binding it directly must be refused like any other ungranted port, or two
    // sandboxes publishing the same number would collide exactly as before.
    let (ok3, out3) = try_probe(
        "selfbind-published",
        "v4",
        published,
        &["DSBX_BIND_IP=127.0.0.1"],
        &iso,
    );
    assert!(
        !ok3,
        "the published port is not the bindable one and must be refused: {out3}"
    );
}

/// The default is unchanged: no `listen_mode` means handover, and the process binds nothing.
#[test]
fn without_self_bind_the_process_still_cannot_bind() {
    let port = 18177u16;
    let (ok, out) = try_probe(
        "selfbind-default",
        "v4",
        port + 1,
        &["DSBX_BIND_IP=127.0.0.1"],
        &format!("listen_ports = [{port}]"),
    );
    assert!(
        !ok,
        "handover mode must still refuse a bind the process performs itself: {out}"
    );
}

/// The same rewrite against a REAL per-sandbox interface alias rather than loopback.
/// Needs root to add the alias, so it is `#[ignore]` by default:
///   sudo -E cargo test -p dsbx --test interpose -- --ignored
#[test]
#[ignore = "needs root; run: sudo -E cargo test -p dsbx --test interpose -- --ignored"]
fn interposer_rebinds_wildcard_to_assigned_ip() {
    if !is_root() {
        eprintln!("skipping interposer test: not root");
        return;
    }
    let ip = "100.64.200.2";
    let _ = Command::new("ifconfig")
        .args(["lo0", "alias", ip, "up"])
        .status();

    let v4 = probe("rootv4", "v4", 18138, &[&format!("DSBX_BIND_IP={ip}")]);
    let v6 = probe("rootv6", "v6", 18139, &[&format!("DSBX_BIND_IP={ip}")]);

    let _ = Command::new("ifconfig")
        .args(["lo0", "-alias", ip])
        .status();

    assert_eq!(v4, format!("bound {ip}:18138"));
    assert_eq!(v6, format!("bound [::ffff:{ip}]:18139"));
}
