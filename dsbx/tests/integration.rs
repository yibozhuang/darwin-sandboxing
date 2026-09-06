// SPDX-License-Identifier: MIT

//! End-to-end integration tests (replaces the old tests/verify.sh).
//!
//! Runs the built `dsbx` binary via std::process::Command. Each test gets a
//! unique temp dir + state root so they're parallel-safe. C fixtures are compiled
//! on demand with `cc`. Privilege-drop tests run only as root (ignored otherwise).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const DSBX: &str = env!("CARGO_BIN_EXE_dsbx");
static COUNTER: AtomicU32 = AtomicU32::new(0);

fn unique_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("dsbx-it-{}-{}-{}", std::process::id(), tag, n));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn compile_fixture(name: &str, into: &Path) -> PathBuf {
    let src = fixtures_dir().join(format!("{name}.c"));
    let out = into.join(name);
    let st = Command::new("cc")
        .arg("-O2")
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .status()
        .expect("run cc");
    assert!(st.success(), "cc failed to compile {name}");
    out
}

/// Run `dsbx run -p <policy>` for an inline TOML policy; capture the output.
fn run_policy(toml: &str) -> Output {
    let d = unique_dir("rp");
    let p = d.join("policy.toml");
    std::fs::write(&p, toml).unwrap();
    Command::new(DSBX)
        .arg("run")
        .arg("-p")
        .arg(&p)
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}
fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}
fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .map(|o| stdout(&o).trim() == "0")
        .unwrap_or(false)
}

// ---------------------------------------------------------------- isolation

#[test]
fn baseline_exec() {
    let o = run_policy("command = \"/bin/echo\"\nargs = [\"hi\"]\n[isolation]\n");
    assert!(o.status.success());
    assert_eq!(stdout(&o).trim(), "hi");
}

#[test]
fn spec_emits_runnable_policy() {
    let spec = Command::new(DSBX).arg("spec").output().unwrap();
    let d = unique_dir("spec");
    let p = d.join("policy.toml");
    std::fs::write(&p, &spec.stdout).unwrap();
    let o = Command::new(DSBX)
        .arg("run")
        .arg("-p")
        .arg(&p)
        .output()
        .unwrap();
    assert!(stdout(&o).contains("hello from dsbx"));
}

#[test]
fn write_denied_outside_allowlist() {
    let d = unique_dir("wd");
    let target = d.join("blocked");
    let o = run_policy(&format!(
        "command = \"/usr/bin/touch\"\nargs = [\"{}\"]\n[isolation]\nallow_write = [\"/var/empty\"]\n",
        target.display()
    ));
    assert!(!o.status.success());
    assert!(!target.exists());
}

#[test]
fn write_allowed_inside_allowlist() {
    let d = unique_dir("wa");
    let target = d.join("ok");
    let o = run_policy(&format!(
        "command = \"/usr/bin/touch\"\nargs = [\"{}\"]\n[isolation]\nallow_write = [\"{}\"]\n",
        target.display(),
        d.display()
    ));
    assert!(o.status.success());
    assert!(target.exists());
}

#[test]
fn deny_read_blocks_and_allows() {
    let d = unique_dir("dr");
    std::fs::create_dir_all(d.join("secret")).unwrap();
    std::fs::write(d.join("secret/k"), "s").unwrap();
    std::fs::write(d.join("pub"), "p").unwrap();
    let blocked = run_policy(&format!(
        "command = \"/bin/cat\"\nargs = [\"{}/secret/k\"]\n[isolation]\ndeny_read = [\"{}/secret\"]\n",
        d.display(),
        d.display()
    ));
    assert!(!blocked.status.success(), "deny_read should block");
    let allowed = run_policy(&format!(
        "command = \"/bin/cat\"\nargs = [\"{}/pub\"]\n[isolation]\ndeny_read = [\"{}/secret\"]\n",
        d.display(),
        d.display()
    ));
    assert_eq!(stdout(&allowed).trim(), "p");
}

#[test]
fn hide_processes_blocks_visibility() {
    let d = unique_dir("hp");
    let probe = compile_fixture("procprobe", &d);
    let off = run_policy(&format!("command = \"{}\"\n[isolation]\n", probe.display()));
    // procprobe prints "inspect=<0|1> enumerate=<pid count>".
    let off_out = stdout(&off);
    assert!(
        off_out.starts_with("inspect=1 enumerate="),
        "default sees procs: {off_out}"
    );
    assert!(
        !off_out.contains("enumerate=0"),
        "default should enumerate procs: {off_out}"
    );
    let on = run_policy(&format!(
        "command = \"{}\"\n[isolation]\nhide_processes = true\n",
        probe.display()
    ));
    assert_eq!(
        stdout(&on).trim(),
        "inspect=0 enumerate=0",
        "hide_processes should block"
    );
}

#[test]
fn strict_runs_and_hides() {
    let d = unique_dir("st");
    let probe = compile_fixture("procprobe", &d);
    let o = run_policy(&format!(
        "command = \"{}\"\n[isolation]\nstrict = true\n",
        probe.display()
    ));
    assert_eq!(stdout(&o).trim(), "inspect=0 enumerate=0");
}

#[test]
fn declaring_an_allowed_set_confines_host_reads() {
    // Declaring an allowed set switches on confinement: host data outside it is denied
    // (content AND existence) while system paths stay readable so binaries still run.
    let home = unique_dir("home");
    std::fs::write(home.join("secret.txt"), "s").unwrap();
    let own = unique_dir("own");
    let d = unique_dir("conf");

    let p = d.join("p.toml");
    std::fs::write(
        &p,
        format!(
            "command = \"/bin/cat\"\nargs = [\"{}/secret.txt\"]\n",
            home.display()
        ),
    )
    .unwrap();
    // Unconfined (no allowed set): the policy is authoritative, the read succeeds.
    let unconfined = Command::new(DSBX)
        .arg("run")
        .arg("-p")
        .arg(&p)
        .output()
        .unwrap();
    assert!(unconfined.status.success(), "unconfined read should work");
    // Confined: same policy, but the launcher declared what may be touched.
    let blocked = Command::new(DSBX)
        .arg("run")
        .arg("-p")
        .arg(&p)
        .arg("--allow-rw")
        .arg(&own)
        .output()
        .unwrap();
    assert!(
        !blocked.status.success(),
        "host read outside the set must be denied"
    );

    // A system binary still runs under confinement.
    let dp = d.join("d.toml");
    std::fs::write(&dp, "command = \"/bin/date\"\n").unwrap();
    let ok = Command::new(DSBX)
        .arg("run")
        .arg("-p")
        .arg(&dp)
        .arg("--allow-rw")
        .arg(&own)
        .output()
        .unwrap();
    assert!(ok.status.success(), "system binary should still run");
}

#[test]
fn private_tmp_isolates_temp() {
    let d = unique_dir("ptmp");
    let host_probe = d.join("host-probe"); // an absolute host path NOT in allow_write

    // A host file OUTSIDE any allowed set, and a SIBLING of the private tmp dir under the
    // shared temp root — so it is readable only while reads are open.
    let host_read = d.join("host-read");
    std::fs::write(&host_read, "host-visible").unwrap();
    let toml = format!(
        "command = \"/bin/sh\"\nargs = [\"-c\", \"touch $TMPDIR/ok && echo wrote-priv; touch {} 2>/dev/null || true; cat {} 2>/dev/null || true\"]\n[isolation]\nallow_exec = true\nprivate_tmp = true\n",
        host_probe.display(),
        host_read.display()
    );
    let o = run_policy(&toml);
    assert!(
        stdout(&o).contains("wrote-priv"),
        "private $TMPDIR write should succeed"
    );
    assert!(
        !host_probe.exists(),
        "host write must be denied under deny-by-default"
    );
    // `private_tmp` alone must NEVER switch confinement on: no allowed set was declared
    // here, so the policy is authoritative and reads stay open. Granting the private tmp
    // dir through the launcher's channel (`allow_rw`) instead of `allow_write` would make
    // the set non-empty and seal every host read — a silent, sweeping behavior change that
    // the temp assertions above would not catch, since the temp write still succeeds.
    assert!(
        stdout(&o).contains("host-visible"),
        "a bare policy run must stay UNCONFINED (host reads open); got: {}",
        stdout(&o)
    );
}

#[test]
fn private_tmp_works_under_confinement() {
    // Regression: under a declared allowed set the private $TMPDIR lives inside the
    // sealed /private, so it must be granted as part of the allowed set — otherwise it's
    // read- AND write-denied and any workload using $TMPDIR fails with EPERM. Write then
    // read back through $TMPDIR under confinement, which pre-fix would have failed.
    let d = unique_dir("ptmp-conf");
    let own = unique_dir("ptmp-conf-own");
    let toml = "command = \"/bin/sh\"\nargs = [\"-c\", \"echo hi > $TMPDIR/f && cat $TMPDIR/f\"]\n[isolation]\nallow_exec = true\nprivate_tmp = true\n";
    let p = d.join("p.toml");
    std::fs::write(&p, toml).unwrap();
    let o = Command::new(DSBX)
        .arg("run")
        .arg("-p")
        .arg(&p)
        .arg("--allow-rw")
        .arg(&own)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "confined private $TMPDIR read/write should work: {}",
        stderr(&o)
    );
    assert!(
        stdout(&o).contains("hi"),
        "the file written to $TMPDIR must be readable back"
    );
}

#[test]
fn network_denied_by_default() {
    let o = run_policy(
        "command = \"/usr/bin/curl\"\nargs = [\"-s\", \"--max-time\", \"4\", \"http://example.com\"]\n[isolation]\nallow_network = false\n",
    );
    assert!(!o.status.success(), "network should be denied");
}

// ---------------------------------------------------------------- resources

#[test]
fn memory_cap_kills_over_limit() {
    let d = unique_dir("mem");
    let memhog = compile_fixture("memhog", &d);
    let o = run_policy(&format!(
        "command = \"{}\"\nargs = [\"400\", \"5\"]\n[isolation]\n[limits]\nmemory_bytes = 134217728\n",
        memhog.display()
    ));
    assert!(!o.status.success());
    assert!(stderr(&o).contains("over memory cap"));
}

#[test]
fn memory_cap_catches_forked_child() {
    let d = unique_dir("memf");
    let forkhog = compile_fixture("forkhog", &d);
    let o = run_policy(&format!(
        "command = \"{}\"\nargs = [\"200\", \"3\"]\n[isolation]\n[limits]\nmemory_bytes = 134217728\n",
        forkhog.display()
    ));
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("over memory cap"),
        "tree accounting should catch the child"
    );
}

#[test]
fn under_cap_survives() {
    let d = unique_dir("memu");
    let memhog = compile_fixture("memhog", &d);
    let o = run_policy(&format!(
        "command = \"{}\"\nargs = [\"32\", \"1\"]\n[isolation]\n[limits]\nmemory_bytes = 268435456\n",
        memhog.display()
    ));
    assert!(o.status.success());
}

#[test]
fn cpu_throttle_reduces_usage() {
    let d = unique_dir("cpu");
    let spin = compile_fixture("spin", &d);
    let base = run_policy(&format!(
        "command = \"{}\"\nargs = [\"3\"]\n[isolation]\n",
        spin.display()
    ));
    let thr = run_policy(&format!(
        "command = \"{}\"\nargs = [\"3\"]\n[isolation]\n[limits]\ncpu_percent = 25\n",
        spin.display()
    ));
    let b = cpu_from_summary(&stderr(&base));
    let t = cpu_from_summary(&stderr(&thr));
    let pct = t / b * 100.0;
    assert!(
        (12.0..=60.0).contains(&pct),
        "throttled to ~{pct:.0}% of baseline (want 12-60)"
    );
}

fn cpu_from_summary(err: &str) -> f64 {
    // "[dsbx] summary ... cpu=1.234s tree_cpu=..."
    err.split("cpu=")
        .nth(1)
        .and_then(|s| s.split('s').next())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0.0)
}

#[test]
fn rlimit_cpu_seconds() {
    let d = unique_dir("rc");
    let spin = compile_fixture("spin", &d);
    let o = run_policy(&format!(
        "command = \"{}\"\nargs = [\"5\"]\n[isolation]\n[limits]\ncpu_seconds = 1\n",
        spin.display()
    ));
    assert_eq!(o.status.code(), Some(152), "SIGXCPU -> 128+24");
}

#[test]
fn rlimit_max_open_files() {
    let d = unique_dir("rf");
    let fdhog = compile_fixture("fdhog", &d);
    let o = run_policy(&format!(
        "command = \"{}\"\n[isolation]\n[limits]\nmax_open_files = 64\n",
        fdhog.display()
    ));
    let opened: i32 = stdout(&o)
        .split("opened ")
        .nth(1)
        .and_then(|s| s.split(' ').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(-1);
    assert!((1..100).contains(&opened), "opened {opened} under cap 64");
}

#[test]
fn background_qos_applied() {
    let d = unique_dir("bg");
    let bg = compile_fixture("bgstate", &d);
    let on = run_policy(&format!(
        "command = \"{}\"\n[isolation]\n[limits]\nbackground = true\n",
        bg.display()
    ));
    assert_eq!(stdout(&on).trim(), "darwin_bg=1");
    let off = run_policy(&format!("command = \"{}\"\n[isolation]\n", bg.display()));
    assert_eq!(stdout(&off).trim(), "darwin_bg=0");
}

// ---------------------------------------------------------------- OCI + spec

#[test]
fn oci_bundle_runs_and_warns() {
    let d = unique_dir("oci");
    let fdhog = compile_fixture("fdhog", &d);
    std::fs::write(
        d.join("config.json"),
        format!(
            r#"{{ "process": {{ "args": ["{}"], "rlimits": [{{"type":"RLIMIT_NOFILE","soft":64,"hard":64}}] }},
                 "linux": {{ "namespaces": [{{"type":"pid"}}] }} }}"#,
            fdhog.display()
        ),
    )
    .unwrap();
    let o = Command::new(DSBX)
        .arg("run")
        .arg("-b")
        .arg(&d)
        .output()
        .unwrap();
    let opened: i32 = stdout(&o)
        .split("opened ")
        .nth(1)
        .and_then(|s| s.split(' ').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(-1);
    assert!(
        (1..100).contains(&opened),
        "OCI rlimit enforced (opened {opened})"
    );
    assert!(stderr(&o).contains("ignoring `linux.namespaces`"));
}

#[test]
fn oci_spec_workflow() {
    let d = unique_dir("ociw");
    let spec = Command::new(DSBX).args(["spec", "--oci"]).output().unwrap();
    std::fs::write(d.join("config.json"), &spec.stdout).unwrap();
    // `run -b <dir>` and `run` (cwd default) both read config.json.
    let by_bundle = Command::new(DSBX)
        .arg("run")
        .arg("-b")
        .arg(&d)
        .output()
        .unwrap();
    assert!(stdout(&by_bundle).contains("hello from dsbx"));
    let by_cwd = Command::new(DSBX)
        .current_dir(&d)
        .arg("run")
        .output()
        .unwrap();
    assert!(
        stdout(&by_cwd).contains("hello from dsbx"),
        "cwd config.json default"
    );
}

#[test]
fn examples_all_parse() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples");
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
        let p = entry.path();
        if p.extension().map(|e| e == "toml").unwrap_or(false) {
            let o = Command::new(DSBX)
                .arg("profile")
                .arg("-p")
                .arg(&p)
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "example failed to parse: {}",
                p.display()
            );
        }
    }
}

// ---------------------------------------------------------------- detached lifecycle

/// `dsbx run -d` under an isolated state root; returns the sandbox id.
fn run_detached(root: &Path, toml: &str) -> String {
    let d = unique_dir("dp");
    let p = d.join("p.toml");
    std::fs::write(&p, toml).unwrap();
    let o = ctl(root)
        .args(["run", "-d", "-p"])
        .arg(&p)
        .output()
        .unwrap();
    stdout(&o).trim().to_string()
}
/// A dsbx Command bound to a state root.
fn ctl(root: &Path) -> Command {
    let mut c = Command::new(DSBX);
    c.env("DSBX_ROOT", root);
    c
}
fn pid_alive(pid: i32) -> bool {
    Command::new("kill")
        .arg("-0")
        .arg(pid.to_string())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
fn json_pid(root: &Path, id: &str) -> i32 {
    let o = ctl(root)
        .arg("state")
        .arg(id)
        .arg("--json")
        .output()
        .unwrap();
    stdout(&o)
        .split("\"pid\":")
        .nth(1)
        .and_then(|s| s.split([',', '}']).next())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

#[test]
fn detached_lifecycle() {
    let root = unique_dir("lc");
    let id = run_detached(
        &root,
        "command = \"/bin/sh\"\nargs = [\"-c\", \"echo up; sleep 30\"]\n[isolation]\nallow_exec = true\n",
    );
    assert!(!id.is_empty());
    std::thread::sleep(Duration::from_millis(1200));
    assert!(
        stdout(&ctl(&root).arg("state").arg(&id).output().unwrap()).contains("status:   running")
    );
    assert!(stdout(&ctl(&root).arg("list").output().unwrap()).contains(&id));
    assert!(stdout(&ctl(&root).arg("logs").arg(&id).output().unwrap()).contains("up"));
    ctl(&root)
        .arg("kill")
        .arg(&id)
        .arg("TERM")
        .output()
        .unwrap();
    std::thread::sleep(Duration::from_millis(1000));
    assert!(
        stdout(&ctl(&root).arg("state").arg(&id).output().unwrap()).contains("status:   exited")
    );
    assert!(ctl(&root)
        .arg("delete")
        .arg(&id)
        .output()
        .unwrap()
        .status
        .success());
}

/// Reusing an id straight after `delete --force` — which is what a restart is — must leave
/// the NEW sandbox owning its record.
///
/// The old supervisor's last act is to stamp the exit onto `state.json` and remove the
/// control socket, and by then the id can already belong to its successor. Getting this
/// wrong is silent and unrecoverable: the new sandbox runs, but `state`/`list`/`logs` all
/// report it exited, `exec` finds no socket, and `delete` — which only kills what it
/// believes is alive — leaks the process with nothing left able to reap it.
#[test]
fn reusing_an_id_after_a_forced_delete_keeps_the_new_sandbox() {
    let root = unique_dir("reuse");
    let d = unique_dir("reusep");
    let p = d.join("p.toml");
    std::fs::write(
        &p,
        "command = \"/bin/sh\"\nargs = [\"-c\", \"echo up; sleep 30\"]\n[isolation]\nallow_exec = true\n",
    )
    .unwrap();
    let id = "reused";
    // A few rounds: the window is a race, so one pass could pass by luck.
    for round in 0..3 {
        assert!(ctl(&root)
            .args(["run", "-d", "--id", id, "-p"])
            .arg(&p)
            .output()
            .unwrap()
            .status
            .success());
        std::thread::sleep(Duration::from_millis(600));
        let first = json_pid(&root, id);
        assert!(pid_alive(first), "round {round}: sandbox did not start");

        // delete + immediately re-run under the same id, back to back.
        ctl(&root).args(["delete", id, "--force"]).output().unwrap();
        assert!(ctl(&root)
            .args(["run", "-d", "--id", id, "-p"])
            .arg(&p)
            .output()
            .unwrap()
            .status
            .success());
        std::thread::sleep(Duration::from_millis(800));

        let pid = json_pid(&root, id);
        assert_ne!(pid, first, "round {round}: expected a fresh sandbox");
        assert!(
            pid_alive(pid),
            "round {round}: the new sandbox is not alive"
        );
        let state = stdout(&ctl(&root).arg("state").arg(id).output().unwrap());
        assert!(
            state.contains("status:   running"),
            "round {round}: a live sandbox reported as dead — the old supervisor \
             overwrote its record: {state}"
        );
        // And `exec` still works, i.e. the successor's control socket survived.
        let e = ctl(&root)
            .args(["exec", id, "/bin/echo", "joined"])
            .output()
            .unwrap();
        assert!(
            stdout(&e).contains("joined"),
            "round {round}: exec into the new sandbox failed: {}",
            String::from_utf8_lossy(&e.stderr)
        );
        ctl(&root).args(["delete", id, "--force"]).output().unwrap();
        assert!(
            !pid_alive(pid),
            "round {round}: `delete --force` must not return with the tree still up"
        );
    }
}

#[test]
fn delete_keeps_state_while_the_supervisor_is_still_alive() {
    let root = unique_dir("delete-timeout");
    let dir = root.join("waiting");
    std::fs::create_dir(&dir).unwrap();
    // The child has exited but its supervisor has not. Use this test process as the
    // live supervisor: deletion may wait for it, but must neither signal it nor erase state.
    let record = serde_json::json!({
        "id": "waiting", "status": "exited", "pid": 0,
        "supervisor_pid": std::process::id(), "command": "/bin/true",
        "created_at": 0, "exited_at": 1, "exit_code": 0
    });
    std::fs::write(dir.join("state.json"), record.to_string()).unwrap();
    let out = Command::new(DSBX)
        .env("DSBX_ROOT", &root)
        .args(["delete", "waiting", "--force"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("has not exited"), "{}", stderr(&out));
    assert_eq!(
        std::fs::read_to_string(dir.join("state.json")).unwrap(),
        record.to_string()
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn create_start_gates_side_effects() {
    let root = unique_dir("cs");
    let d = unique_dir("csm");
    let _ = Command::new("chmod").arg("777").arg(&d).status();
    let marker = d.join("marker");
    let id = {
        let dp = unique_dir("csp");
        let p = dp.join("p.toml");
        std::fs::write(
            &p,
            format!(
                "command = \"/bin/sh\"\nargs = [\"-c\", \"sleep 0.3; touch {}; sleep 30\"]\n[isolation]\nallow_exec = true\nallow_write = [\"{}\"]\n",
                marker.display(),
                d.display()
            ),
        )
        .unwrap();
        stdout(&ctl(&root).args(["create", "-p"]).arg(&p).output().unwrap())
            .trim()
            .to_string()
    };
    std::thread::sleep(Duration::from_millis(1000));
    assert!(
        stdout(&ctl(&root).arg("state").arg(&id).output().unwrap()).contains("status:   created")
    );
    assert!(!marker.exists(), "created sandbox must not run yet");
    ctl(&root).arg("start").arg(&id).output().unwrap();
    std::thread::sleep(Duration::from_millis(1000));
    assert!(marker.exists(), "start should run it");
    ctl(&root)
        .arg("kill")
        .arg(&id)
        .arg("KILL")
        .output()
        .unwrap();
    ctl(&root)
        .arg("delete")
        .arg(&id)
        .arg("-f")
        .output()
        .unwrap();
}

#[test]
fn joined_exec_passthrough_and_confinement() {
    let root = unique_dir("je");
    let d = unique_dir("jew");
    let _ = Command::new("chmod").arg("777").arg(&d).status();
    std::fs::create_dir_all(d.join("w")).unwrap();
    let id = run_detached(
        &root,
        &format!(
            "command = \"/bin/sleep\"\nargs = [\"60\"]\n[isolation]\nallow_write = [\"{}/w\"]\n",
            d.display()
        ),
    );
    std::thread::sleep(Duration::from_millis(1000));
    // stdout passthrough
    let e = ctl(&root)
        .arg("exec")
        .arg(&id)
        .args(["/bin/echo", "hi-exec"])
        .output()
        .unwrap();
    assert_eq!(stdout(&e).trim(), "hi-exec");
    // confinement: write outside allow_write denied
    let blocked = d.join("blocked");
    ctl(&root)
        .arg("exec")
        .arg(&id)
        .arg("/usr/bin/touch")
        .arg(&blocked)
        .output()
        .unwrap();
    assert!(!blocked.exists(), "exec inherits write confinement");
    // joined: exec'd process shares the sandbox pgid and dies with it
    let leader = json_pid(&root, &id);
    let mut child = ctl(&root)
        .arg("exec")
        .arg(&id)
        .args(["/bin/sleep", "120"])
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(1000));
    let esleep = pid_with_pgid(leader);
    if let Some(p) = esleep {
        ctl(&root)
            .arg("kill")
            .arg(&id)
            .arg("KILL")
            .output()
            .unwrap();
        std::thread::sleep(Duration::from_millis(1000));
        assert!(!pid_alive(p), "joined exec must die with the sandbox");
    } else {
        ctl(&root)
            .arg("kill")
            .arg(&id)
            .arg("KILL")
            .output()
            .unwrap();
    }
    let _ = child.kill();
    let _ = child.wait();
    ctl(&root)
        .arg("delete")
        .arg(&id)
        .arg("-f")
        .output()
        .unwrap();
}

/// Find a `sleep` process whose process group is `pgid` (unique to this sandbox).
fn pid_with_pgid(pgid: i32) -> Option<i32> {
    let o = Command::new("ps")
        .args(["-ax", "-o", "pid=,pgid=,comm="])
        .output()
        .ok()?;
    for line in stdout(&o).lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 && f[1].parse::<i32>().ok() == Some(pgid) && f[2].contains("sleep") {
            if let Ok(pid) = f[0].parse::<i32>() {
                if pid != pgid {
                    return Some(pid);
                }
            }
        }
    }
    None
}

fn stats(root: &Path, id: &str) -> String {
    stdout(&ctl(root).arg("stats").arg(id).output().unwrap())
}
fn parse_after(s: &str, key: &str, end: char) -> f64 {
    s.split(key)
        .nth(1)
        .and_then(|x| x.split(end).next())
        .and_then(|x| x.trim().parse().ok())
        .unwrap_or(-1.0)
}

#[test]
fn pause_resume_freezes_tree() {
    let root = unique_dir("pr");
    let d = unique_dir("prs");
    let spin = compile_fixture("spin", &d);
    let id = run_detached(
        &root,
        &format!(
            "command = \"{}\"\nargs = [\"60\"]\n[isolation]\n[limits]\ncpu_percent = 50\n",
            spin.display()
        ),
    );
    std::thread::sleep(Duration::from_millis(1000));
    ctl(&root).arg("pause").arg(&id).output().unwrap();
    assert!(
        stdout(&ctl(&root).arg("state").arg(&id).output().unwrap()).contains("status:   stopped")
    );
    let c1 = parse_after(&stats(&root, &id), ", ", 's');
    std::thread::sleep(Duration::from_millis(2000));
    let c2 = parse_after(&stats(&root, &id), ", ", 's');
    assert!(
        c2 - c1 < 0.2,
        "paused tree should not accrue CPU ({c1} -> {c2})"
    );
    ctl(&root).arg("resume").arg(&id).output().unwrap();
    assert!(
        stdout(&ctl(&root).arg("state").arg(&id).output().unwrap()).contains("status:   running")
    );
    ctl(&root)
        .arg("kill")
        .arg(&id)
        .arg("KILL")
        .output()
        .unwrap();
    ctl(&root)
        .arg("delete")
        .arg(&id)
        .arg("-f")
        .output()
        .unwrap();
}

#[test]
fn update_lowers_cpu_cap_live() {
    let root = unique_dir("up");
    let d = unique_dir("ups");
    let spin = compile_fixture("spin", &d);
    let id = run_detached(
        &root,
        &format!(
            "command = \"{}\"\nargs = [\"60\"]\n[isolation]\n[limits]\ncpu_percent = 80\n",
            spin.display()
        ),
    );
    std::thread::sleep(Duration::from_millis(2000));
    ctl(&root)
        .arg("update")
        .arg(&id)
        .args(["--cpu", "20"])
        .output()
        .unwrap();
    // Applying a live cap is deliberately *reactive*, and the path is: `update` rewrites
    // policy.json -> the supervisor notices the mtime (~1s cadence) -> the duty-cycle
    // throttle converges on the new target (~1s). Measured end-to-end that lands at
    // ~2-2.5s, so a fixed 2s sleep + a single sample sits exactly on the knee of the curve
    // and flakes on a loaded machine (seen: 52%, 62%). Poll for the outcome instead: this
    // still fails loudly if `update` never takes effect, without asserting on a stopwatch.
    let mut pct = f64::NAN;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        pct = parse_after(&stats(&root, &id), "cpu:", '%');
        if pct < 45.0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(
        (0.0..45.0).contains(&pct),
        "update --cpu 20 should have throttled the group; still at ~{pct}% after 10s"
    );
    ctl(&root)
        .arg("kill")
        .arg(&id)
        .arg("KILL")
        .output()
        .unwrap();
    ctl(&root)
        .arg("delete")
        .arg(&id)
        .arg("-f")
        .output()
        .unwrap();
}

#[test]
fn ps_stats_events_report() {
    let root = unique_dir("pse");
    let d = unique_dir("psed");
    let id = run_detached(
        &root,
        "command = \"/bin/sleep\"\nargs = [\"30\"]\n[isolation]\n",
    );
    std::thread::sleep(Duration::from_millis(1000));
    assert!(stdout(&ctl(&root).arg("ps").arg(&id).output().unwrap()).contains("sleep"));
    assert!(stdout(&ctl(&root).arg("stats").arg(&id).output().unwrap()).contains("processes:"));
    // events streams until exit — spawn it to a file, grab a sample, then stop it.
    let evfile = d.join("ev.txt");
    let f = std::fs::File::create(&evfile).unwrap();
    let mut ev = ctl(&root)
        .arg("events")
        .arg(&id)
        .args(["--interval", "1"])
        .stdout(std::process::Stdio::from(f))
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let _ = ev.kill();
    let _ = ev.wait();
    assert!(std::fs::read_to_string(&evfile)
        .unwrap_or_default()
        .contains("\"memory_bytes\":"));
    ctl(&root)
        .arg("kill")
        .arg(&id)
        .arg("KILL")
        .output()
        .unwrap();
    ctl(&root)
        .arg("delete")
        .arg(&id)
        .arg("-f")
        .output()
        .unwrap();
}

// ---------------------------------------------------------------- privilege drop (root only)

#[test]
fn privilege_drop_no_group_leak() {
    if !is_root() {
        eprintln!("skipping privilege_drop_no_group_leak (not root)");
        return;
    }
    // Stage under world-traversable /tmp so 'nobody' can reach it.
    let d = std::env::temp_dir().join(format!("dsbx-priv-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&d);
    let grp = compile_fixture("grp", &d);
    let _ = Command::new("chmod").arg("755").arg(&d).arg(&grp).status();
    let o = run_policy(&format!(
        "command = \"{}\"\n[isolation]\nuid = 4294967294\ngid = 4294967294\n",
        grp.display()
    ));
    let out = stdout(&o);
    assert!(
        out.contains("euid=4294967294 egid=4294967294"),
        "uid/gid dropped: {out}"
    );
    assert!(
        out.contains("getgroups(1): 4294967294"),
        "no supplementary-group leak: {out}"
    );
    let _ = std::fs::remove_dir_all(&d);
}
