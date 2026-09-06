// SPDX-License-Identifier: MIT

//! Persisted sandbox state — the named-sandbox registry.
//!
//! Each named sandbox owns a directory `$DSBX_ROOT/<id>/` (default `~/.dsbx/`)
//! holding `state.json` plus the child's `stdout.log` / `stderr.log`. Lifecycle
//! commands (`state`, `list`, `kill`, `delete`) coordinate purely through this
//! on-disk state — the detached supervisor writes it; CLI commands read it.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize, Deserialize)]
pub struct State {
    pub id: String,
    /// "running" | "stopped" | "exited"
    pub status: String,
    /// Child process-group leader pid (pgid == pid). 0 once reaped.
    pub pid: i32,
    /// Detached supervisor pid — pause/resume signal it (not the child group).
    #[serde(default)]
    pub supervisor_pid: i32,
    pub command: String,
    pub created_at: u64,
    pub exited_at: Option<u64>,
    pub exit_code: Option<i32>,
}

impl State {
    /// True if the leader process is still alive (kill(pid, 0) succeeds).
    pub fn alive(&self) -> bool {
        self.pid > 0 && unsafe { libc::kill(self.pid, 0) } == 0
    }

    /// Status reconciled with reality: a "running" record whose process is gone
    /// reads as "exited" (the supervisor may have been killed before updating).
    pub fn effective_status(&self) -> &str {
        if (self.status == "running" || self.status == "stopped") && !self.alive() {
            "exited"
        } else {
            &self.status
        }
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Root directory for all sandbox state (override with $DSBX_ROOT).
pub fn root() -> PathBuf {
    if let Some(r) = std::env::var_os("DSBX_ROOT") {
        return PathBuf::from(r);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    home.join(".dsbx")
}

pub fn dir(id: &str) -> PathBuf {
    root().join(id)
}

fn state_file(id: &str) -> PathBuf {
    dir(id).join("state.json")
}

/// Validate an id is a safe single path component.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        && id != "."
        && id != ".."
}

pub fn save(s: &State) -> Result<()> {
    let d = dir(&s.id);
    std::fs::create_dir_all(&d).with_context(|| format!("creating state dir {}", d.display()))?;
    let json = serde_json::to_string_pretty(s)?;
    // Atomic-ish: write to a temp then rename.
    let tmp = d.join("state.json.tmp");
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, state_file(&s.id))?;
    Ok(())
}

pub fn load(id: &str) -> Result<State> {
    let f = state_file(id);
    let text = std::fs::read_to_string(&f)
        .with_context(|| format!("no such sandbox: {id} (looked in {})", f.display()))?;
    Ok(serde_json::from_str(&text)?)
}

pub fn exists(id: &str) -> bool {
    state_file(id).exists()
}

/// Edit a sandbox's record, but **only while the calling supervisor still owns the id**.
/// Returns whether the write happened.
///
/// An id is a name, not an identity: `delete --force` signals the process group and returns
/// without waiting, so `delete` + `run -d` of the same id — which is exactly what a restart
/// is — can have the NEXT sandbox registered before the previous supervisor reaches its last
/// act of stamping the exit onto `state.json`. Unconditionally, it would load the successor's
/// record, mark it `exited`, and save.
///
/// That failure is quiet and permanent: the new sandbox is genuinely running, but `state`,
/// `list`, `logs` and `stats` all report it dead, and `delete` only kills what it believes is
/// alive — so the process is leaked with nothing left able to reap it. Comparing
/// `supervisor_pid` costs one read and makes the write impossible to misdirect.
pub fn update_owned(id: &str, edit: impl FnOnce(&mut State)) -> bool {
    let Ok(mut s) = load(id) else {
        return false;
    };
    if s.supervisor_pid == 0 || s.supervisor_pid != std::process::id() as i32 {
        return false;
    }
    edit(&mut s);
    save(&s).is_ok()
}

/// Wait (bounded) for a sandbox's supervisor to exit after it has been signalled.
///
/// `delete --force` is a *destructive* verb, so returning while the tree is still winding
/// down hands the caller a lie — and a caller that reuses the id straight away (a restart)
/// races the departing supervisor for the state directory and the control socket. The wait
/// is on the SUPERVISOR, not the child: a SIGKILLed child stays a zombie until its parent
/// reaps it, so `kill(child, 0)` keeps succeeding and would burn the whole timeout every
/// time. A timeout returns an error so the caller keeps the state and cannot report a
/// successful removal while the supervisor still owns it.
pub fn await_supervisor_exit(supervisor_pid: i32, timeout: std::time::Duration) -> Result<()> {
    if supervisor_pid <= 0 {
        return Ok(());
    }
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if unsafe { libc::kill(supervisor_pid, 0) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(e).context("checking supervisor exit");
        }
        if std::time::Instant::now() >= deadline {
            bail!("supervisor {supervisor_pid} has not exited; keeping sandbox state");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Persist the resolved policy alongside the sandbox, so `exec` can reuse it.
/// The launcher-declared allowed set, persisted NEXT TO `policy.json` rather than inside it.
///
/// It cannot live in the policy file: `Isolation::allow_ro`/`allow_rw` are `#[serde(skip)]`
/// precisely so a policy file can never grant itself access. But `exec` re-loads the saved
/// policy, and with an empty allowed set `confined` evaluates false — so an exec'd process ran
/// UNCONFINED while the sandbox's own process was confined. This sidecar is written by dsbx at
/// spawn (the trusted channel, never a policy file) and re-attached on load, so `exec` is
/// confined exactly like the sandbox it joins.
/// NO `#[serde(default)]` on these: a truncated or partially written sidecar must fail to parse
/// rather than silently deserialize as "no allowed set", which would re-open the sandbox.
#[derive(serde::Serialize, serde::Deserialize)]
struct AllowedSet {
    ro: Vec<PathBuf>,
    rw: Vec<PathBuf>,
}

fn allowed_sidecar(state_dir: &std::path::Path) -> PathBuf {
    state_dir.join("allowed.json")
}

/// Serialize an allowed set for hand-off **in memory**, so a joined `exec` never has to read it
/// back from disk. The supervisor holds the authoritative policy for as long as the sandbox runs;
/// passing it straight to the exec helper removes the window where a file could be edited or
/// deleted between spawn and exec. The on-disk sidecar remains only for the degraded path, when
/// there is no supervisor left to ask.
pub fn allowed_to_json(iso: &crate::policy::Isolation) -> Result<String> {
    Ok(serde_json::to_string(&AllowedSet {
        ro: iso.allow_ro.clone(),
        rw: iso.allow_rw.clone(),
    })?)
}

/// Apply an allowed set produced by [`allowed_to_json`]. Same strictness as the on-disk path: a
/// malformed value is an error, never silently "nothing allowed".
pub fn allowed_from_json(s: &str, iso: &mut crate::policy::Isolation) -> Result<()> {
    let a: AllowedSet = serde_json::from_str(s).context("unreadable allowed set")?;
    iso.allow_ro = a.ro;
    iso.allow_rw = a.rw;
    Ok(())
}

/// Write the launcher's allowed set beside a saved policy.
fn save_allowed(state_dir: &std::path::Path, iso: &crate::policy::Isolation) -> Result<()> {
    // Shares `allowed_to_json` so the on-disk and in-memory encodings cannot drift apart — they
    // are read back by the same parser.
    let p = allowed_sidecar(state_dir);
    std::fs::write(&p, allowed_to_json(iso)?)?;
    // 0600 in its own right: the enclosing state dir is only forced to 0700 for detached runs, so
    // a foreground run would otherwise leave this readable by any local user.
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Re-attach a previously saved allowed set. FAILS CLOSED: a missing or unparseable sidecar is an
/// error, never "no allowed set". Silently continuing would drop confinement — the caller would
/// see empty `allow_ro`/`allow_rw`, `confined` would evaluate false, and the process would run
/// unconfined. Deleting one file must not be enough to re-open a sandbox.
fn load_allowed(state_dir: &std::path::Path, iso: &mut crate::policy::Isolation) -> Result<()> {
    let p = allowed_sidecar(state_dir);
    let t = std::fs::read_to_string(&p).with_context(|| {
        format!(
            "no recorded allowed set at {} — refusing to run unconfined; restart the sandbox so \
             it is written again",
            p.display()
        )
    })?;
    let a: AllowedSet = serde_json::from_str(&t)
        .with_context(|| format!("unreadable allowed set at {}", p.display()))?;
    iso.allow_ro = a.ro;
    iso.allow_rw = a.rw;
    Ok(())
}

pub fn save_policy(id: &str, pol: &crate::policy::Policy) -> Result<()> {
    let d = dir(id);
    std::fs::create_dir_all(&d)?;
    std::fs::write(d.join("policy.json"), serde_json::to_string_pretty(pol)?)?;
    save_allowed(&d, &pol.isolation)?;
    Ok(())
}

pub fn load_policy(id: &str) -> Result<crate::policy::Policy> {
    let f = dir(id).join("policy.json");
    load_policy_at(&f).with_context(|| format!("no saved policy for {id} ({})", f.display()))
}

/// Load a saved policy by path and re-attach its allowed set. Used by the joined-exec helper,
/// which is handed the `policy.json` path rather than a sandbox id.
pub fn load_policy_at(policy_json: &std::path::Path) -> Result<crate::policy::Policy> {
    let text = std::fs::read_to_string(policy_json)?;
    let mut pol: crate::policy::Policy = serde_json::from_str(&text)?;
    if let Some(d) = policy_json.parent() {
        load_allowed(d, &mut pol.isolation)?;
    }
    Ok(pol)
}

pub fn list() -> Vec<State> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root()) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                if let Ok(s) = load(name) {
                    out.push(s);
                }
            }
        }
    }
    out.sort_by_key(|a| a.created_at);
    out
}

pub fn remove(id: &str) -> Result<()> {
    // `dir(id)` is `root().join(id)`, so an id with `/` or `..` would make this
    // `remove_dir_all` a directory *outside* the sandbox root. Enforce the same single-token
    // rule ids are created under, at the one place that deletes — defense in depth beneath
    // the same shape of name check callers apply before handing us an id.
    if !valid_id(id) {
        bail!("invalid sandbox id: {id:?}");
    }
    let d = dir(id);
    if !d.exists() {
        bail!("no such sandbox: {id}");
    }
    std::fs::remove_dir_all(&d).with_context(|| format!("removing {}", d.display()))?;
    Ok(())
}

/// Generate a short random hex id from /dev/urandom (falls back to time+pid).
pub fn gen_id() -> String {
    let mut buf = [0u8; 6];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut buf))
        .is_ok()
    {
        buf.iter().map(|b| format!("{b:02x}")).collect()
    } else {
        format!("{:x}", now() ^ (std::process::id() as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_validation() {
        assert!(valid_id("abc123"));
        assert!(valid_id("my-sandbox_1.2"));
        assert!(!valid_id(""));
        assert!(!valid_id("."));
        assert!(!valid_id(".."));
        assert!(!valid_id("a/b"));
        assert!(!valid_id("a b"));
        assert!(!valid_id(&"x".repeat(65)));
    }

    #[test]
    fn gen_id_is_hex() {
        let id = gen_id();
        assert_eq!(id.len(), 12);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn remove_refuses_a_traversal_id() {
        // `remove` must reject an id that would escape the sandbox root, before it ever
        // reaches `remove_dir_all` — even though the traversed dir likely doesn't exist,
        // the id check must fail closed regardless.
        for bad in ["../../etc", "a/b", "..", "."] {
            let e = remove(bad).unwrap_err().to_string();
            assert!(e.contains("invalid sandbox id"), "got: {e}");
        }
    }

    #[test]
    fn save_load_list_remove_roundtrip() {
        // Only this test touches DSBX_ROOT, so the env write is race-free.
        let tmp = std::env::temp_dir().join(format!("dsbx-state-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::env::set_var("DSBX_ROOT", &tmp);

        let st = State {
            id: "abc".into(),
            status: "running".into(),
            pid: 1,
            supervisor_pid: 2,
            command: "/bin/echo".into(),
            created_at: now(),
            exited_at: None,
            exit_code: None,
        };
        assert!(!exists("abc"));
        save(&st).unwrap();
        assert!(exists("abc"));
        let loaded = load("abc").unwrap();
        assert_eq!(loaded.command, "/bin/echo");
        assert_eq!(loaded.supervisor_pid, 2);
        assert_eq!(list().len(), 1);

        let pol = crate::policy::Policy {
            command: "/bin/echo".into(),
            args: vec!["hi".into()],
            cwd: None,
            env: vec![],
            isolation: Default::default(),
            limits: Default::default(),
            restart: None,
        };
        save_policy("abc", &pol).unwrap();
        assert_eq!(load_policy("abc").unwrap().args, vec!["hi"]);

        remove("abc").unwrap();
        assert!(!exists("abc"));
        assert!(load("missing").is_err());

        std::env::remove_var("DSBX_ROOT");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn effective_status_reconciles_dead_process() {
        // A "running" record whose pid is not alive reads as "exited".
        let s = State {
            id: "x".into(),
            status: "running".into(),
            pid: i32::MAX, // cannot be a live pid
            supervisor_pid: 0,
            command: "c".into(),
            created_at: 0,
            exited_at: None,
            exit_code: None,
        };
        assert!(!s.alive());
        assert_eq!(s.effective_status(), "exited");
    }

    /// A missing or corrupt sidecar must be an ERROR, never "no allowed set". Failing open here
    /// means deleting one file re-opens a confined sandbox: the caller gets empty allow_ro/allow_rw,
    /// `confined` evaluates false, and the process runs unconfined.
    #[test]
    fn missing_or_corrupt_allowed_set_fails_closed() {
        let d = std::env::temp_dir().join(format!("dsbx-failclosed-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let mut iso = crate::policy::Isolation::default();

        assert!(
            load_allowed(&d, &mut iso).is_err(),
            "missing sidecar must fail, not silently yield an empty allowed set"
        );

        std::fs::write(allowed_sidecar(&d), "{\"ro\": [").unwrap(); // truncated
        assert!(
            load_allowed(&d, &mut iso).is_err(),
            "truncated sidecar must fail"
        );

        std::fs::write(allowed_sidecar(&d), "{}").unwrap(); // parses as empty only if defaults exist
        assert!(
            load_allowed(&d, &mut iso).is_err(),
            "a sidecar missing its fields must fail, not deserialize as no-allowed-set"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The launcher's allowed set MUST survive save -> load. It is `#[serde(skip)]` on the policy
    /// (so a policy file can't grant itself access), which meant `exec` reloaded an EMPTY set, making
    /// `confined` false — an exec'd process ran unconfined inside a confined sandbox.
    ///
    /// Path-based, so it neither reads nor mutates `$DSBX_ROOT` (that would race parallel tests).
    #[test]
    fn allowed_set_round_trips_beside_the_policy() {
        let d = std::env::temp_dir().join(format!("dsbx-allowed-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();

        let iso = crate::policy::Isolation {
            allow_ro: vec![PathBuf::from("/usr")],
            allow_rw: vec![PathBuf::from("/tmp/work")],
            ..Default::default()
        };
        save_allowed(&d, &iso).unwrap();

        let mut restored = crate::policy::Isolation::default();
        assert!(
            restored.allow_ro.is_empty(),
            "starts empty -> would be unconfined"
        );
        load_allowed(&d, &mut restored).expect("a sidecar we just wrote must load");
        assert_eq!(restored.allow_ro, iso.allow_ro, "allow_ro must survive");
        assert_eq!(restored.allow_rw, iso.allow_rw, "allow_rw must survive");

        // and the policy file itself must still never carry it
        let json = serde_json::to_string(&crate::policy::Policy {
            command: "/bin/echo".into(),
            args: vec![],
            cwd: None,
            env: vec![],
            isolation: iso,
            limits: Default::default(),
            restart: None,
        })
        .unwrap();
        assert!(
            !json.contains("allow_ro"),
            "the policy file must never carry the allowed set"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
