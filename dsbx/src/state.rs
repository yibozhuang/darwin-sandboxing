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

/// Persist the resolved policy alongside the sandbox, so `exec` can reuse it.
pub fn save_policy(id: &str, pol: &crate::policy::Policy) -> Result<()> {
    let d = dir(id);
    std::fs::create_dir_all(&d)?;
    std::fs::write(d.join("policy.json"), serde_json::to_string_pretty(pol)?)?;
    Ok(())
}

pub fn load_policy(id: &str) -> Result<crate::policy::Policy> {
    let f = dir(id).join("policy.json");
    let text = std::fs::read_to_string(&f)
        .with_context(|| format!("no saved policy for {id} ({})", f.display()))?;
    Ok(serde_json::from_str(&text)?)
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
}
