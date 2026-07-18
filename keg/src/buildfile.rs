//! A generic, declarative build file (`Dsbxfile`) for any workload.
//!
//! It declares the workload's *identity* and the *capabilities* it needs:
//!
//!   TAG name:tag                 image tag (overridable on the CLI)
//!   FROM <image>                 build on a base image — inherit its files AND its
//!                                CMD/ENV/WORKDIR + capabilities; this image overrides
//!                                CMD/WORKDIR, overrides ENV per-key, and unions caps
//!   COPY <src> <dest>            copy a host file/dir into the bundle
//!   RUN <shell command>          build-time setup (jailed under dsbx), cwd=bundle
//!   ENV KEY=VALUE                runtime environment variable
//!   WORKDIR <dir>                runtime working directory
//!   CMD <exec> <args...>         the runtime command (or CMD ["exec","a","b"])
//!   GPU                          workload needs Metal/GPU
//!   NETWORK / PORT <n>           workload needs outbound network (all / one port)
//!   EXEC                         workload spawns other binaries
//!
//! Deployment decisions (resource caps, host-path sharing, lockdown) are NOT
//! baked in — they're `keg run` flags. Private-tmp + process-hiding are secure
//! defaults applied by keg. Exclusions come from a `.dsbxignore` file.
//! `${BUNDLE}`/`${MODEL_CACHE}` are expanded by `keg run`.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// A Dsbxfile describes a workload's *identity* (FROM/COPY/RUN/ENV/WORKDIR/CMD)
/// and the *capabilities* it inherently needs (GPU/NETWORK/PORT/EXEC). Deployment
/// decisions — resource caps, host-path sharing, lockdown level — are NOT baked
/// in; they're `keg run` flags. Hardening with no downside (private tmp, hidden
/// processes) is a secure default applied by keg, not an instruction.
#[derive(Default)]
pub struct Spec {
    pub tag: String,
    /// Optional base image (its layers are reused; this image adds a top layer).
    pub from: Option<String>,
    copies: Vec<(String, String)>,
    runs: Vec<String>,
    env: Vec<String>,
    workdir: Option<String>,
    cmd: Vec<String>,
    // Capabilities (build-time defaults; overridable at run time):
    gpu: bool,
    network: bool,
    ports: Vec<u16>,
    exec: bool,
    /// Image metadata labels (LABEL key=value).
    pub labels: BTreeMap<String, String>,
}

/// Substitute `${NAME}` for declared build args (leaves `${BUNDLE}`/`${MODEL_CACHE}`).
fn substitute(line: &str, vars: &BTreeMap<String, String>) -> String {
    let mut s = line.to_string();
    for (k, v) in vars {
        s = s.replace(&format!("${{{k}}}"), v);
    }
    s
}

/// Parse a Dsbxfile. `build_args` override `ARG` defaults and are substituted as
/// `${NAME}` into later instructions.
pub fn parse(text: &str, build_args: &BTreeMap<String, String>) -> Result<Spec> {
    // Pass 1: collect ARG defaults, then apply overrides.
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line
            .strip_prefix("ARG ")
            .or_else(|| line.strip_prefix("arg "))
        {
            let (name, def) = match rest.split_once('=') {
                Some((n, d)) => (n.trim(), d.trim().to_string()),
                None => (rest.trim(), String::new()),
            };
            if !name.is_empty() {
                vars.entry(name.to_string()).or_insert(def);
            }
        }
    }
    for (k, v) in build_args {
        vars.insert(k.clone(), v.clone());
    }

    let mut s = Spec {
        tag: "dsbx-image:latest".into(),
        ..Default::default()
    };
    for (i, raw) in text.lines().enumerate() {
        let line = substitute(raw.trim(), &vars);
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (instr, rest) = match line.split_once(char::is_whitespace) {
            Some((a, b)) => (a.to_uppercase(), b.trim().to_string()),
            None => (line.to_uppercase(), String::new()),
        };
        let n = i + 1;
        match instr.as_str() {
            "ARG" => {} // handled in pass 1
            "LABEL" => {
                let (k, v) = rest
                    .split_once('=')
                    .context(format!("line {n}: LABEL needs key=value"))?;
                s.labels
                    .insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
            }
            "TAG" => s.tag = rest,
            "FROM" => s.from = Some(rest),
            "COPY" => {
                let p: Vec<&str> = rest.split_whitespace().collect();
                if p.len() != 2 {
                    bail!("line {n}: COPY needs <src> <dest>");
                }
                // COPY reads `src` from the build context and writes `dest` into the staging
                // bundle, both via `join()` in the keg process — outside any sandbox (unlike
                // RUN). An absolute path or a `..` component escapes those roots: `src` would
                // read an arbitrary host file into the image, `dest` would write outside the
                // bundle onto the host. Reject both at parse time so an untrusted Dsbxfile
                // can't turn COPY into an arbitrary host read/write primitive.
                for (label, path) in [("src", p[0]), ("dest", p[1])] {
                    if !is_contained_relative(path) {
                        bail!(
                            "line {n}: COPY {label} {path:?} must be a relative path inside the \
                             build context — no absolute paths, no `..`"
                        );
                    }
                }
                s.copies.push((p[0].into(), p[1].into()));
            }
            "RUN" => s.runs.push(rest),
            "ENV" => s.env.push(rest),
            "WORKDIR" => s.workdir = Some(rest),
            "CMD" | "ENTRYPOINT" => s.cmd = parse_cmd(&rest)?,
            "GPU" => s.gpu = true,
            "NETWORK" => s.network = true,
            "PORT" => s
                .ports
                .push(rest.trim().parse().context(format!("line {n}: PORT"))?),
            "EXEC" => s.exec = true,
            // Removed instructions — guide users to the right place.
            "LIMIT" => bail!("line {n}: LIMIT is a runtime control — use `keg run --memory/--cpus`"),
            "WRITE" | "READ" | "DENYREAD" | "ISOLATED" => {
                bail!("line {n}: {instr} is a runtime control — use `keg run -v PATH[:ro]` / --isolated")
            }
            "STRICT" => bail!("line {n}: STRICT is a runtime control — use `keg run --strict`"),
            "HIDEPROCS" | "PRIVATETMP" => {
                bail!("line {n}: {instr} is a secure default (always applied) — remove it")
            }
            "PREFETCH" => bail!("line {n}: PREFETCH was removed — fetch assets in your CMD/launcher (into ${{MODEL_CACHE}})"),
            "IGNORE" => bail!("line {n}: IGNORE was removed — use a .dsbxignore file next to the Dsbxfile"),
            o => bail!("line {n}: unknown instruction {o}"),
        }
    }
    // A CMD is required, unless the image inherits one from a FROM base.
    if s.cmd.is_empty() && s.from.is_none() {
        bail!("Dsbxfile has no CMD (and no FROM base to inherit one from)");
    }
    Ok(s)
}

/// The runtime config carried by a base image's `policy.toml`, for `FROM` inheritance.
#[derive(Deserialize, Default)]
struct BasePolicy {
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<String>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    isolation: BaseIsolation,
}

#[derive(Deserialize, Default)]
struct BaseIsolation {
    #[serde(default)]
    allow_network: bool,
    #[serde(default)]
    network_ports: Vec<u16>,
    #[serde(default)]
    allow_gpu: bool,
    #[serde(default)]
    allow_exec: bool,
}

fn env_key(e: &str) -> &str {
    e.split_once('=').map(|(k, _)| k).unwrap_or(e)
}

impl Spec {
    /// Inherit runtime config from a `FROM` base image (its parsed `policy.toml`).
    /// The child's own declarations win: `CMD`/`WORKDIR` override, `ENV` overrides
    /// per-key (base entries kept otherwise), and capabilities (`NETWORK`/`PORT`/`GPU`/
    /// `EXEC`) are the union — so a base can define the command + caps once and each
    /// child only states what differs.
    pub fn inherit_base_policy(&mut self, base_toml: &str) -> Result<()> {
        let base: BasePolicy =
            toml::from_str(base_toml).context("parsing base image policy.toml for FROM")?;
        if self.cmd.is_empty() {
            if let Some(c) = base.command {
                self.cmd = std::iter::once(c).chain(base.args).collect();
            }
        }
        if self.workdir.is_none() {
            self.workdir = base.cwd;
        }
        // ENV: base values first; a child ENV with the same key replaces it.
        let mut env = base.env;
        for e in &self.env {
            env.retain(|b| env_key(b) != env_key(e));
            env.push(e.clone());
        }
        self.env = env;
        // Capabilities are additive (a child can widen, never narrow, the base).
        self.network |= base.isolation.allow_network;
        self.gpu |= base.isolation.allow_gpu;
        self.exec |= base.isolation.allow_exec;
        for p in base.isolation.network_ports {
            if !self.ports.contains(&p) {
                self.ports.push(p);
            }
        }
        Ok(())
    }

    /// Content hash of the build inputs (Dsbxfile text + FROM + COPY sources by
    /// size/mtime) — used to skip rebuilds when nothing changed.
    pub fn build_key(&self, text: &str, ctx: &Path) -> String {
        let mut acc = String::from(text);
        if let Some(f) = &self.from {
            acc.push('\n');
            acc.push_str(f);
        }
        for (src, dest) in &self.copies {
            acc.push('\n');
            acc.push_str(dest);
            acc.push(':');
            hash_tree(&ctx.join(src), &mut acc);
        }
        crate::image::sha256_hex(acc.as_bytes())
    }
}

fn hash_tree(p: &Path, acc: &mut String) {
    let Ok(md) = std::fs::symlink_metadata(p) else {
        acc.push_str("missing");
        return;
    };
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    acc.push_str(&format!("{}#{mtime}", md.len()));
    if md.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for e in entries {
            acc.push('|');
            acc.push_str(&e.file_name().unwrap_or_default().to_string_lossy());
            hash_tree(&e, acc);
        }
    }
}

fn parse_cmd(rest: &str) -> Result<Vec<String>> {
    let t = rest.trim();
    if t.starts_with('[') {
        serde_json::from_str(t).context("CMD JSON array")
    } else {
        Ok(t.split_whitespace().map(String::from).collect())
    }
}

/// Assemble the bundle dir from the spec: COPY files, run RUN steps, apply
/// `.dsbxignore`, then emit policy.toml + config.json. `ctx` is the Dsbxfile's
/// directory. When `dsbx` is `Some`, each RUN step is itself jailed with dsbx.
pub fn assemble(spec: &Spec, ctx: &Path, bundle: &Path, dsbx: Option<&Path>) -> Result<()> {
    if spec.cmd.is_empty() {
        bail!("no CMD: the Dsbxfile defines none and its FROM base didn't provide one");
    }
    std::fs::create_dir_all(bundle)?;
    for (src, dest) in &spec.copies {
        copy_path(&ctx.join(src), &bundle.join(dest))
            .with_context(|| format!("COPY {src} {dest}"))?;
    }
    for cmd in &spec.runs {
        match dsbx {
            Some(d) => run_sandboxed(d, bundle, cmd)?,
            None => run_direct(bundle, cmd)?,
        }
    }
    // .dsbxignore: prune excluded paths from the image.
    for pat in read_dsbxignore(ctx) {
        apply_ignore(bundle, &pat);
    }
    std::fs::write(bundle.join("policy.toml"), render_policy(spec))?;
    let mut annotations = serde_json::Map::new();
    annotations.insert("org.dsbx.policy".into(), "policy.toml".into());
    for (k, v) in &spec.labels {
        annotations.insert(k.clone(), serde_json::Value::from(v.clone()));
    }
    let config = serde_json::json!({
        "ociVersion": "1.0.0",
        "process": {
            "cwd": spec.workdir.clone().unwrap_or_else(|| "/".into()),
            "args": spec.cmd,
            "env": spec.env,
        },
        "annotations": annotations,
    });
    std::fs::write(
        bundle.join("config.json"),
        serde_json::to_vec_pretty(&config)?,
    )?;
    Ok(())
}

/// Read exclusion patterns from `<ctx>/.dsbxignore` (`#` comments + blank lines ignored).
fn read_dsbxignore(ctx: &Path) -> Vec<String> {
    std::fs::read_to_string(ctx.join(".dsbxignore"))
        .map(|s| {
            s.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Run a build step directly on the host (cwd = bundle, $BUNDLE set).
fn run_direct(bundle: &Path, cmd: &str) -> Result<()> {
    let status = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(cmd)
        .current_dir(bundle)
        .env("BUNDLE", bundle)
        .status()
        .with_context(|| format!("RUN {cmd}"))?;
    if !status.success() {
        bail!("RUN failed ({status}): {cmd}");
    }
    Ok(())
}

/// Run a build step under dsbx: network + exec allowed (downloads, pip, etc.),
/// but writes confined to the bundle, the user caches, and temp — so a build
/// script can't scribble outside its workspace.
fn run_sandboxed(dsbx: &Path, bundle: &Path, cmd: &str) -> Result<()> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    let tmp = std::env::temp_dir();
    let policy = format!(
        "command = \"/bin/sh\"\n\
         args = [\"-c\", {cmd}]\n\
         cwd = {bundle}\n\
         env = [\"PATH=/usr/bin:/bin:/usr/local/bin\", \"HOME={home}\", \"BUNDLE={bundle_raw}\"]\n\
         \n[isolation]\n\
         allow_network = true\n\
         allow_exec = true\n\
         allow_write = [{bundle}, {dot_cache}, {lib_cache}, {tmp}]\n",
        cmd = q(cmd),
        bundle = q(&bundle.to_string_lossy()),
        bundle_raw = bundle.to_string_lossy(),
        home = home,
        dot_cache = q(&format!("{home}/.cache")),
        lib_cache = q(&format!("{home}/Library/Caches")),
        tmp = q(&tmp.to_string_lossy()),
    );
    let policy_path = bundle.join(".build-step.toml");
    std::fs::write(&policy_path, policy)?;
    let status = std::process::Command::new(dsbx)
        .arg("run")
        .arg("-p")
        .arg(&policy_path)
        .status()
        .with_context(|| format!("RUN (sandboxed) {cmd}"))?;
    let _ = std::fs::remove_file(&policy_path);
    if !status.success() {
        bail!("RUN failed ({status}): {cmd}");
    }
    Ok(())
}

fn render_policy(s: &Spec) -> String {
    let mut p = String::new();
    p += &format!("command = {}\n", q(&s.cmd[0]));
    let args: Vec<String> = s.cmd[1..].iter().map(|a| q(a)).collect();
    p += &format!("args = [{}]\n", args.join(", "));
    if let Some(w) = &s.workdir {
        p += &format!("cwd = {}\n", q(w));
    }
    if !s.env.is_empty() {
        let e: Vec<String> = s.env.iter().map(|x| q(x)).collect();
        p += &format!("env = [{}]\n", e.join(", "));
    }
    p += "\n[isolation]\n";
    // Secure defaults applied by keg (not Dsbxfile instructions).
    p += "private_tmp = true\n";
    p += "hide_processes = true\n";
    // Capabilities the workload declared (secure default is off/denied).
    if s.gpu {
        p += "allow_gpu = true\n";
    }
    p += &format!("allow_network = {}\n", s.network);
    if !s.ports.is_empty() {
        let ps: Vec<String> = s.ports.iter().map(|n| n.to_string()).collect();
        p += &format!("network_ports = [{}]\n", ps.join(", "));
    }
    if s.exec {
        p += "allow_exec = true\n";
    }
    p
}

/// Quote a string as a TOML basic string.
fn q(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Remove paths matching an IGNORE pattern from the bundle. A pattern with `/`
/// is a path relative to the bundle root; otherwise it's a basename match
/// (`__pycache__`, or `*.suffix`) applied recursively.
fn apply_ignore(bundle: &Path, pat: &str) {
    if pat.contains('/') {
        let p = bundle.join(pat);
        let _ = std::fs::remove_dir_all(&p);
        let _ = std::fs::remove_file(&p);
        return;
    }
    let mut hits = Vec::new();
    collect_matches(bundle, pat, &mut hits);
    for h in hits {
        let _ = std::fs::remove_dir_all(&h);
        let _ = std::fs::remove_file(&h);
    }
}

fn name_matches(name: &str, pat: &str) -> bool {
    match pat.strip_prefix('*') {
        Some(suffix) => name.ends_with(suffix),
        None => name == pat,
    }
}

fn collect_matches(dir: &Path, pat: &str, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if name_matches(&name, pat) {
            out.push(path);
        } else if path.is_dir() {
            collect_matches(&path, pat, out);
        }
    }
}

/// True if `p` is a relative path that stays within its root: not absolute, and free of any
/// `..` (parent) component. Keeps COPY `src` inside the build context and `dest` inside the
/// staging bundle, so neither can escape onto the host.
fn is_contained_relative(p: &str) -> bool {
    use std::path::Component;
    let path = Path::new(p);
    !p.is_empty()
        && !path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

fn copy_path(from: &Path, to: &Path) -> Result<()> {
    if from.is_dir() {
        std::fs::create_dir_all(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            copy_path(&entry.path(), &to.join(entry.file_name()))?;
        }
    } else {
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Preserve symlinks (e.g. python's bin/python3 -> python3.12).
        let meta = std::fs::symlink_metadata(from)?;
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(from)?;
            let _ = std::fs::remove_file(to);
            std::os::unix::fs::symlink(target, to)?;
        } else {
            std::fs::copy(from, to)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(t: &str) -> Result<Spec> {
        parse(t, &BTreeMap::new())
    }

    #[test]
    fn copy_rejects_context_escapes() {
        let ok = "TAG x:1\nCMD [\"/bin/echo\",\"a\"]\nCOPY app/run.sh app/run.sh\n";
        assert!(p(ok).is_ok(), "a plain relative COPY must parse");
        // ./foo is fine too.
        assert!(p("TAG x:1\nCMD [\"/bin/echo\",\"a\"]\nCOPY ./a ./b\n").is_ok());

        // src or dest escaping the context/bundle must be refused — COPY is an unsandboxed
        // host read/write, so `..` or an absolute path is an arbitrary-file primitive.
        for bad in [
            "COPY ../../../../etc/passwd x", // read arbitrary host file
            "COPY app ../../../tmp/escape",  // write outside the bundle
            "COPY /etc/passwd x",            // absolute src
            "COPY app /tmp/abs",             // absolute dest
            "COPY a/../../b c",              // `..` mid-path
        ] {
            let src = format!("TAG x:1\nCMD [\"/bin/echo\",\"a\"]\n{bad}\n");
            assert!(p(&src).is_err(), "`{bad}` must be rejected");
        }
    }

    #[test]
    fn is_contained_relative_guards() {
        assert!(is_contained_relative("app/run.sh"));
        assert!(is_contained_relative("./a/b"));
        assert!(is_contained_relative("a"));
        assert!(!is_contained_relative(""));
        assert!(!is_contained_relative("/etc/passwd"));
        assert!(!is_contained_relative("../x"));
        assert!(!is_contained_relative("a/../../b"));
    }

    #[test]
    fn renders_capabilities_and_secure_defaults() {
        let spec =
            p("TAG demo:1\nCMD [\"/bin/echo\",\"hi there\"]\nGPU\nPORT 443\nEXEC\n").unwrap();
        assert_eq!(spec.tag, "demo:1");
        assert_eq!(spec.cmd, vec!["/bin/echo", "hi there"]);
        let pol = render_policy(&spec);
        assert!(pol.contains("command = \"/bin/echo\""));
        assert!(pol.contains("args = [\"hi there\"]"));
        // capabilities
        assert!(pol.contains("allow_gpu = true"));
        assert!(pol.contains("network_ports = [443]"));
        assert!(pol.contains("allow_exec = true"));
        // secure defaults always applied (not instructions)
        assert!(pol.contains("private_tmp = true"));
        assert!(pol.contains("hide_processes = true"));
    }

    #[test]
    fn rejects_missing_cmd() {
        assert!(p("TAG x:1\nGPU\n").is_err());
    }

    #[test]
    fn from_allows_missing_cmd_but_bare_missing_cmd_still_fails() {
        // A CMD-less Dsbxfile is fine *with* FROM (it inherits one)...
        assert!(p("TAG x:1\nFROM base:1\nENV A=b\n").is_ok());
        // ...but not without a base to inherit from.
        assert!(p("TAG x:1\nENV A=b\n").is_err());
    }

    #[test]
    fn from_inherits_base_config_child_overrides() {
        // Child: FROM base, no CMD (inherit), overrides MESSAGE, adds a port.
        let mut child = p("TAG child:1\nFROM base:1\nENV MESSAGE=child\nPORT 9090\n").unwrap();
        let base = "command = \"/app/httpapp\"\nargs = [\"--serve\"]\ncwd = \"/app\"\n\
                    env = [\"PORT=8080\", \"MESSAGE=base\"]\n\n\
                    [isolation]\nallow_network = true\nnetwork_ports = [8080]\nallow_exec = true\n";
        child.inherit_base_policy(base).unwrap();
        // CMD + WORKDIR inherited from the base
        assert_eq!(child.cmd, vec!["/app/httpapp", "--serve"]);
        assert_eq!(child.workdir.as_deref(), Some("/app"));
        // ENV: base PORT kept, MESSAGE overridden by the child (base value dropped)
        assert!(child.env.contains(&"PORT=8080".into()));
        assert!(child.env.contains(&"MESSAGE=child".into()));
        assert!(!child.env.contains(&"MESSAGE=base".into()));
        // Capabilities unioned: base network/exec + ports 8080 (base) ∪ 9090 (child)
        let pol = render_policy(&child);
        assert!(pol.contains("allow_network = true") && pol.contains("allow_exec = true"));
        assert!(pol.contains("8080") && pol.contains("9090"));
    }

    #[test]
    fn from_keeps_child_cmd_when_present() {
        let mut child = p("TAG c:1\nFROM base:1\nCMD [\"/own\"]\n").unwrap();
        child
            .inherit_base_policy("command = \"/base\"\ncwd = \"/b\"\n")
            .unwrap();
        assert_eq!(child.cmd, vec!["/own"], "child CMD overrides base");
        assert_eq!(
            child.workdir.as_deref(),
            Some("/b"),
            "workdir still inherited"
        );
    }

    #[test]
    fn arg_substitution_and_labels() {
        let mut args = BTreeMap::new();
        args.insert("VER".to_string(), "9".to_string());
        let spec = parse(
            "ARG VER=1\nLABEL maintainer=me\nTAG app:${VER}\nCMD [\"/bin/echo\",\"${VER}\"]\n",
            &args,
        )
        .unwrap();
        assert_eq!(spec.tag, "app:9", "--build-arg overrides ARG default");
        assert_eq!(spec.cmd, vec!["/bin/echo", "9"]);
        assert_eq!(
            spec.labels.get("maintainer").map(String::as_str),
            Some("me")
        );
        // ARG default used when no override
        let d = parse(
            "ARG VER=1\nTAG app:${VER}\nCMD [\"/bin/echo\",\"x\"]\n",
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(d.tag, "app:1");
        // ${BUNDLE} is a runtime placeholder, not substituted at build time
        let b = p("CMD [\"${BUNDLE}/x\"]\n").unwrap();
        assert_eq!(b.cmd, vec!["${BUNDLE}/x"]);
    }

    #[test]
    fn rejects_runtime_only_instructions() {
        for bad in [
            "LIMIT memory 1",
            "WRITE /tmp",
            "READ /x",
            "ISOLATED",
            "STRICT",
            "HIDEPROCS",
            "PRIVATETMP",
            "PREFETCH org/m",
            "IGNORE *.pyc",
        ] {
            let src = format!("TAG x:1\nCMD [\"/bin/echo\",\"a\"]\n{bad}\n");
            assert!(p(&src).is_err(), "`{bad}` should be rejected");
        }
    }

    #[test]
    fn assemble_writes_bundle_and_dsbxignore() {
        let tmp = std::env::temp_dir().join(format!("keg-asm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let ctx = tmp.join("ctx");
        std::fs::create_dir_all(ctx.join("app")).unwrap();
        std::fs::write(ctx.join("app/run.sh"), "echo hi\n").unwrap();
        std::fs::write(ctx.join("app/junk.pyc"), "x").unwrap();
        std::fs::write(ctx.join(".dsbxignore"), "# drop bytecode\n*.pyc\n").unwrap();
        let spec = p("TAG a:1\nCOPY ./app app\nCMD [\"/bin/echo\",\"x\"]\n").unwrap();
        let bundle = tmp.join("bundle");
        assemble(&spec, &ctx, &bundle, None).unwrap();
        assert!(bundle.join("app/run.sh").exists());
        assert!(
            !bundle.join("app/junk.pyc").exists(),
            ".dsbxignore should drop *.pyc"
        );
        let pol = std::fs::read_to_string(bundle.join("policy.toml")).unwrap();
        assert!(pol.contains("private_tmp = true") && pol.contains("hide_processes = true"));
        assert!(std::fs::read_to_string(bundle.join("config.json"))
            .unwrap()
            .contains("ociVersion"));
        assert!(
            !bundle.join("dsbx-image.json").exists(),
            "no prefetch metadata anymore"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn build_key_is_stable_and_input_sensitive() {
        let ctx = std::env::temp_dir();
        let a = p("TAG x:1\nCMD [\"/bin/echo\",\"a\"]\n").unwrap();
        let k1 = a.build_key("TAG x:1\nCMD [\"/bin/echo\",\"a\"]\n", &ctx);
        let k2 = a.build_key("TAG x:1\nCMD [\"/bin/echo\",\"a\"]\n", &ctx);
        assert_eq!(k1, k2, "same inputs -> same key");
        let k3 = a.build_key("TAG x:1\nCMD [\"/bin/echo\",\"b\"]\n", &ctx);
        assert_ne!(k1, k3, "changed text -> different key");
    }

    #[test]
    fn ignore_prunes_paths() {
        let b = std::env::temp_dir().join(format!("dsbx-ign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&b);
        std::fs::create_dir_all(b.join("env/sub")).unwrap();
        std::fs::write(b.join("py.tgz"), "x").unwrap();
        std::fs::write(b.join("keep.txt"), "x").unwrap();
        std::fs::write(b.join("env/a.pyc"), "x").unwrap();
        std::fs::write(b.join("env/sub/b.pyc"), "x").unwrap();

        apply_ignore(&b, "py.tgz"); // exact basename
        apply_ignore(&b, "*.pyc"); // recursive suffix glob
        assert!(!b.join("py.tgz").exists());
        assert!(!b.join("env/a.pyc").exists());
        assert!(!b.join("env/sub/b.pyc").exists());
        assert!(b.join("keep.txt").exists());
        let _ = std::fs::remove_dir_all(&b);
    }
}
