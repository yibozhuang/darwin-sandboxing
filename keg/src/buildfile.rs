//! A generic, Dockerfile-flavored build file (`Dsbxfile`) for any workload.
//!
//! macOS has no container rootfs, so a literal Dockerfile (`FROM`, rootfs `RUN`)
//! doesn't apply. Instead these instructions assemble a *bundle directory* and a
//! dsbx isolation policy:
//!
//!   TAG name:tag                 image tag (overridable on the CLI)
//!   COPY <src> <dest>            copy a host file/dir into the bundle
//!   RUN <shell command>          build-time setup, cwd=bundle, $BUNDLE set
//!   ENV KEY=VALUE                runtime environment variable
//!   WORKDIR <dir>                runtime working directory
//!   CMD <exec> <args...>         the runtime command (or CMD ["exec","a","b"])
//!   GPU / NETWORK / EXEC         isolation toggles (allow_gpu / network / exec)
//!   HIDEPROCS / PRIVATETMP / STRICT
//!   WRITE <path>                 add an allow_write prefix
//!   DENYREAD <path>              add a deny_read prefix
//!   LIMIT memory <bytes> | cpu <pct>
//!   PREFETCH <asset-id>          run-time asset (e.g. a model) fetched on first run
//!
//! `${BUNDLE}` and `${MODEL_CACHE}` in CMD/ENV/WRITE are preserved and expanded by
//! `keg run` at run time, so images stay location-independent.

use anyhow::{bail, Context, Result};
use std::path::Path;

#[derive(Default)]
pub struct Spec {
    pub tag: String,
    copies: Vec<(String, String)>,
    runs: Vec<String>,
    env: Vec<String>,
    workdir: Option<String>,
    cmd: Vec<String>,
    gpu: bool,
    network: bool,
    exec: bool,
    hideprocs: bool,
    privatetmp: bool,
    strict: bool,
    writes: Vec<String>,
    denyreads: Vec<String>,
    mem: Option<u64>,
    cpu: Option<u32>,
    prefetch: Option<String>,
    ignores: Vec<String>,
}

pub fn parse(text: &str) -> Result<Spec> {
    let mut s = Spec {
        tag: "dsbx-image:latest".into(),
        ..Default::default()
    };
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (instr, rest) = match line.split_once(char::is_whitespace) {
            Some((a, b)) => (a.to_uppercase(), b.trim().to_string()),
            None => (line.to_uppercase(), String::new()),
        };
        let n = i + 1;
        match instr.as_str() {
            "TAG" => s.tag = rest,
            "COPY" => {
                let p: Vec<&str> = rest.split_whitespace().collect();
                if p.len() != 2 {
                    bail!("line {n}: COPY needs <src> <dest>");
                }
                s.copies.push((p[0].into(), p[1].into()));
            }
            "RUN" => s.runs.push(rest),
            "ENV" => s.env.push(rest),
            "WORKDIR" => s.workdir = Some(rest),
            "CMD" | "ENTRYPOINT" => s.cmd = parse_cmd(&rest)?,
            "GPU" => s.gpu = true,
            "NETWORK" => s.network = true,
            "EXEC" => s.exec = true,
            "HIDEPROCS" => s.hideprocs = true,
            "PRIVATETMP" => s.privatetmp = true,
            "STRICT" => s.strict = true,
            "WRITE" => s.writes.push(rest),
            "DENYREAD" => s.denyreads.push(rest),
            "IGNORE" => s.ignores.push(rest),
            "PREFETCH" => s.prefetch = Some(rest),
            "LIMIT" => {
                let (k, v) = rest
                    .split_once(char::is_whitespace)
                    .context(format!("line {n}: LIMIT needs <key> <value>"))?;
                match k.trim() {
                    "memory" => s.mem = Some(v.trim().parse().context("LIMIT memory")?),
                    "cpu" => s.cpu = Some(v.trim().parse().context("LIMIT cpu")?),
                    o => bail!("line {n}: unknown LIMIT {o}"),
                }
            }
            o => bail!("line {n}: unknown instruction {o}"),
        }
    }
    if s.cmd.is_empty() {
        bail!("Dsbxfile has no CMD");
    }
    Ok(s)
}

fn parse_cmd(rest: &str) -> Result<Vec<String>> {
    let t = rest.trim();
    if t.starts_with('[') {
        serde_json::from_str(t).context("CMD JSON array")
    } else {
        Ok(t.split_whitespace().map(String::from).collect())
    }
}

/// Assemble the bundle dir from the spec: COPY files, run RUN steps, then emit
/// policy.toml + config.json + dsbx-image.json. `ctx` is the Dsbxfile's directory.
/// When `dsbx` is `Some`, each RUN step is itself jailed with dsbx (writes confined
/// to the bundle + caches + temp); when `None`, RUN runs directly on the host.
pub fn assemble(spec: &Spec, ctx: &Path, bundle: &Path, dsbx: Option<&Path>) -> Result<()> {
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
    // IGNORE: prune paths from the bundle so they aren't packaged into the image.
    for pat in &spec.ignores {
        apply_ignore(bundle, pat);
    }
    std::fs::write(bundle.join("policy.toml"), render_policy(spec))?;
    let config = serde_json::json!({
        "ociVersion": "1.0.0",
        "process": {
            "cwd": spec.workdir.clone().unwrap_or_else(|| "/".into()),
            "args": spec.cmd,
            "env": spec.env,
        },
        "annotations": { "org.dsbx.policy": "policy.toml" },
    });
    std::fs::write(
        bundle.join("config.json"),
        serde_json::to_vec_pretty(&config)?,
    )?;
    let mut meta = serde_json::json!({ "schema": "dsbx-image/v1" });
    if let Some(m) = &spec.prefetch {
        meta["model"] = serde_json::json!(m);
    }
    std::fs::write(
        bundle.join("dsbx-image.json"),
        serde_json::to_vec_pretty(&meta)?,
    )?;
    Ok(())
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
    if s.gpu {
        p += "allow_gpu = true\n";
    }
    p += &format!("allow_network = {}\n", s.network);
    if s.exec {
        p += "allow_exec = true\n";
    }
    if s.hideprocs {
        p += "hide_processes = true\n";
    }
    if s.privatetmp {
        p += "private_tmp = true\n";
    }
    if s.strict {
        p += "strict = true\n";
    }
    if !s.writes.is_empty() {
        let w: Vec<String> = s.writes.iter().map(|x| q(x)).collect();
        p += &format!("allow_write = [{}]\n", w.join(", "));
    }
    if !s.denyreads.is_empty() {
        let d: Vec<String> = s.denyreads.iter().map(|x| q(x)).collect();
        p += &format!("deny_read = [{}]\n", d.join(", "));
    }
    if s.mem.is_some() || s.cpu.is_some() {
        p += "\n[limits]\n";
        if let Some(m) = s.mem {
            p += &format!("memory_bytes = {m}\n");
        }
        if let Some(c) = s.cpu {
            p += &format!("cpu_percent = {c}\n");
        }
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

    #[test]
    fn parses_and_renders_policy() {
        let spec = parse(
            "TAG demo:1\nCMD [\"/bin/echo\",\"hi there\"]\nGPU\nPRIVATETMP\nWRITE /tmp/x\nLIMIT memory 1024\nPREFETCH org/model\n",
        )
        .unwrap();
        assert_eq!(spec.tag, "demo:1");
        assert_eq!(spec.cmd, vec!["/bin/echo", "hi there"]);
        let pol = render_policy(&spec);
        assert!(pol.contains("command = \"/bin/echo\""));
        assert!(pol.contains("args = [\"hi there\"]"));
        assert!(pol.contains("allow_gpu = true"));
        assert!(pol.contains("private_tmp = true"));
        assert!(pol.contains("allow_write = [\"/tmp/x\"]"));
        assert!(pol.contains("memory_bytes = 1024"));
        assert_eq!(spec.prefetch.as_deref(), Some("org/model"));
    }

    #[test]
    fn rejects_missing_cmd() {
        assert!(parse("TAG x:1\nGPU\n").is_err());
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
