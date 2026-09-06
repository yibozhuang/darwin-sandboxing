// SPDX-License-Identifier: MIT

//! End-to-end tests driving the built `keg` binary. Each test gets an isolated
//! `$KEG_ROOT` (store + containers + cache) and `$DSBX_ROOT`, so they're
//! parallel-safe. Tests that actually run a sandbox need the sibling `dsbx`
//! binary (present under `cargo test --workspace`); they no-op if it's absent.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const KEG: &str = env!("CARGO_BIN_EXE_keg");
static N: AtomicU32 = AtomicU32::new(0);

fn bindir() -> PathBuf {
    PathBuf::from(KEG).parent().unwrap().to_path_buf()
}
fn dsbx() -> PathBuf {
    bindir().join("dsbx")
}

fn root(tag: &str) -> PathBuf {
    let n = N.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("keg-it-{}-{}-{}", std::process::id(), tag, n));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn keg(root: &Path, args: &[&str]) -> Output {
    Command::new(KEG)
        .env("KEG_ROOT", root.join("store"))
        .env("DSBX_ROOT", root.join("dsbx"))
        .env("DSBX_BIN", dsbx())
        .args(args)
        .output()
        .expect("run keg")
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

/// Write a Dsbxfile under `root` and return its path.
fn dsbxfile(root: &Path, body: &str) -> PathBuf {
    let p = root.join("Dsbxfile");
    std::fs::write(&p, body).unwrap();
    p
}

/// `keg build -f <file> -t <tag>` (a Dsbxfile carries no name; the tag is CLI-side).
fn build(root: &Path, file: &Path, tag: &str) -> Output {
    keg(root, &["build", "-f", file.to_str().unwrap(), "-t", tag])
}

const ECHO: &str = "CMD [\"/bin/echo\",\"hello-keg\"]\n";

#[test]
fn build_images_inspect_rmi() {
    let r = root("img");
    let f = dsbxfile(&r, ECHO);
    let b = build(&r, &f, "demo:1");
    assert!(
        b.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&b.stderr)
    );
    assert!(out(&b).contains("demo:1"));

    let imgs = keg(&r, &["images"]);
    assert!(out(&imgs).contains("demo:1"));

    let insp = keg(&r, &["inspect", "demo:1"]);
    let t = out(&insp);
    assert!(t.contains("command = \"/bin/echo\""), "inspect: {t}");
    assert!(t.contains("private_tmp = true"));

    assert!(keg(&r, &["rmi", "demo:1"]).status.success());
    assert!(out(&keg(&r, &["images"])).contains("no images"));
}

#[test]
fn tag_save_load_roundtrip() {
    let r = root("save");
    let f = dsbxfile(&r, ECHO);
    build(&r, &f, "demo:1");

    assert!(keg(&r, &["tag", "demo:1", "demo:copy"]).status.success());
    assert!(out(&keg(&r, &["images"])).contains("demo:copy"));

    let tar = r.join("demo.tgz");
    assert!(keg(&r, &["save", "demo:1", "-o", tar.to_str().unwrap()])
        .status
        .success());
    assert!(tar.exists());

    keg(&r, &["rmi", "demo:1"]);
    keg(&r, &["rmi", "demo:copy"]);
    let load = keg(&r, &["load", tar.to_str().unwrap()]);
    assert!(
        load.status.success(),
        "load failed: {}",
        String::from_utf8_lossy(&load.stderr)
    );
    assert!(out(&keg(&r, &["images"])).contains("demo:1"));
}

#[test]
fn build_cache_hits() {
    let r = root("cache");
    let f = dsbxfile(&r, "RUN echo x > m.txt\nCMD [\"/bin/echo\",\"hi\"]\n");
    let first = keg(
        &r,
        &["build", "-f", f.to_str().unwrap(), "--no-sandbox-build"],
    );
    assert!(first.status.success());
    let second = keg(
        &r,
        &["build", "-f", f.to_str().unwrap(), "--no-sandbox-build"],
    );
    assert!(
        out(&second).contains("(cached)"),
        "second build should hit cache: {}",
        out(&second)
    );
}

#[test]
fn rmi_unknown_image_errors() {
    let r = root("err");
    assert!(!keg(&r, &["rmi", "nope:1"]).status.success());
}

#[test]
fn init_writes_dsbxfile() {
    let r = root("init");
    let f = r.join("Dsbxfile");
    let o = keg(&r, &["init", f.to_str().unwrap()]);
    assert!(o.status.success());
    assert!(std::fs::read_to_string(&f).unwrap().contains("CMD"));
    // init refuses to overwrite
    assert!(!keg(&r, &["init", f.to_str().unwrap()]).status.success());
}

#[test]
fn build_output_layout_and_unpack() {
    let r = root("unpack");
    let f = dsbxfile(&r, ECHO);
    let layout = r.join("layout");
    let b = keg(
        &r,
        &[
            "build",
            "-f",
            f.to_str().unwrap(),
            "-o",
            layout.to_str().unwrap(),
        ],
    );
    assert!(b.status.success());
    assert!(layout.join("oci-layout").exists());
    let bundle = r.join("bundle");
    let u = keg(
        &r,
        &[
            "unpack",
            layout.to_str().unwrap(),
            "-o",
            bundle.to_str().unwrap(),
        ],
    );
    assert!(u.status.success());
    assert!(bundle.join("config.json").exists());
}

#[test]
fn prune_and_ps_empty() {
    let r = root("prune");
    assert!(out(&keg(&r, &["ps"])).contains("no containers"));
    let f = dsbxfile(&r, ECHO);
    build(&r, &f, "demo:1");
    keg(&r, &["rmi", "demo:1"]);
    assert!(keg(&r, &["prune"]).status.success());
}

#[test]
fn login_stores_creds() {
    let r = root("login");
    let o = Command::new(KEG)
        .env("KEG_ROOT", r.join("store"))
        .args(["login", "--user", "alice"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.take().unwrap().write_all(b"sekret-token\n")?;
            c.wait_with_output()
        })
        .unwrap();
    assert!(o.status.success());
    let auth = r.join("auth.json");
    assert!(auth.exists());
    assert!(std::fs::read_to_string(&auth).unwrap().contains("alice"));
}

#[test]
fn from_base_shares_layer() {
    let r = root("from");
    // base image with some content
    std::fs::create_dir_all(r.join("envsrc")).unwrap();
    std::fs::write(r.join("envsrc/lib.txt"), "BASE").unwrap();
    let base = dsbxfile(&r, "COPY ./envsrc env\nCMD [\"/bin/echo\",\"b\"]\n");
    assert!(build(&r, &base, "base:1").status.success());
    // child FROM base
    let child = r.join("Dsbxfile.child");
    std::fs::write(&child, "FROM base:1\nCMD [\"/bin/echo\",\"c\"]\n").unwrap();
    let cb = build(&r, &child, "child:1");
    assert!(
        cb.status.success(),
        "child build: {}",
        String::from_utf8_lossy(&cb.stderr)
    );
    assert!(out(&keg(&r, &["images"])).contains("child:1"));
    // child run reconstructs the base env layer under ${BUNDLE}
    if dsbx().exists() {
        let run = keg(&r, &["run", "child:1"]);
        assert!(out(&run).contains('c'));
    }
}

#[test]
fn build_arg_label_and_config() {
    let r = root("args");
    let f = dsbxfile(
        &r,
        "ARG MSG=default\nLABEL maintainer=alice\nCMD [\"/bin/echo\",\"${MSG}\"]\n",
    );
    let b = keg(
        &r,
        &[
            "build",
            "-f",
            f.to_str().unwrap(),
            "-t",
            "a:1",
            "--build-arg",
            "MSG=hi",
        ],
    );
    assert!(
        b.status.success(),
        "build: {}",
        String::from_utf8_lossy(&b.stderr)
    );
    assert!(out(&keg(&r, &["inspect", "a:1"])).contains("maintainer = alice"));
    assert!(keg(&r, &["config", "--registry", "ghcr.io/me"])
        .status
        .success());
    assert!(out(&keg(&r, &["config"])).contains("ghcr.io/me"));
    if dsbx().exists() {
        assert!(out(&keg(&r, &["run", "a:1"])).contains("hi"));
    }
}

#[test]
fn compose_up_ps_logs_down() {
    if !dsbx().exists() {
        return;
    }
    let r = root("compose");
    // one service builds a Dsbxfile, one runs a pre-built image
    let one = dsbxfile(
        &r,
        "CMD [\"/bin/sh\",\"-c\",\"echo one-up; sleep 30\"]\nEXEC\n",
    );
    let _ = std::fs::rename(&one, r.join("Dsbxfile.one"));
    let two = r.join("Dsbxfile.two");
    std::fs::write(
        &two,
        "CMD [\"/bin/sh\",\"-c\",\"echo two-up; sleep 30\"]\nEXEC\n",
    )
    .unwrap();
    build(&r, &two, "prebuilt:1");

    let compose = r.join("keg-compose.yml");
    std::fs::write(
        &compose,
        "name: demo\nservices:\n  one:\n    build: ./Dsbxfile.one\n  two:\n    image: prebuilt:1\n",
    )
    .unwrap();
    let cf = compose.to_str().unwrap();

    let up = keg(&r, &["compose", "-f", cf, "up"]);
    assert!(
        up.status.success(),
        "up: {}",
        String::from_utf8_lossy(&up.stderr)
    );
    assert!(out(&up).contains("demo-one") && out(&up).contains("demo-two"));
    std::thread::sleep(std::time::Duration::from_millis(800));

    assert!(out(&keg(&r, &["compose", "-f", cf, "ps"])).contains("running"));
    assert!(out(&keg(&r, &["compose", "-f", cf, "logs", "one"])).contains("one-up"));

    assert!(keg(&r, &["compose", "-f", cf, "down"]).status.success());
    let ps = out(&keg(&r, &["compose", "-f", cf, "ps"]));
    assert!(!ps.contains("running"), "all services should be down: {ps}");
}

#[test]
fn compose_config_and_build() {
    // config + build need no sandbox, so this runs without dsbx.
    let r = root("ccfg");
    std::fs::write(r.join("Dsbxfile.a"), "CMD [\"/bin/echo\",\"a\"]\n").unwrap();
    let compose = r.join("keg-compose.yml");
    std::fs::write(
        &compose,
        "name: cc\nservices:\n  a:\n    build: ./Dsbxfile.a\n    expose: 9000\n  b:\n    image: someimg:1\n    depends_on: [a]\n  c:\n    build: ./Dsbxfile.a\n    image: named:2\n",
    )
    .unwrap();
    let cf = compose.to_str().unwrap();

    let cfg = out(&keg(&r, &["compose", "-f", cf, "config"]));
    assert!(cfg.contains("project: cc"), "config: {cfg}");
    assert!(
        cfg.contains("expose 9000"),
        "config shows exposed port: {cfg}"
    );
    assert!(
        cfg.find("\n  a ").unwrap() < cfg.find("\n  b ").unwrap(),
        "a before b in start order: {cfg}"
    );

    let b = keg(&r, &["compose", "-f", cf, "build"]);
    assert!(
        b.status.success(),
        "build: {}",
        String::from_utf8_lossy(&b.stderr)
    );
    // built services are tagged <project>-<service>:latest — unless `image:`
    // names the build (docker semantics)
    assert!(out(&b).contains("cc-a:latest"));
    assert!(out(&b).contains("named:2"));
    let imgs = out(&keg(&r, &["images"]));
    assert!(imgs.contains("cc-a:latest") && imgs.contains("named:2"));
}

#[test]
fn compose_depends_on_and_discovery() {
    if !dsbx().exists() {
        return;
    }
    let r = root("disco");
    // api listens on 127.0.0.1:8099; web (depends_on api) gets API_HOST/API_PORT
    // injected and connects over the shared host loopback.
    std::fs::write(
        r.join("Dsbxfile.api"),
        "CMD [\"/usr/bin/nc\",\"-l\",\"127.0.0.1\",\"8099\"]\nNETWORK\n",
    )
    .unwrap();
    std::fs::write(
        r.join("Dsbxfile.web"),
        "CMD [\"/bin/sh\",\"-c\",\"for i in 1 2 3; do echo REACHED-API | /usr/bin/nc -w2 ${API_HOST} ${API_PORT} && break; sleep 1; done\"]\nNETWORK\nEXEC\n",
    )
    .unwrap();
    let compose = r.join("keg-compose.yml");
    std::fs::write(
        &compose,
        "name: disco\nservices:\n\
         \x20 api:\n    build: ./Dsbxfile.api\n    network: true\n    expose: 8099\n\
         \x20 web:\n    build: ./Dsbxfile.web\n    depends_on: [api]\n    network: true\n",
    )
    .unwrap();
    let cf = compose.to_str().unwrap();

    let up = keg(&r, &["compose", "-f", cf, "up"]);
    assert!(
        up.status.success(),
        "up: {}",
        String::from_utf8_lossy(&up.stderr)
    );
    // api is listed before web in the output (dependency order)
    let o = out(&up);
    assert!(
        o.find("disco-api").unwrap() < o.find("disco-web").unwrap(),
        "api should start before web: {o}"
    );
    std::thread::sleep(std::time::Duration::from_secs(3));
    // the api sandbox received the message from the web sandbox over loopback
    assert!(
        out(&keg(&r, &["compose", "-f", cf, "logs", "api"])).contains("REACHED-API"),
        "web should have reached api via injected discovery env"
    );
    keg(&r, &["compose", "-f", cf, "down"]);
}

#[test]
fn version_and_df() {
    let r = root("ver");
    assert!(out(&keg(&r, &["version"])).contains("keg "));
    let f = dsbxfile(&r, ECHO);
    build(&r, &f, "demo:1");
    let df = out(&keg(&r, &["df"]));
    assert!(
        df.contains("images:") && df.contains("store size:"),
        "df: {df}"
    );
}

#[test]
fn cp_and_ps_filter() {
    if !dsbx().exists() {
        return;
    }
    let r = root("cp");
    let f = dsbxfile(&r, "CMD [\"/bin/sleep\",\"60\"]\n");
    build(&r, &f, "s:1");
    assert!(keg(&r, &["run", "-d", "--name", "k1", "s:1"])
        .status
        .success());

    let src = r.join("in.txt");
    std::fs::write(&src, "payload").unwrap();
    assert!(keg(&r, &["cp", src.to_str().unwrap(), "k1:/data/in.txt"])
        .status
        .success());
    let back = r.join("out.txt");
    assert!(keg(&r, &["cp", "k1:/data/in.txt", back.to_str().unwrap()])
        .status
        .success());
    assert_eq!(std::fs::read_to_string(&back).unwrap(), "payload");

    // ps default shows running; -a shows all
    assert!(out(&keg(&r, &["ps"])).contains("k1"));
    keg(&r, &["stop", "k1"]);
    keg(&r, &["rm", "k1", "-f"]);
}

#[test]
fn container_logs_stats_restart() {
    if !dsbx().exists() {
        return;
    }
    let r = root("ops");
    let f = dsbxfile(
        &r,
        "CMD [\"/bin/sh\",\"-c\",\"echo started; sleep 60\"]\nEXEC\n",
    );
    build(&r, &f, "s:1");
    assert!(keg(&r, &["run", "-d", "--name", "o1", "s:1"])
        .status
        .success());
    std::thread::sleep(std::time::Duration::from_millis(800));
    assert!(out(&keg(&r, &["logs", "o1"])).contains("started"));
    assert!(keg(&r, &["stats", "o1"]).status.success());

    // A restart must leave the container actually RUNNING, not merely exit 0. `restart`
    // deletes the dsbx sandbox and re-runs under the same id, and the departing supervisor
    // used to stamp its own exit onto the successor's record — so `keg ps` reported the new
    // container dead while its process ran on unmanaged, and `keg rm` (which only kills what
    // it believes is alive) leaked it. Asserting the status is what catches that.
    assert!(keg(&r, &["restart", "o1"]).status.success());
    std::thread::sleep(std::time::Duration::from_millis(1200));
    let ps = out(&keg(&r, &["ps"]));
    assert!(
        ps.contains("o1") && ps.contains("running"),
        "the restarted container should be running: {ps}"
    );
    // And it is still joinable — the successor's control socket survived too.
    assert!(out(&keg(&r, &["exec", "o1", "/bin/echo", "joined"])).contains("joined"));

    assert!(keg(&r, &["kill", "o1", "KILL"]).status.success());
    assert!(keg(&r, &["rm", "o1", "-f"]).status.success());
}

#[test]
fn run_foreground() {
    if !dsbx().exists() {
        return;
    }
    let r = root("run");
    let f = dsbxfile(&r, ECHO);
    build(&r, &f, "demo:1");
    let o = keg(&r, &["run", "demo:1"]);
    assert!(
        out(&o).contains("hello-keg"),
        "run output: {} / {}",
        out(&o),
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn run_command_override_and_env() {
    if !dsbx().exists() {
        return;
    }
    let r = root("ovr");
    let f = dsbxfile(&r, "CMD [\"/bin/sleep\",\"60\"]\n");
    build(&r, &f, "s:1");
    // command override: run echo instead of sleep
    let o = keg(&r, &["run", "s:1", "/bin/echo", "overridden"]);
    assert!(out(&o).contains("overridden"));
    // env override visible to the process
    let e = keg(&r, &["run", "-e", "FOO=bar", "s:1", "/usr/bin/env"]);
    assert!(out(&e).contains("FOO=bar"));
}

#[test]
fn container_lifecycle() {
    if !dsbx().exists() {
        return;
    }
    let r = root("life");
    let f = dsbxfile(&r, "CMD [\"/bin/sleep\",\"60\"]\n");
    build(&r, &f, "s:1");

    let run = keg(&r, &["run", "-d", "--name", "c1", "s:1"]);
    assert!(
        run.status.success(),
        "run -d: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    let ps = keg(&r, &["ps"]);
    assert!(out(&ps).contains("c1"), "ps: {}", out(&ps));
    assert!(out(&ps).contains("running"));

    let ex = keg(&r, &["exec", "c1", "/bin/echo", "from-exec"]);
    assert!(out(&ex).contains("from-exec"));

    assert!(keg(&r, &["stop", "c1"]).status.success());
    assert!(keg(&r, &["rm", "c1", "-f"]).status.success());
    assert!(out(&keg(&r, &["ps"])).contains("no containers"));
}
