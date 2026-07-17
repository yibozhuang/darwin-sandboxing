//! Integration test for the per-node log server: start it, then fetch a sandbox's log
//! and the node metrics over HTTP. Covers fleet-agent/src/logserver.rs.

use std::sync::atomic::AtomicU64;
use std::sync::Arc;

async fn get(url: String) -> Result<String, ()> {
    tokio::task::spawn_blocking(move || {
        ureq::get(&url)
            .call()
            .ok()
            .and_then(|r| r.into_string().ok())
            .ok_or(())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn serves_sandbox_logs_and_node_metrics() {
    let dir = std::env::temp_dir().join(format!("fleet-logsrv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("web-0")).unwrap();
    std::fs::write(dir.join("web-0").join("stdout.log"), "hello from web-0\n").unwrap();

    let count = Arc::new(AtomicU64::new(3));
    let port = fleet_agent::serve_logs(dir.clone(), "node-a".into(), count, None)
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{port}");

    // healthz
    assert_eq!(get(format!("{base}/healthz")).await.unwrap(), "ok");

    // the sandbox's stdout
    let log = get(format!("{base}/logs/web-0")).await.unwrap();
    assert!(
        log.contains("hello from web-0"),
        "served the sandbox log: {log:?}"
    );

    // node metrics carry the reported sandbox count
    let m = get(format!("{base}/metrics")).await.unwrap();
    assert!(
        m.contains("fleet_node_sandboxes"),
        "node metrics present: {m}"
    );
    assert!(m.contains('3'), "reports the count");

    let _ = std::fs::remove_dir_all(&dir);
}

/// The node endpoint is reachable on the network and `/exec` runs arbitrary commands
/// inside a sandbox — so with a cluster token set, it must refuse anyone who can't present
/// it. Without this, any host on the LAN could exec into any workload.
#[tokio::test]
async fn requires_the_cluster_token_for_logs_and_exec() {
    let dir = std::env::temp_dir().join(format!("fleet-logsrv-auth-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("web-0")).unwrap();
    std::fs::write(dir.join("web-0").join("stdout.log"), "secret output\n").unwrap();

    let count = Arc::new(AtomicU64::new(1));
    let port = fleet_agent::serve_logs(
        dir.clone(),
        "node-a".into(),
        count,
        Some("flt_node_abc_supersecret".into()),
    )
    .await
    .unwrap();
    let base = format!("http://127.0.0.1:{port}");

    let status = |url: String, tok: Option<&'static str>| {
        tokio::task::spawn_blocking(move || {
            let r = ureq::get(&url);
            let r = match tok {
                Some(t) => r.set("Authorization", &format!("Bearer {t}")),
                None => r,
            };
            match r.call() {
                Ok(r) => r.status(),
                Err(ureq::Error::Status(c, _)) => c,
                Err(e) => panic!("transport: {e}"),
            }
        })
    };

    // No token, or a wrong one -> refused. (This is the LAN attacker.)
    assert_eq!(
        status(format!("{base}/logs/web-0"), None).await.unwrap(),
        401
    );
    assert_eq!(
        status(format!("{base}/logs/web-0"), Some("wrong"))
            .await
            .unwrap(),
        401
    );
    // The exec route is the dangerous one — it must be closed too.
    let exec_code = tokio::task::spawn_blocking({
        let base = base.clone();
        move || match ureq::post(&format!("{base}/exec/web-0")).send_json(vec!["id"]) {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(c, _)) => c,
            Err(e) => panic!("transport: {e}"),
        }
    })
    .await
    .unwrap();
    assert_eq!(exec_code, 401, "unauthenticated exec must be refused");

    // The control plane, presenting the cluster token, gets through.
    assert_eq!(
        status(
            format!("{base}/logs/web-0"),
            Some("flt_node_abc_supersecret")
        )
        .await
        .unwrap(),
        200
    );
    // Health/metrics stay open for scrapers (no payloads).
    assert_eq!(status(format!("{base}/healthz"), None).await.unwrap(), 200);
    assert_eq!(status(format!("{base}/metrics"), None).await.unwrap(), 200);

    let _ = std::fs::remove_dir_all(&dir);
}
