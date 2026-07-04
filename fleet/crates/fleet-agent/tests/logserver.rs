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
    let port = fleet_agent::serve_logs(dir.clone(), "node-a".into(), count)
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
