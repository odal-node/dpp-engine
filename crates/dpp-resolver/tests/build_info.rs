//! The resolver's metrics listener says which build is running.
//!
//! Runs the real binary, because what is under test is `main`: that it installs a
//! recorder, records the build on it and serves it. No Docker: the resolver starts
//! without its vault and treats an unreachable Redis as an empty cache.

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Killed when the test ends, so a failure leaves no process behind.
struct Resolver(Child);

impl Drop for Resolver {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Two ports that were free at the same moment. Both are held until both are chosen,
/// so that one is not handed out twice.
fn free_ports() -> (u16, u16) {
    let bind = || TcpListener::bind("127.0.0.1:0").expect("a free port");
    let port = |held: &TcpListener| held.local_addr().expect("its address").port();
    let (one, other) = (bind(), bind());
    (port(&one), port(&other))
}

#[tokio::test]
async fn the_resolver_serves_build_info_on_its_metrics_listener() {
    let (metrics_port, api_port) = free_ports();
    let metrics = format!("127.0.0.1:{metrics_port}");

    // Empty, so that no `.env` above it is read.
    let dir = tempfile::tempdir().expect("an empty directory");
    let _resolver = Resolver(
        Command::new(env!("CARGO_BIN_EXE_dpp-resolver"))
            .current_dir(dir.path())
            .env_clear()
            .env("PORT", api_port.to_string())
            .env("REDIS_URL", "redis://127.0.0.1:1")
            .env("RESOLVER_BASE_URL", "http://127.0.0.1:1")
            .env("VAULT_BASE_URL", "http://127.0.0.1:1")
            .env("METRICS_ADDR", &metrics)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dpp-resolver"),
    );

    let url = format!("http://{metrics}/metrics");
    let deadline = Instant::now() + Duration::from_secs(10);
    let served = loop {
        match reqwest::get(&url).await {
            Ok(answer) => break answer.text().await.expect("the metrics"),
            Err(e) => assert!(Instant::now() < deadline, "no metrics listener: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    let git_sha = option_env!("GIT_SHA")
        .filter(|sha| !sha.is_empty())
        .unwrap_or("unknown");
    let line = format!(
        r#"build_info{{version="{}",git_sha="{git_sha}"}} 1"#,
        env!("CARGO_PKG_VERSION")
    );
    assert!(
        served.lines().any(|found| found == line),
        "no line `{line}` in:\n{served}"
    );
}
