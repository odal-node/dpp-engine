//! The resolver, asked to stop, answers the request it has and then ends by itself.
//!
//! Runs the real binary, because what is under test is what a service manager
//! sees: whether SIGTERM ends the process, with which exit code, and what happens
//! to a visitor who was being answered. No Docker: the vault is a socket this test
//! holds open, and the resolver treats an unreachable Redis as an empty cache.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Killed when the test ends early, so a failure leaves no process behind.
struct Resolver(Child);

impl Drop for Resolver {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Poll `probe` until it answers, or fail naming `what` after ten seconds.
fn wait_for<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(answer) = probe() {
            return answer;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Send a GET and return the open connection, without waiting for the answer.
fn get(port: u16, path: &str) -> TcpStream {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).expect("connect to the resolver");
    write!(
        conn,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/ld+json\r\n\r\n"
    )
    .expect("send the request");
    conn.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set a read timeout");
    conn
}

#[test]
fn a_request_in_progress_is_answered_before_the_process_ends() {
    let vault = TcpListener::bind("127.0.0.1:0").expect("bind the vault");
    let vault_url = format!("http://{}", vault.local_addr().expect("vault address"));
    let port = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("a free port")
        .port();

    // Empty, so that no `.env` above it is read.
    let dir = tempfile::tempdir().expect("an empty directory");
    let mut resolver = Resolver(
        Command::new(env!("CARGO_BIN_EXE_dpp-resolver"))
            .current_dir(dir.path())
            .env_clear()
            .env("PORT", port.to_string())
            .env("REDIS_URL", "redis://127.0.0.1:1")
            .env("RESOLVER_BASE_URL", "http://127.0.0.1:1")
            .env("VAULT_BASE_URL", vault_url)
            .env("METRICS_ADDR", "")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dpp-resolver"),
    );
    wait_for("the resolver to listen", || {
        TcpStream::connect(("127.0.0.1", port)).ok()
    });

    // A visitor asks for a passport, and the vault has the question but has not
    // answered it.
    let mut visitor = get(port, "/dpp/0197a1b2-0000-7000-8000-000000000001");
    let (mut asked, _) = vault.accept().expect("the resolver asks the vault");
    let mut question = [0u8; 1024];
    assert!(asked.read(&mut question).expect("read the question") > 0);

    let signalled = Command::new("kill")
        .args(["-TERM", &resolver.0.id().to_string()])
        .status()
        .expect("run kill");
    assert!(signalled.success());

    // It takes no new visitor, and it is still there for the one it has.
    wait_for("the resolver to stop listening", || {
        TcpStream::connect(("127.0.0.1", port))
            .is_err()
            .then_some(())
    });
    assert_eq!(resolver.0.try_wait().expect("poll"), None, "it left early");

    write!(
        asked,
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .expect("answer the question");
    drop(asked);

    let mut answer = String::new();
    visitor
        .read_to_string(&mut answer)
        .expect("the visitor's answer arrives whole");
    assert!(
        answer.starts_with("HTTP/1.1 404 "),
        "the visitor gets the vault's answer, got: {answer:?}"
    );

    let status: ExitStatus = wait_for("the resolver to end", || {
        resolver.0.try_wait().expect("poll")
    });
    assert_eq!(status.code(), Some(0), "ended by itself, not by the signal");
}
