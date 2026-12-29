//! A real service binary, for the suites that read what it logs. Each includes this
//! file by path, so that the five of them read a log the same way.
//!
//! It is started from an empty directory, so that no `.env` is read, with only the
//! variables the test names. Every line it writes, on either stream, has to be JSON.

// Each suite uses its own part of this.
#![allow(dead_code)]

use std::fs::{self, File};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const LIMIT: Duration = Duration::from_secs(30);

/// Killed when the test ends, so a failure leaves no process behind.
pub struct Program {
    child: Child,
    dir: tempfile::TempDir,
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Program {
    pub fn start(binary: &str, arguments: &[&str], env: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().expect("an empty directory");
        let out = File::create(dir.path().join("stdout")).expect("a file for stdout");
        let err = File::create(dir.path().join("stderr")).expect("a file for stderr");
        let child = Command::new(binary)
            .args(arguments)
            .current_dir(dir.path())
            .env_clear()
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn()
            .expect("spawn the binary");
        Self { child, dir }
    }

    fn written(&self) -> String {
        ["stdout", "stderr"]
            .map(|stream| fs::read_to_string(self.dir.path().join(stream)).expect("its output"))
            .concat()
    }

    /// Wait for the program to end by itself.
    pub fn ended(mut self) -> (ExitStatus, Vec<Value>) {
        let deadline = Instant::now() + LIMIT;
        loop {
            if let Some(status) = self.child.try_wait().expect("poll the program") {
                return (status, json_lines(&self.written()));
            }
            assert!(
                Instant::now() < deadline,
                "still running:\n{}",
                self.written()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Wait until it has said `message`, then stop it.
    pub fn stopped_after(mut self, message: &str) -> Vec<Value> {
        let deadline = Instant::now() + LIMIT;
        while !self.written().contains(message) {
            let ended = self.child.try_wait().expect("poll the program");
            assert!(
                ended.is_none() && Instant::now() < deadline,
                "never said {message:?} ({ended:?}):\n{}",
                self.written()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        self.child.kill().expect("stop the program");
        self.child.wait().expect("reap the program");
        json_lines(&self.written())
    }
}

pub fn json_lines(written: &str) -> Vec<Value> {
    written
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("not JSON: {line:?}")))
        .collect()
}

/// That the program failed, and said why on one error line and nothing else.
pub fn assert_refused((status, lines): (ExitStatus, Vec<Value>), reason: &str) {
    assert!(!status.success(), "it did not fail: {lines:?}");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["level"], "ERROR", "{lines:?}");
    let message = lines[0]["fields"]["message"].as_str().unwrap_or_default();
    assert!(message.contains(reason), "no {reason:?} in: {message}");
}
