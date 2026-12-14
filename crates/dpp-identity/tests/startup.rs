use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn missing_required_configuration_fails_service_startup() {
    let working_directory = tempfile::tempdir().expect("temporary working directory");
    let mut child = Command::new(env!("CARGO_BIN_EXE_dpp-identity"))
        .current_dir(working_directory.path())
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start identity service binary");
    let deadline = Instant::now() + Duration::from_secs(5);

    loop {
        match child.try_wait().expect("check identity service process") {
            Some(status) => {
                let output = child.wait_with_output().expect("collect startup error");
                assert!(!status.success(), "missing configuration must fail startup");
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    stderr.contains("missing required env var: KEY_STORE_PATH"),
                    "startup should identify the missing required variable: {stderr}"
                );
                break;
            }
            None if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            None => {
                child
                    .kill()
                    .expect("stop identity service after startup timeout");
                let output = child.wait_with_output().expect("collect startup output");
                panic!(
                    "missing configuration should fail promptly, not start serving: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}
