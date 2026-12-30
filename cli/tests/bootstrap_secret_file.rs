//! `odal bootstrap` on an install whose admin password is in a file: `odal` reads
//! it on the host, where Compose mounts `SECRETS_DIR` from.

mod helpers;
use helpers::{Recorded, home_with_node, new_api_key, odal_env, recording_server};

use base64::Engine as _;

#[test]
fn bootstrap_reads_the_admin_password_through_its_file_setting() {
    let body = serde_json::json!({
        "bootstrapped": false,
        "operatorComplete": true,
        "id": "0198f000-0000-7000-8000-0000000000cc",
        "secret": new_api_key(),
    })
    .to_string();
    let (origin, received) = recording_server("201 Created", body);
    let home = home_with_node(&origin);
    let secrets = tempfile::tempdir().expect("the secrets folder");
    let password = uuid::Uuid::new_v4().to_string();
    std::fs::write(
        secrets.path().join("admin_password"),
        format!("{password}\n"),
    )
    .expect("write the secret file");

    let run = odal_env(
        home.path(),
        &["bootstrap"],
        &[
            ("ADMIN_USERNAME", "admin"),
            // Blank, so that a developer's own export does not answer instead.
            ("ADMIN_PASSWORD", ""),
            ("ADMIN_PASSWORD_FILE", "/run/secrets/admin_password"),
            ("SECRETS_DIR", secrets.path().to_str().expect("UTF-8")),
        ],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    let sent: Vec<Recorded> = received.try_iter().collect();
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("admin:{password}"))
    );
    assert!(
        sent.iter()
            .any(|r| r.authorization.as_deref() == Some(expected.as_str())),
        "the file's password was never presented: {} requests",
        sent.len()
    );
}
