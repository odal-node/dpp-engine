//! A dossier file the CLI wrote is one the CLI can verify, online or offline.
//!
//! `odal passport evidence -o d.json` writes the record the node stored: the
//! dossier, wrapped in the `id`, `passportId`, `docHash`, `actor` and
//! `createdAt` that persisting it added. The node's verify route takes the
//! dossier alone and refuses the record's other fields, so `odal verify d.json`
//! exited 2 on a file this same CLI had just written.

mod helpers;
use helpers::{API_KEY, home_with_node, odal_env, recording_server};

use std::time::Duration;

const REPORT: &str =
    r#"{"trustAnchorNote":"test","checks":[{"name":"issuer_key","status":"pass"}]}"#;

const DOSSIER: &str = r#"{"version":1,"passportId":"0198f000-0000-7000-8000-000000000001","generatedAt":"2026-11-12T20:00:00Z"}"#;

fn the_stored_record() -> String {
    format!(
        r#"{{"id":"0198f000-0000-7000-8000-0000000000aa","passportId":"0198f000-0000-7000-8000-000000000001","actor":"admin","createdAt":"2026-11-12T20:00:01Z","docHash":"abc123","dossier":{DOSSIER}}}"#
    )
}

/// Verify a file holding `contents`, and return what the node was sent.
fn verify_file(contents: &str) -> (helpers::Run, helpers::Recorded) {
    let (origin, received) = recording_server("200 OK", REPORT);
    let home = home_with_node(&origin);
    std::fs::write(home.path().join("d.json"), contents).unwrap();
    let run = odal_env(
        home.path(),
        &["verify", "d.json"],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );
    let sent = received
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| panic!("the node was never asked: {}", run.output()));
    (run, sent)
}

#[test]
fn a_file_holding_the_stored_record_is_verified_as_the_dossier_it_holds() {
    let (run, sent) = verify_file(&the_stored_record());

    assert_eq!(run.code, 0, "{}", run.output());
    assert_eq!(sent.method, "POST");
    assert_eq!(sent.path, "/vault/api/v1/evidence/verify");
    let sent_body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
    let dossier: serde_json::Value = serde_json::from_str(DOSSIER).unwrap();
    assert_eq!(
        sent_body, dossier,
        "the node takes the dossier, not the record around it"
    );
}

/// `odal passport evidence -o d.json` puts a bare name in the exports directory, and
/// `odal verify d.json` has to look there. A file beside the operator comes first.
#[test]
fn a_bare_name_is_found_where_an_export_put_it() {
    let (origin, received) = recording_server("200 OK", REPORT);
    let home = home_with_node(&origin);
    let exports = home.path().join(".config/odal/exports");
    std::fs::create_dir_all(&exports).unwrap();
    std::fs::write(exports.join("d.json"), DOSSIER).unwrap();
    let key = [("ODAL_API_KEY", API_KEY.as_str())];

    let run = odal_env(home.path(), &["verify", "d.json"], &key);
    assert_eq!(run.code, 0, "{}", run.output());
    let sent = received.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(sent.body, DOSSIER.as_bytes());

    let run = odal_env(home.path(), &["verify", "./d.json"], &key);
    assert_eq!(run.code, 2, "a path means that path: {}", run.output());
}

/// An id asks for the dossier the node stored, whatever lies in the exports directory.
#[test]
fn an_id_is_not_answered_with_an_exported_file_of_that_name() {
    const ID: &str = "0198f000-0000-7000-8000-0000000000aa";
    let (origin, received) = recording_server("200 OK", REPORT);
    let home = home_with_node(&origin);
    let exports = home.path().join(".config/odal/exports");
    std::fs::create_dir_all(&exports).unwrap();
    std::fs::write(exports.join(ID), DOSSIER).unwrap();

    let key = [("ODAL_API_KEY", API_KEY.as_str())];
    let run = odal_env(home.path(), &["verify", ID], &key);
    assert_eq!(run.code, 0, "{}", run.output());
    let sent = received.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(sent.path, format!("/vault/api/v1/evidence/{ID}/verify"));
}

#[test]
fn a_file_holding_the_dossier_itself_goes_up_as_it_is() {
    let (run, sent) = verify_file(DOSSIER);

    assert_eq!(run.code, 0, "{}", run.output());
    assert_eq!(sent.body, DOSSIER.as_bytes());
}

/// A node from before `issuer_key` finds a dossier sound that anybody may have signed
/// again, because it takes the key from the dossier. Its report must not read as more.
#[test]
fn a_node_that_does_not_check_the_signer_does_not_make_a_dossier_verified() {
    let earlier =
        r#"{"trustAnchorNote":"test","checks":[{"name":"manifest_signature","status":"pass"}]}"#;
    let (origin, _received) = recording_server("200 OK", earlier);
    let home = home_with_node(&origin);
    std::fs::write(home.path().join("d.json"), DOSSIER).unwrap();

    let run = odal_env(
        home.path(),
        &["verify", "d.json"],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_eq!(run.code, 3, "{}", run.output());
    assert!(run.output().contains("[ ?? ] issuer_key"));
    assert!(!run.output().contains("VERIFIED"), "{}", run.output());
}

/// A file of the demo corpus, by its absolute path.
fn demo(file: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ops/demo/dossiers");
    dir.join(file).to_str().unwrap().to_owned()
}

#[test]
fn offline_verification_checks_a_dossier_without_a_node_or_profile() {
    let home = tempfile::tempdir().unwrap();
    let (dossier, issuer) = (demo("01-valid-simple.json"), demo("issuer-did.json"));

    let run = helpers::odal(
        home.path(),
        &["verify", "--offline", "--did-file", &issuer, &dossier],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    assert!(run.output().contains("VERIFIED — every check passed."));
}

/// A genuine dossier and one signed again by somebody else look the same from
/// the inside. Without the issuer's key neither is called verified, and with it
/// the second one is found.
#[test]
fn offline_verification_does_not_vouch_for_a_signer_it_cannot_check() {
    let home = tempfile::tempdir().unwrap();
    let forged = demo("12-signed-by-somebody-else.json");

    for dossier in [&demo("01-valid-simple.json"), &forged] {
        let run = helpers::odal(home.path(), &["verify", "--offline", dossier]);
        assert_eq!(run.code, 3, "{}", run.output());
        assert!(run.output().contains("SIGNER NOT CONFIRMED"));
        assert!(!run.output().contains("VERIFIED"), "{}", run.output());
    }

    let issuer = demo("issuer-did.json");
    let run = helpers::odal(
        home.path(),
        &["verify", "--offline", "--did-file", &issuer, &forged],
    );
    assert_eq!(run.code, 1, "{}", run.output());
    assert!(run.output().contains("[FAIL] issuer_key"));
}

/// An issuer that does not answer leaves the signer open. What was changed in the
/// dossier is found all the same.
#[test]
fn an_issuer_that_does_not_answer_hides_no_result() {
    let home = tempfile::tempdir().unwrap();
    // A port nobody listens on: bound for a moment, and free again.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/did.json", free.local_addr().unwrap());
    drop(free);

    let verify = |did_url: &str, file: &str| {
        let dossier = demo(file);
        helpers::odal(
            home.path(),
            &["verify", "--offline", "--did-url", did_url, &dossier],
        )
    };
    let intact = verify(&url, "01-valid-simple.json");
    assert_eq!(intact.code, 3, "{}", intact.output());
    assert!(intact.output().contains(&url), "{}", intact.output());

    let changed = verify(&url, "05-tampered-signature.json");
    assert_eq!(changed.code, 1, "{}", changed.output());

    // An address no key may come from is a wrong argument, not a silent issuer.
    let refused = verify("http://issuer.example/did.json", "01-valid-simple.json");
    assert_eq!(refused.code, 2, "{}", refused.output());
}

#[test]
fn offline_verification_unwraps_a_stored_evidence_record_without_a_node_or_profile() {
    let home = tempfile::tempdir().unwrap();
    let dossier: serde_json::Value =
        serde_json::from_slice(&std::fs::read(demo("01-valid-simple.json")).unwrap()).unwrap();
    let record = serde_json::json!({
        "id": "0198f000-0000-7000-8000-0000000000aa",
        "passportId": dossier["passportId"],
        "actor": "admin",
        "createdAt": "2026-11-12T20:00:01Z",
        "docHash": "abc123",
        "dossier": dossier,
    });
    let record_path = home.path().join("evidence.json");
    std::fs::write(&record_path, serde_json::to_vec(&record).unwrap()).unwrap();
    let record_path = record_path.to_str().unwrap();

    let issuer = demo("issuer-did.json");
    let run = helpers::odal(
        home.path(),
        &["verify", "--offline", "--did-file", &issuer, record_path],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    assert!(run.output().contains("VERIFIED — every check passed."));
}
