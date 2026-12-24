//! What `odal personal-data add` says when the node's answer is lost halfway.
//!
//! It makes two writes: the record that holds the data, then the draft's statement that
//! names it. Erasing a record cannot be undone, so nobody may be told to erase one that
//! the draft names.

mod helpers;
use helpers::{Run, answering_server, home_with_node, odal_env};

const ID: &str = "0198f000-0000-7000-8000-000000000001";
const RECORD: &str = "0198f000-0000-7000-8000-0000000000bb";

/// Add data for a draft, on a node that answers each `METHOD` with what `answer` has.
fn add(mut answer: impl FnMut(&str) -> Option<String> + Send + 'static) -> Run {
    let (origin, _received) =
        answering_server(move |request| Some(("200 OK", answer(&request.method)?)));
    let home = home_with_node(&origin);
    std::fs::write(home.path().join("content.json"), r#""a name""#).unwrap();
    let field = ["--field", "repairHistoryUrl", "--basis", "consent"];
    let add = ["personal-data", "add", ID, "--file", "content.json"];
    odal_env(
        home.path(),
        &[&add[..], &field].concat(),
        &[("ODAL_API_KEY", "odal_sk_test")],
    )
}

fn held() -> Option<String> {
    Some(format!(r#"{{"record":"{RECORD}"}}"#))
}

fn draft(names_it: bool) -> Option<String> {
    let statement = format!(r#"{{"repairHistoryUrl":{{"held":"outside","record":"{RECORD}"}}}}"#);
    let statements = if names_it { statement.as_str() } else { "{}" };
    Some(format!(
        r#"{{"id":"{ID}","status":"draft","personalData":{statements}}}"#
    ))
}

#[test]
fn a_lost_answer_is_no_failure_when_the_draft_names_the_record() {
    let mut changed = false;
    let run = add(move |method| match method {
        "POST" => held(),
        "PUT" => {
            changed = true;
            None
        }
        _ => draft(changed),
    });
    assert_eq!(run.code, 0, "{}", run.output());
    assert!(run.output().contains(RECORD), "{}", run.output());
}

#[test]
fn a_record_the_draft_does_not_name_is_to_be_erased() {
    let run = add(|method| match method {
        "POST" => held(),
        "PUT" => None,
        _ => draft(false),
    });
    assert_ne!(run.code, 0, "{}", run.output());
    let advice = format!("Erase the record with `odal personal-data erase {RECORD}`");
    assert!(run.output().contains(&advice), "{}", run.output());
}

#[test]
fn nobody_is_told_to_erase_while_the_draft_cannot_be_read() {
    let mut changed = false;
    let run = add(move |method| match method {
        "POST" => held(),
        "PUT" => {
            changed = true;
            None
        }
        _ if changed => None,
        _ => draft(false),
    });
    assert_ne!(run.code, 0, "{}", run.output());
    let said = run.output();
    assert!(said.contains("did not say whether"), "{said}");
    assert!(!said.contains("personal-data erase"), "{said}");
}

#[test]
fn a_record_whose_answer_was_lost_is_to_be_looked_for() {
    let run = add(|_| None);
    assert_ne!(run.code, 0, "{}", run.output());
    let advice = format!("odal personal-data list {ID}");
    assert!(run.output().contains(&advice), "{}", run.output());
}
