#![no_main]
//! Fuzz the audit trail's hash chain: `PassportAuditEntry::chain_hash` and `verify_audit_chain`.
//!
//! A chain is linked the way the storage layer links it, then changed in one place. Property:
//! the untouched chain verifies, after a trip through JSON as well, which is how a dossier
//! carries it. The changed one breaks at the first entry that differs, whatever was changed.
//! Two things are left out on purpose, as the code says: the request id is not part of the
//! hash, and entries missing from the end are not seen without a signed checkpoint.

use arbitrary::Arbitrary;
use chrono::DateTime;
use dpp_common::extract::MAX_JSON_DEPTH;
use dpp_types::{GENESIS_PREV_HASH, PassportAuditEntry, verify_audit_chain};
use libfuzzer_sys::{Corpus, fuzz_target};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Arbitrary, Debug)]
struct Input {
    entries: Vec<Entry>,
    at: u8,
    change: Change,
}

#[derive(Arbitrary, Debug)]
struct Entry {
    id: [u8; 16],
    passport: String,
    actor: String,
    action: String,
    previous: Option<String>,
    new: Option<String>,
    metadata: Option<Json>,
    seconds: i32,
    /// The database keeps microseconds, and the storage layer cuts to them before it hashes.
    micros: u32,
    request: Option<String>,
}

/// Metadata is JSON a caller chose.
#[derive(Arbitrary, Debug)]
enum Json {
    Null,
    Bool(bool),
    Integer(i64),
    Number(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

#[derive(Arbitrary, Debug)]
enum Change {
    Id([u8; 16]),
    Passport(String),
    Actor(String),
    Action(String),
    Previous(Option<String>),
    New(Option<String>),
    Metadata(Option<Json>),
    Time(i32, u32),
    Request(Option<String>),
    PrevHash(Option<String>),
    EntryHash(Option<String>),
    /// Gives an entry the hash its new content would have, as someone editing one row could.
    Rehashed(String),
    Remove,
    Repeat,
    Swap(u8),
}

fn json(value: Json) -> Value {
    match value {
        Json::Null => Value::Null,
        Json::Bool(b) => b.into(),
        Json::Integer(i) => i.into(),
        Json::Number(n) => n.into(),
        Json::Text(text) => text.into(),
        Json::List(items) => items.into_iter().map(json).collect(),
        Json::Object(members) => members.into_iter().map(|(k, v)| (k, json(v))).collect(),
    }
}

/// How many arrays and objects of a value stand inside each other.
fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(members) => 1 + members.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// A value with every number read as a double, which is what the hash sees: `1` is `1.0`.
fn as_hashed(value: &Value) -> Value {
    match value {
        Value::Number(n) => n.as_f64().into(),
        Value::Array(items) => items.iter().map(as_hashed).collect(),
        Value::Object(members) => members
            .iter()
            .map(|(k, v)| (k.clone(), as_hashed(v)))
            .collect(),
        other => other.clone(),
    }
}

/// All of an entry that the chain vouches for.
fn vouched(entry: &PassportAuditEntry) -> Value {
    json!([
        entry.id,
        entry.passport_id,
        entry.actor,
        entry.action,
        entry.previous_status,
        entry.new_status,
        entry.metadata.as_ref().map(as_hashed),
        entry.timestamp,
        entry.prev_hash.as_deref().unwrap_or(GENESIS_PREV_HASH),
        entry.entry_hash.as_deref().unwrap_or(""),
    ])
}

fn time(seconds: i32, micros: u32) -> DateTime<chrono::Utc> {
    DateTime::from_timestamp(seconds.into(), micros % 1_000_000 * 1_000).expect("a time")
}

fuzz_target!(|input: Input| -> Corpus {
    let Input {
        entries,
        at,
        change,
    } = input;
    let mut chain: Vec<PassportAuditEntry> = Vec::new();
    for e in entries.into_iter().take(8) {
        let mut entry = PassportAuditEntry::new(
            &e.passport,
            &e.action,
            e.actor,
            e.previous.as_deref(),
            e.new.as_deref(),
        )
        .with_request_id(e.request);
        entry.id = Uuid::from_bytes(e.id);
        entry.metadata = e.metadata.map(json);
        // A request holds nothing deeper, so no entry does.
        if entry.metadata.as_ref().map_or(0, depth) > MAX_JSON_DEPTH {
            continue;
        }
        entry.timestamp = time(e.seconds, e.micros);
        let head = chain
            .last()
            .and_then(|last| last.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_PREV_HASH.to_owned());
        // Metadata that cannot be hashed is refused when it is written, so no chain holds it.
        let Ok(hash) = entry.chain_hash(&head) else {
            continue;
        };
        entry.prev_hash = Some(head);
        entry.entry_hash = Some(hash);
        chain.push(entry);
    }
    if chain.is_empty() {
        return Corpus::Reject;
    }

    assert_eq!(verify_audit_chain(&chain), Ok(()));
    let text = serde_json::to_string(&chain).expect("JSON");
    let read: Vec<PassportAuditEntry> = serde_json::from_str(&text).expect("the same entries");
    assert_eq!(verify_audit_chain(&read), Ok(()), "{text}");

    let mut changed = chain.clone();
    let at = usize::from(at) % changed.len();
    let rehashed = matches!(change, Change::Rehashed(_));
    let entry = &mut changed[at];
    match change {
        Change::Id(id) => entry.id = Uuid::from_bytes(id),
        Change::Passport(text) => entry.passport_id = text,
        Change::Actor(text) => entry.actor = text,
        Change::Action(text) => entry.action = text,
        Change::Previous(status) => entry.previous_status = status,
        Change::New(status) => entry.new_status = status,
        Change::Metadata(metadata) => entry.metadata = metadata.map(json),
        Change::Time(seconds, micros) => entry.timestamp = time(seconds, micros),
        Change::Request(id) => entry.request_id = id,
        Change::PrevHash(hash) => entry.prev_hash = hash,
        Change::EntryHash(hash) => entry.entry_hash = hash,
        Change::Rehashed(actor) => {
            entry.actor = actor;
            let head = entry.prev_hash.clone().expect("a linked entry");
            entry.entry_hash = entry.chain_hash(&head).ok();
        }
        Change::Remove => {
            changed.remove(at);
        }
        Change::Repeat => changed.insert(at, chain[at].clone()),
        Change::Swap(with) => {
            let with = usize::from(with) % changed.len();
            changed.swap(at, with);
        }
    }

    let first =
        (0..changed.len()).find(|&i| chain.get(i).map(vouched) != Some(vouched(&changed[i])));
    let found = verify_audit_chain(&changed).err().map(|b| b.index);
    match first {
        None => assert_eq!(found, None, "nothing the chain vouches for has changed"),
        // An entry whose hash was made to fit is found by the one after it, if there is one.
        Some(i) if rehashed => {
            assert_eq!(found, (i + 1 < changed.len()).then_some(i + 1));
        }
        Some(i) => assert_eq!(found, Some(i), "{changed:?}"),
    }
    Corpus::Keep
});
