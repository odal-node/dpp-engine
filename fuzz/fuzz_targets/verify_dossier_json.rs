#![no_main]
//! Fuzz the evidence-dossier JSON verifier, which parses attacker-supplied uploads.
//! Property: `verify_dossier_json` returns `Ok`/`Err` for any bytes, never panics.
//!
//! The input is raw bytes, or one of the demo dossiers with a few of its values changed. A
//! dossier is 35 KiB of nested JSON, so raw bytes alone never get past reading it.
//!
//! Handed a real inspector rather than `None`, because `None` returns `Absent`
//! from the `qualified_seal` check before the dossier's seal member is touched —
//! it would fuzz a narrower function than the verify endpoint calls, and the
//! base64 + CMS + X.509 parse behind that member is the byte frontier here most
//! worth fuzzing. Built exactly as the node builds it at boot: no trusted lists,
//! no credential, no network.

use std::sync::LazyLock;

use arbitrary::Arbitrary;
use base64::Engine as _;
use dpp_vault::domain::verify::{IssuerDocument, verify_dossier_json};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

#[derive(Arbitrary, Debug)]
enum Input {
    Raw(Vec<u8>),
    Demo {
        which: u8,
        changes: Vec<Change>,
        /// A seal over the full view, of these bytes. The demo dossiers carry none.
        seal: Option<Vec<u8>>,
    },
}

#[derive(Arbitrary, Debug)]
struct Change {
    /// Which of the dossier's values, counted in document order.
    place: u16,
    to: To,
}

#[derive(Arbitrary, Debug)]
enum To {
    Null,
    Number(i64),
    Text(String),
    EmptyList,
    EmptyObject,
    /// Another value of the same dossier.
    Copy(u16),
    /// Taken out of its list or object.
    Nothing,
}

static DEMOS: LazyLock<Vec<(Value, Vec<String>)>> = LazyLock::new(|| {
    [
        &include_bytes!("../../ops/demo/dossiers/01-valid-simple.json")[..],
        include_bytes!("../../ops/demo/dossiers/02-valid-with-transfer.json"),
        include_bytes!("../../ops/demo/dossiers/03-valid-with-eol.json"),
        include_bytes!("../../ops/demo/dossiers/04-valid-full-lifecycle.json"),
    ]
    .into_iter()
    .map(|bytes| {
        let dossier = serde_json::from_slice(bytes).expect("a demo dossier");
        let mut places = Vec::new();
        list_places(&dossier, "", &mut places);
        (dossier, places)
    })
    .collect()
});

/// The document the demo issuer publishes, which no change to a dossier reaches.
static ISSUER: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_slice(include_bytes!("../../ops/demo/dossiers/issuer-did.json"))
        .expect("the demo issuer's document")
});

/// The JSON pointer of every value below `at`.
fn list_places(value: &Value, at: &str, places: &mut Vec<String>) {
    let mut below = |name: String, value: &Value| {
        let place = format!("{at}/{}", name.replace('~', "~0").replace('/', "~1"));
        places.push(place.clone());
        list_places(value, &place, places);
    };
    match value {
        Value::Object(members) => members.iter().for_each(|(k, v)| below(k.clone(), v)),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                below(i.to_string(), item);
            }
        }
        _ => {}
    }
}

fn change(dossier: &mut Value, places: &[String], change: Change) {
    let place = |n: u16| &places[usize::from(n) % places.len()];
    let at = place(change.place);
    let new = match change.to {
        To::Null => Value::Null,
        To::Number(n) => n.into(),
        To::Text(text) => text.into(),
        To::EmptyList => json!([]),
        To::EmptyObject => json!({}),
        // The place may be gone, by an earlier change.
        To::Copy(from) => dossier.pointer(place(from)).cloned().unwrap_or_default(),
        To::Nothing => {
            let (parent, name) = at.rsplit_once('/').expect("a pointer");
            match dossier.pointer_mut(parent) {
                Some(Value::Object(members)) => {
                    members.remove(&name.replace("~1", "/").replace("~0", "~"));
                }
                Some(Value::Array(items)) => {
                    if let Some(index) = name.parse().ok().filter(|i| *i < items.len()) {
                        items.remove(index);
                    }
                }
                _ => {}
            }
            return;
        }
    };
    if let Some(value) = dossier.pointer_mut(at) {
        *value = new;
    }
}

fuzz_target!(|input: Input| {
    // Hoisted out of the iteration: the inspector is stateless for this call
    // and rebuilding it per input would allocate on every run.
    static INSPECTOR: LazyLock<dpp_seal::CadesInspector> =
        LazyLock::new(dpp_seal::CadesInspector::new);

    let (bytes, issuer) = match input {
        Input::Raw(bytes) => (bytes, IssuerDocument::Unknown("not asked")),
        Input::Demo {
            which,
            changes,
            seal,
        } => {
            let (demo, places) = &DEMOS[usize::from(which) % DEMOS.len()];
            let mut dossier = demo.clone();
            // A few, so that copies of copies stay small.
            for one in changes.into_iter().take(4) {
                change(&mut dossier, places, one);
            }
            if let (Some(seal), Some(jws)) = (seal, dossier.pointer("/fullView/jws").cloned()) {
                dossier["qualifiedSeal"] = json!({
                    "seal": {
                        "format": "CADES",
                        "sealValue": base64::engine::general_purpose::STANDARD.encode(seal),
                    },
                    "signedOverJws": jws,
                });
            }
            let issuer = IssuerDocument::Known {
                document: &ISSUER,
                source: "the demo issuer's document",
            };
            (serde_json::to_vec(&dossier).expect("JSON"), issuer)
        }
    };
    let _ = verify_dossier_json(&bytes, issuer, Some(&*INSPECTOR));
});
