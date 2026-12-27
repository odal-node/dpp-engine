#![no_main]
//! Fuzz how the services read a JSON request body: `dpp_common::extract::Json`, which stands
//! before every handler that takes one.
//!
//! Property: a body is taken exactly when `serde_json` reads it, none of its strings holds
//! a NUL and it is not nested deeper than `MAX_JSON_DEPTH`, member names and members a later
//! duplicate overwrites included. PostgreSQL stores no NUL, so one that got through would be a
//! server error at the insert, and a deeper body could not be read back from what is made of
//! it. What is refused is
//! refused with a problem document that repeats its status, and what is taken is the value
//! `serde_json` reads.
//!
//! The input is raw bytes, or a document written from its parts, because raw bytes seldom make
//! two strings with a NUL in the second.

use std::fmt;

use arbitrary::Arbitrary;
use axum::body::{Body, to_bytes};
use axum::extract::FromRequest;
use axum::http::{Request, StatusCode, header};
use dpp_common::extract::{Json, MAX_JSON_DEPTH};
use libfuzzer_sys::fuzz_target;
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

#[derive(Arbitrary, Debug)]
enum Input {
    Raw(Vec<u8>),
    Document(Doc),
    /// A document that ends too early.
    Cut(Doc, u16),
}

#[derive(Arbitrary, Debug)]
enum Doc {
    Null,
    Number(i32),
    Text(Vec<Part>),
    List(Vec<Doc>),
    Object(Vec<(Vec<Part>, Doc)>),
}

/// What a string is written from.
#[derive(Arbitrary, Debug)]
enum Part {
    Char(char),
    Quote,
    Backslash,
    Nul,
    /// An escaped backslash and the text `u0000`, which is no NUL.
    AlmostNul,
}

fn write_text(parts: &[Part], out: &mut String) {
    out.push('"');
    for part in parts {
        match part {
            Part::Char(c) => {
                let quoted = serde_json::to_string(c).expect("JSON");
                out.push_str(&quoted[1..quoted.len() - 1]);
            }
            Part::Quote => out.push_str(r#"\""#),
            Part::Backslash => out.push_str(r"\\"),
            Part::Nul => out.push_str(r"\u0000"),
            Part::AlmostNul => out.push_str(r"\\u0000"),
        }
    }
    out.push('"');
}

fn write(doc: &Doc, out: &mut String) {
    match doc {
        Doc::Null => out.push_str("null"),
        Doc::Number(n) => out.push_str(&n.to_string()),
        Doc::Text(parts) => write_text(parts, out),
        Doc::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out);
            }
            out.push(']');
        }
        Doc::Object(members) => {
            out.push('{');
            for (i, (name, value)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_text(name, out);
                out.push(':');
                write(value, out);
            }
            out.push('}');
        }
    }
}

fn bytes(input: Input) -> Vec<u8> {
    let (doc, end) = match input {
        Input::Raw(bytes) => return bytes,
        Input::Document(doc) => (doc, None),
        Input::Cut(doc, at) => (doc, Some(usize::from(at))),
    };
    let mut text = String::new();
    write(&doc, &mut text);
    let mut bytes = text.into_bytes();
    if let Some(at) = end {
        bytes.truncate(at);
    }
    bytes
}

/// Whether any string of a document holds a NUL, and how deep it is nested. Read by serde
/// member by member, so a name that comes twice is seen twice.
#[derive(Default)]
struct Seen {
    nul: bool,
    depth: usize,
}

impl Seen {
    fn add(&mut self, inner: Seen) {
        self.nul |= inner.nul;
        self.depth = self.depth.max(inner.depth + 1);
    }
}

impl<'de> Deserialize<'de> for Seen {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Strings;

        impl<'de> Visitor<'de> for Strings {
            type Value = Seen;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_bool<E: Error>(self, _: bool) -> Result<Seen, E> {
                Ok(Seen::default())
            }
            fn visit_i64<E: Error>(self, _: i64) -> Result<Seen, E> {
                Ok(Seen::default())
            }
            fn visit_u64<E: Error>(self, _: u64) -> Result<Seen, E> {
                Ok(Seen::default())
            }
            fn visit_f64<E: Error>(self, _: f64) -> Result<Seen, E> {
                Ok(Seen::default())
            }
            fn visit_unit<E: Error>(self) -> Result<Seen, E> {
                Ok(Seen::default())
            }
            fn visit_str<E: Error>(self, text: &str) -> Result<Seen, E> {
                Ok(Seen {
                    nul: text.contains('\0'),
                    depth: 0,
                })
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Seen, A::Error> {
                let mut seen = Seen {
                    nul: false,
                    depth: 1,
                };
                while let Some(item) = items.next_element()? {
                    seen.add(item);
                }
                Ok(seen)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Seen, A::Error> {
                let mut seen = Seen {
                    nul: false,
                    depth: 1,
                };
                while let Some((name, value)) = members.next_entry()? {
                    seen.add(name);
                    seen.add(value);
                }
                Ok(seen)
            }
        }

        deserializer.deserialize_any(Strings)
    }
}

fuzz_target!(|input: Input| {
    let data = &bytes(input)[..];
    let request = Request::builder()
        .method("POST")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(data.to_vec()))
        .expect("a request");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let read = runtime.block_on(Json::<Value>::from_request(request, &()));

    let value = serde_json::from_slice::<Value>(data).ok();
    let seen = serde_json::from_slice::<Seen>(data).unwrap_or_default();
    let refused = seen.nul || seen.depth > MAX_JSON_DEPTH;
    match read {
        Ok(Json(taken)) => {
            assert!(!refused, "a NUL or too deep a body was let through");
            assert_eq!(Some(taken), value);
        }
        Err(refusal) => {
            assert!(value.is_none() || refused, "a good body was refused");
            let status = refusal.status();
            assert!(
                matches!(
                    status,
                    StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
                ),
                "{status}"
            );
            assert!(!refused || status == StatusCode::BAD_REQUEST, "{status}");
            let body = runtime
                .block_on(to_bytes(refusal.into_body(), usize::MAX))
                .expect("a body");
            let problem: Value = serde_json::from_slice(&body).expect("a problem document");
            assert_eq!(problem["status"], status.as_u16());
        }
    }
});
