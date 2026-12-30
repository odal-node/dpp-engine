//! "All drafts" means all of them. The node answers a list in pages, 20 passports
//! long unless more are asked for and never above 100, and a command that reads one
//! page reports a part as the whole.

mod helpers;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use helpers::{API_KEY, home_with_node, odal_env};

fn key() -> [(&'static str, &'static str); 1] {
    [("ODAL_API_KEY", API_KEY.as_str())]
}

/// What happens on the node while the list is read.
#[derive(Clone, Copy)]
enum Meanwhile {
    Nothing,
    /// The count beside the page fails, and the node answers with a total of 0.
    TheCountFails,
    /// Somebody else publishes the newest draft after the first page was read.
    OneIsPublished,
}

/// A node holding `total` drafts. It serves the ones not published yet by the page
/// rule of the real one, newest first, so publishing while paging would skip some.
/// Returns its origin and the ids it was asked to publish.
fn node_with_drafts(total: usize, meanwhile: Meanwhile) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a port");
    let port = listener.local_addr().expect("the bound port").port();
    let published: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = published.clone();
    std::thread::spawn(move || {
        let mut gone: Vec<String> = Vec::new();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // Small requests, but the body may come apart from the head.
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
                let whole = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                    let declared = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                        .unwrap_or(0);
                    body.len() >= declared
                });
                if n == 0 || whole {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&raw).into_owned();
            let mut words = text.split_whitespace();
            let method = words.next().unwrap_or_default();
            let path = words.next().unwrap_or_default();

            let (status, body) = if path.contains("/api/v1/node/state") {
                (
                    "200 OK",
                    r#"{"bootstrapped":true,"operatorComplete":true}"#.to_owned(),
                )
            } else if method == "GET" && path.contains("/api/v1/dpps") {
                let gone_now = [&gone[..], &log.lock().unwrap()].concat();
                let mut page = drafts_page(path, total, &gone_now);
                match meanwhile {
                    Meanwhile::Nothing => {}
                    Meanwhile::TheCountFails => page["total"] = 0.into(),
                    Meanwhile::OneIsPublished => gone = vec![format!("draft-{}", total - 1)],
                }
                ("200 OK", page.to_string())
            } else if let Some(id) = path
                .split_once("/api/v1/dpp/")
                .and_then(|(_, rest)| rest.strip_suffix("/publish"))
            {
                log.lock().unwrap().push(id.to_owned());
                ("200 OK", "{}".to_owned())
            } else {
                ("404 Not Found", "{}".to_owned())
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (format!("http://127.0.0.1:{port}"), published)
}

fn drafts_page(path: &str, total: usize, published: &[String]) -> serde_json::Value {
    let param = |name: &str| {
        path.split(['?', '&'])
            .find_map(|p| p.strip_prefix(name)?.parse::<usize>().ok())
    };
    let limit = param("limit=").unwrap_or(20).min(100);
    let skip = param("skip=").unwrap_or(0);
    let drafts: Vec<String> = (0..total)
        .rev()
        .map(|i| format!("draft-{i}"))
        .filter(|id| !published.contains(id))
        .collect();
    let page: Vec<serde_json::Value> = drafts
        .iter()
        .skip(skip)
        .take(limit)
        .map(|id| serde_json::json!({ "id": id, "productName": id }))
        .collect();
    serde_json::json!({ "dpps": page, "total": drafts.len() })
}

#[test]
fn publish_without_an_id_publishes_every_draft() {
    let (origin, published) = node_with_drafts(245, Meanwhile::Nothing);
    let home = home_with_node(&origin);
    let run = odal_env(home.path(), &["passport", "publish"], &key());
    assert_eq!(run.code, 0, "{}", run.output());

    let mut published = published.lock().unwrap().clone();
    assert_eq!(published.len(), 245, "{}", run.output());
    published.sort();
    published.dedup();
    assert_eq!(published.len(), 245, "one was published twice");
    assert!(run.output().contains("245 published"), "{}", run.output());
}

#[test]
fn validate_checks_every_draft_whatever_happens_meanwhile() {
    let checked = [
        Meanwhile::Nothing,
        Meanwhile::TheCountFails,
        Meanwhile::OneIsPublished,
    ]
    .map(|meanwhile| {
        let (origin, _) = node_with_drafts(245, meanwhile);
        let home = home_with_node(&origin);
        let run = odal_env(home.path(), &["passport", "validate"], &key());
        run.stdout
            .lines()
            .filter(|line| line.trim_start().starts_with("draft-"))
            .count()
    });
    assert_eq!(checked, [245, 245, 245]);
}
