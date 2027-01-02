//! What a proxy or CDN is told about a served passport, when the resolver has just
//! built the answer and when its own cache held it.

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode},
    routing::get,
};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

use dpp_resolver::{infra::cache::Cache, router, state::AppState};

const ID: &str = "00000000-0000-4000-8000-0000000000c1";
const RULE: &str = "public, max-age=30, stale-while-revalidate=15";

/// Redis, as far as the cache uses it: `GET`, `SETEX`, and the `PING` a pool sends
/// before it hands a connection out again.
async fn serve_redis() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("redis://{}", listener.local_addr().unwrap());
    let stored = Arc::new(Mutex::new(HashMap::new()));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(answer_commands(stream, stored.clone()));
        }
    });
    url
}

async fn answer_commands(
    stream: TcpStream,
    stored: Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>,
) -> std::io::Result<()> {
    let bulk = |value: Option<&Vec<u8>>| match value {
        Some(v) => [format!("${}\r\n", v.len()).as_bytes(), v, b"\r\n"].concat(),
        None => b"$-1\r\n".to_vec(),
    };
    let mut stream = BufReader::new(stream);
    loop {
        let Some(count) = length(&mut stream).await? else {
            return Ok(());
        };
        let mut command = Vec::new();
        for _ in 0..count {
            let size = length(&mut stream).await?.unwrap_or_default();
            let mut word = vec![0; size + 2];
            stream.read_exact(&mut word).await?;
            word.truncate(size);
            command.push(word);
        }
        let answer = match (command[0].to_ascii_uppercase().as_slice(), &command[1..]) {
            (b"GET", [key]) => bulk(stored.lock().unwrap().get(key)),
            (b"SETEX", [key, _, value]) => {
                stored.lock().unwrap().insert(key.clone(), value.clone());
                b"+OK\r\n".to_vec()
            }
            (b"PING", [said]) => bulk(Some(said)),
            _ => b"+OK\r\n".to_vec(),
        };
        stream.get_mut().write_all(&answer).await?;
    }
}

/// The number on a `*3` or `$12` line, and `None` at the end of the connection.
async fn length(stream: &mut BufReader<TcpStream>) -> std::io::Result<Option<usize>> {
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    Ok(line.get(1..).and_then(|n| n.trim().parse().ok()))
}

/// A resolver whose cache holds what it is given, in front of a vault that counts how
/// often it is asked for the passport.
async fn resolver(vault_answers: StatusCode) -> (Router, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = asked.clone();
    let passport = json!({
        "id": ID,
        "productName": "Widget",
        "status": "active",
        "qrCodeUrl": "https://id.odal-node.io/01/09506000134352/21/1",
    });
    let vault = Router::new().route(
        "/public/dpp/{id}",
        get(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let passport = passport.clone();
            async move { (vault_answers, Json(passport)) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vault_base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, vault).await });

    let app = router::build(AppState {
        vault_base_url,
        operator_did_url: String::new(),
        resolver_base_url: "https://id.odal-node.io".into(),
        cache: Cache::new(&serve_redis().await, 30).unwrap(),
        http: reqwest::Client::new(),
        scan_counter: None,
    });
    (app, asked)
}

async fn read(app: &Router, path: &str, accept: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    let request = Request::builder()
        .uri(path)
        .header("accept", accept)
        .header("x-request-id", "caching")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = to_bytes(body, 1 << 20).await.unwrap().to_vec();
    (parts.status, parts.headers, body)
}

/// The second answer comes out of the resolver's cache, and nothing a proxy reads tells
/// it from the first.
#[tokio::test]
async fn a_cached_answer_has_the_headers_of_a_new_one() {
    let passport = format!("/dpp/{ID}");
    let image = format!("/dpp/{ID}/qr");
    for (path, accept) in [
        (&passport, "text/html"),
        (&passport, "application/json"),
        (&passport, "application/ld+json"),
        (&image, "image/png"),
    ] {
        let (app, asked) = resolver(StatusCode::OK).await;
        let new = read(&app, path, accept).await;
        let cached = read(&app, path, accept).await;
        assert_eq!(asked.load(Ordering::SeqCst), 1, "{path} {accept}: cached");
        assert_eq!(new.0, StatusCode::OK, "{path} {accept}");
        assert_eq!(new.1["cache-control"], RULE, "{path} {accept}");
        assert_eq!(new, cached, "{path} {accept}");
    }
}

/// A suspended passport is not given a lifetime: it can be active again at any time.
#[tokio::test]
async fn a_refusal_is_given_no_lifetime() {
    let (app, _) = resolver(StatusCode::GONE).await;
    for (path, accept) in [
        (format!("/dpp/{ID}"), "text/html"),
        (format!("/dpp/{ID}"), "application/json"),
        (format!("/dpp/{ID}/qr"), "image/png"),
    ] {
        let (status, headers, _) = read(&app, &path, accept).await;
        assert_eq!(status, StatusCode::GONE, "{path} {accept}");
        assert!(!headers.contains_key("cache-control"), "{path} {accept}");
    }
}
