#![no_main]
//! Fuzz the public resolver as an anonymous caller meets it: any path, query and `Accept`
//! header through its whole router, with a vault behind it that answers anything.
//!
//! Property: every request gets an answer the route documents, and never a panic or a `500`.
//! A path under `/01/` is a `400` exactly when `DigitalLink::parse` refuses it. A redirect
//! leads to a passport on the resolver's own host, whatever the request or the vault names.
//! A body is as long as its header says and what its content type says, and a problem document
//! repeats its status. No body served as data holds a field the public may not see, although the
//! vault here sends all of them: the resolver refuses such a view with `502` and does not trust
//! what it is given to be public. And a signed view is served as the text that was signed.
//!
//! Signatures are not checked in this run (`operator_did_url` is empty, as in the
//! resolver's own end-to-end tests), so the code behind the signature check is reached.

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock, Mutex};

use arbitrary::Arbitrary;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{Method, Request, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use dpp_digital_link::DigitalLink;
use dpp_domain::Disclosure;
use dpp_domain::access::ProductGroupAccessPolicy;
use dpp_resolver::{infra::cache::Cache, router, state::AppState};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
use tokio::runtime::Runtime;
use tower::ServiceExt;

const HOST: &str = "https://id.example.com";
const ID: &str = "0192e8a4-7c3d-7b2a-9f10-3c4d5e6f7a8b";
const GTIN: &str = "09506000134352";

#[derive(Arbitrary, Debug)]
struct Input {
    path: Path,
    query: Query,
    accept: Accept,
    head: bool,
    vault: Vault,
}

#[derive(Arbitrary, Debug)]
enum Path {
    Passport {
        id: Id,
        qr: bool,
    },
    Label {
        gtin: Gtin,
        qualifiers: Vec<(Ai, String)>,
        slash: bool,
    },
    /// `/eh…` or `/ex…`, a compressed link.
    Compressed {
        base64: bool,
        text: String,
    },
    /// The same, of an EPC that holds this company prefix, item and serial.
    Sgtin {
        base64: bool,
        partition: u8,
        filter: u8,
        prefix: u64,
        item: u32,
        serial: u64,
    },
    Any(String),
}

#[derive(Arbitrary, Debug)]
enum Id {
    Known,
    UpperCase,
    NoHyphens,
    Braced,
    Urn,
    Any(String),
}

#[derive(Arbitrary, Debug)]
enum Gtin {
    Known,
    Any(String),
}

#[derive(Arbitrary, Debug)]
enum Ai {
    Batch,
    Serial,
    Variant,
    Extension,
    Any(u8),
}

#[derive(Arbitrary, Debug)]
enum Query {
    None,
    LinkType(LinkType),
    Twice(LinkType, LinkType),
    Any(String),
}

#[derive(Arbitrary, Debug)]
enum LinkType {
    Linkset,
    Passport,
    ProductPage,
    FullUri,
    Any(String),
}

#[derive(Arbitrary, Debug)]
enum Accept {
    None,
    Html,
    JsonLd,
    Aas,
    Linkset,
    Any(String),
}

#[derive(Arbitrary, Debug)]
struct Vault {
    status: u8,
    body: VaultBody,
}

#[derive(Arbitrary, Debug)]
enum VaultBody {
    /// A battery passport with every field, restricted ones included, and no signature.
    Passport,
    /// A whole stored record of a battery passport. Its public signature is over a public view,
    /// which every representation can be made of.
    Stored,
    /// `Passport`, with one member replaced or added.
    Changed {
        place: u16,
        name: String,
        text: String,
    },
    Text(String),
}

/// What the vault answers next.
type Answer = Arc<Mutex<(StatusCode, String)>>;

struct Resolver {
    runtime: Runtime,
    router: Router,
    answer: Answer,
}

static RESOLVER: LazyLock<Resolver> = LazyLock::new(|| {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let answer: Answer = Arc::default();
    let vault = Router::new().fallback(vault).with_state(answer.clone());
    let port = runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a free port");
        let port = listener.local_addr().expect("an address").port();
        tokio::spawn(async move { axum::serve(listener, vault).await });
        port
    });
    let router = router::build(AppState {
        vault_base_url: format!("http://127.0.0.1:{port}"),
        operator_did_url: String::new(),
        resolver_base_url: HOST.to_owned(),
        cache: Cache::new_noop(),
        http: reqwest::Client::new(),
        scan_counter: None,
    });
    Resolver {
        runtime,
        router,
        answer,
    }
});

async fn vault(State(answer): State<Answer>) -> Response {
    let (status, body) = answer.lock().expect("the vault's answer").clone();
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// A battery passport of the version this build carries, with a value in every member its policy
/// keeps from the public: those of the passport and those of the battery's own data. The public
/// signature is left out, because the resolver hands it on for others to check.
static PASSPORT: LazyLock<(Value, BTreeSet<String>)> = LazyLock::new(|| {
    let version = dpp_domain::ProductGroupCatalog::new()
        .current_schema_version("battery")
        .expect("a version")
        .to_owned();
    let mut passport = json!({
        "id": ID,
        "productName": "Pack",
        "productGroup": "battery",
        "schemaVersion": version,
        "status": "active",
        "qrCodeUrl": format!("{HOST}/01/{GTIN}"),
        "manufacturer": { "name": "Example GmbH", "address": "Berlin, DE" },
        "materials": [],
        "createdAt": "2027-03-01T00:00:00Z",
        "updatedAt": "2027-03-01T00:00:00Z",
        "productGroupData": {
            "productGroup": "battery",
            "productIdentifier": { "scheme": "gs1", "gtin": GTIN },
            "batteryChemistry": "LFP",
        },
    });
    let policy = ProductGroupAccessPolicy::for_passport("battery", &version).expect("a policy");
    let names = &policy.field_disclosure;
    let mut hidden = BTreeSet::new();
    for (name, class) in names {
        let has_members = names
            .keys()
            .any(|other| other.starts_with(&format!("{name}.")));
        if *class == Disclosure::Public || has_members {
            continue;
        }
        // A dot leads into a member: `stateOfHealth.socePct`.
        let mut place = &mut passport["productGroupData"];
        for step in name.split('.') {
            place = &mut place[step];
        }
        let text = format!("hidden-{name}");
        *place = json!(text);
        hidden.insert(text);
    }
    let of_the_battery = hidden.len();
    for (name, class) in &policy.envelope_disclosure {
        if *class != Disclosure::Public
            && !policy.public_envelope_fields.contains(name)
            && name != "publicJwsSignature"
        {
            let text = format!("hidden-passport-{name}");
            passport[name] = json!(text);
            hidden.insert(text);
        }
    }
    assert!(
        of_the_battery > 5,
        "the battery policy keeps something back"
    );
    assert!(hidden.len() > of_the_battery, "and the passport's");
    (passport, hidden)
});

const STORED: &str =
    include_str!("../../crates/dpp-dal/tests/fixtures/passport_docs/battery/v2.10.0.json");

/// The public signature `STORED` carries, and the text it is over.
static SIGNED: LazyLock<(String, String)> = LazyLock::new(|| {
    let stored: Value = serde_json::from_str(STORED).expect("a record");
    let proof = stored["publicJwsSignature"].as_str().expect("a proof");
    let payload = proof.split('.').nth(1).expect("a payload");
    let text = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url");
    let text = String::from_utf8(text).expect("a text");
    (proof.to_owned(), text)
});

fn path_and_query(input: &Input) -> String {
    let mut out = match &input.path {
        Path::Passport { id, qr } => {
            let id = match id {
                Id::Known => ID.to_owned(),
                Id::UpperCase => ID.to_uppercase(),
                Id::NoHyphens => ID.replace('-', ""),
                Id::Braced => format!("%7B{ID}%7D"),
                Id::Urn => format!("urn:uuid:{ID}"),
                Id::Any(text) => escaped(text),
            };
            format!("/dpp/{id}{}", if *qr { "/qr" } else { "" })
        }
        Path::Label {
            gtin,
            qualifiers,
            slash,
        } => {
            let mut path = match gtin {
                Gtin::Known => format!("/01/{GTIN}"),
                Gtin::Any(text) => format!("/01/{}", escaped(text)),
            };
            for (ai, value) in qualifiers.iter().take(4) {
                let ai = match ai {
                    Ai::Batch => "10".to_owned(),
                    Ai::Serial => "21".to_owned(),
                    Ai::Variant => "22".to_owned(),
                    Ai::Extension => "235".to_owned(),
                    Ai::Any(n) => n.to_string(),
                };
                path.push_str(&format!("/{ai}/{}", escaped(value)));
            }
            if *slash {
                path.push('/');
            }
            path
        }
        Path::Compressed { base64, text } => {
            format!("/{}{}", if *base64 { "ex" } else { "eh" }, escaped(text))
        }
        Path::Sgtin {
            base64,
            partition,
            filter,
            prefix,
            item,
            serial,
        } => sgtin_96(*base64, *partition, *filter, *prefix, *item, *serial).0,
        Path::Any(text) => format!("/{text}"),
    };
    let link_type = |link_type: &LinkType| match link_type {
        LinkType::Linkset => "linkset".to_owned(),
        LinkType::Passport => "gs1:dpp".to_owned(),
        LinkType::ProductPage => "gs1:pip".to_owned(),
        LinkType::FullUri => "https%3A%2F%2Fref.gs1.org%2Fvoc%2Fpip".to_owned(),
        LinkType::Any(text) => escaped(text),
    };
    match &input.query {
        Query::None => {}
        Query::LinkType(one) => out.push_str(&format!("?linkType={}", link_type(one))),
        Query::Twice(one, two) => out.push_str(&format!(
            "?linkType={}&linkType={}",
            link_type(one),
            link_type(two)
        )),
        Query::Any(text) => out.push_str(&format!("?{text}")),
    }
    out
}

/// Percent-encoded, so the text reaches the handler as itself.
fn escaped(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The path of an SGTIN-96 written from its fields (Tag Data Standard, table 14-16), and the
/// path of the uncompressed link it stands for.
fn sgtin_96(
    base64: bool,
    partition: u8,
    filter: u8,
    prefix: u64,
    item: u32,
    serial: u64,
) -> (String, String) {
    const PARTITIONS: [(u32, usize, u32, usize); 7] = [
        (40, 12, 4, 1),
        (37, 11, 7, 2),
        (34, 10, 10, 3),
        (30, 9, 14, 4),
        (27, 8, 17, 5),
        (24, 7, 20, 6),
        (20, 6, 24, 7),
    ];
    let partition = partition % 7;
    let (prefix_bits, prefix_digits, item_bits, item_digits) = PARTITIONS[usize::from(partition)];
    let prefix = prefix % 10u64.pow(prefix_digits as u32);
    let item = u64::from(item) % 10u64.pow(item_digits as u32);
    let serial = serial & ((1 << 38) - 1);

    let mut epc: u128 = 0x30;
    for (value, bits) in [
        (u64::from(filter % 8), 3),
        (u64::from(partition), 3),
        (prefix, prefix_bits),
        (item, item_bits),
        (serial, 38),
    ] {
        epc = epc << bits | u128::from(value);
    }
    let hex = format!("{epc:024x}");
    let compressed = if base64 {
        let bytes: Vec<u8> = (0..12).map(|i| (epc >> (88 - 8 * i)) as u8).collect();
        let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        format!("/ex{text}")
    } else {
        format!("/eh{hex}")
    };

    let item = format!("{item:0item_digits$}");
    let body = format!("{}{prefix:0prefix_digits$}{}", &item[..1], &item[1..]);
    let sum: u32 = body
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| u32::from(b - b'0') * if i % 2 == 0 { 3 } else { 1 })
        .sum();
    let link = format!("/01/{body}{}/21/{serial}", (10 - sum % 10) % 10);
    (compressed, link)
}

/// The vault's answer, and whether its body is a passport with nothing changed.
fn vault_answer(vault: &Vault) -> (StatusCode, String) {
    let status = [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::BAD_REQUEST,
        StatusCode::NOT_FOUND,
        StatusCode::GONE,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::SERVICE_UNAVAILABLE,
    ][usize::from(vault.status) % 8];
    let body = match &vault.body {
        VaultBody::Passport => PASSPORT.0.to_string(),
        VaultBody::Stored => STORED.to_owned(),
        VaultBody::Changed { place, name, text } => {
            let mut passport = PASSPORT.0.clone();
            let members = passport.as_object_mut().expect("an object");
            let n = usize::from(*place) % (members.len() + 1);
            match members.values_mut().nth(n) {
                Some(member) => *member = json!(text),
                None => {
                    members.insert(name.clone(), json!(text));
                }
            }
            passport.to_string()
        }
        VaultBody::Text(text) => text.clone(),
    };
    (status, body)
}

fuzz_target!(|input: Input| {
    let resolver = &*RESOLVER;
    let target = path_and_query(&input);
    let Ok(uri) = target.parse::<Uri>() else {
        return;
    };
    let accept = match &input.accept {
        Accept::None => String::new(),
        Accept::Html => "text/html".to_owned(),
        Accept::JsonLd => "application/ld+json".to_owned(),
        Accept::Aas => "application/aas+json".to_owned(),
        Accept::Linkset => "application/linkset+json".to_owned(),
        Accept::Any(text) => text.clone(),
    };
    let method = if input.head {
        Method::HEAD
    } else {
        Method::GET
    };
    let Ok(request) = Request::builder()
        .method(&method)
        .uri(uri.clone())
        .header(header::ACCEPT, &accept)
        .body(Body::empty())
    else {
        return;
    };
    let answer = vault_answer(&input.vault);
    let vault_is_well = answer.0 != StatusCode::INTERNAL_SERVER_ERROR
        && answer.0 != StatusCode::SERVICE_UNAVAILABLE
        && matches!(input.vault.body, VaultBody::Passport | VaultBody::Stored);
    *resolver.answer.lock().expect("the vault's answer") = answer;

    let (parts, body) = resolver.runtime.block_on(async {
        let response = resolver.router.clone().oneshot(request).await;
        let (parts, body) = response.expect("the router never fails").into_parts();
        let body = to_bytes(body, 8 << 20).await.expect("a body");
        (parts, body)
    });
    let status = parts.status;
    let path = uri.path();
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();

    if let Some(length) = parts.headers.get(header::CONTENT_LENGTH)
        && !input.head
    {
        assert_eq!(
            length.to_str().ok(),
            Some(body.len().to_string().as_str()),
            "GET {target}"
        );
    }
    assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR, "GET {target}");
    // As data, a view that holds what the public may not see is refused, and that is a `502`.
    let refused_view = matches!(input.vault.body, VaultBody::Passport)
        && status == StatusCode::BAD_GATEWAY
        && path.starts_with("/dpp/")
        && content_type.starts_with("application/problem+json");
    if vault_is_well && !refused_view {
        assert!(!status.is_server_error(), "GET {target} is a {status}");
    }

    if path.starts_with("/01/") {
        let link = DigitalLink::parse(&format!("https://resolver.invalid{path}"));
        // A query that names two link types cannot be read either, and is a 400 of its own.
        let query = uri.query().unwrap_or_default();
        if link.is_err() || !query.contains("linkType") {
            assert_eq!(
                status == StatusCode::BAD_REQUEST,
                link.is_err(),
                "GET {target} is a {status}, and the link reads as {link:?}"
            );
        }
    }
    if let Path::Sgtin {
        base64,
        partition,
        filter,
        prefix,
        item,
        serial,
    } = &input.path
    {
        let (_, link) = sgtin_96(*base64, *partition, *filter, *prefix, *item, *serial);
        let read = path.rsplit('/').next().expect("a segment");
        assert_eq!(
            dpp_resolver::domain::epc::decompress(read).as_deref(),
            Ok(link.as_str()),
            "GET {target}"
        );
    }

    if status.is_redirection() {
        let location = parts.headers[header::LOCATION]
            .to_str()
            .expect("a location is text");
        assert!(
            location.starts_with(&format!("{HOST}/dpp/")),
            "GET {target} leads to {location}"
        );
    }

    if content_type.contains("json") && !input.head {
        let document: Value = serde_json::from_slice(&body)
            .unwrap_or_else(|e| panic!("GET {target}: {content_type} that is none: {e}"));
        if content_type.starts_with("application/problem+json") {
            assert_eq!(document["status"], status.as_u16(), "GET {target}");
        }
        if status.is_success() {
            let text = document.to_string();
            for hidden in &PASSPORT.1 {
                assert!(
                    !text.contains(hidden),
                    "GET {target} shows {hidden}, sent {:?}",
                    input.vault
                );
            }
        }
    }

    if status.is_success()
        && path.starts_with("/dpp/")
        && matches!(input.vault.body, VaultBody::Stored)
        && !input.head
    {
        let (proof, signed) = &*SIGNED;
        let served = match content_type.as_str() {
            "application/json" => Some(signed),
            "application/jose" => Some(proof),
            _ => None,
        };
        if let Some(served) = served {
            assert_eq!(
                String::from_utf8_lossy(&body),
                served.as_str(),
                "GET {target} as {content_type}"
            );
        }
    }
});
