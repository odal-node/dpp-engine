//! A stand-in for the registry that keeps state and speaks the published API.
//!
//! It takes submissions, opens tasks and answers for them as the Commission's *DPP Registry
//! Service API* and *DPP Activity Dashboard Service API* 2.0.0 describe. What became of a
//! submission is for the test to say.
//!
//! With `DPP_REGISTRY_OPENAPI` naming the published documents (one JSON object with the
//! members `registry`, `dashboard` and `common`), every body this node sends and every
//! answer the stand-in gives is held to them. Without it the documents are not at hand and
//! nothing is, because they are the Commission's and are not kept in this repository.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Duration, TimeZone as _, Utc};
use dpp_registry::{
    IDEMPOTENCY_KEY_HEADER, MAX_IDEMPOTENCY_KEY_CHARS, RECORD_PATH_TEMPLATE,
    SUB_CODE_IDEMPOTENCY_KEY_REUSED, SUBMISSION_PATH, TASK_ITEMS_PATH_TEMPLATE, TASK_PATH_TEMPLATE,
    TASKS_PATH,
};
use serde_json::{Value, json};

/// What the registry says of a submission once it has finished with it.
#[derive(Clone)]
pub(super) enum Ruling {
    /// Every passport is registered.
    Registered,
    /// The submission is refused, with the code and the text it gives each passport.
    Refused(&'static str, &'static str),
    /// The task failed and ruled on nothing.
    Error(&'static str),
    /// It finished, in words nobody has published.
    Words {
        status: &'static str,
        result: Option<&'static str>,
    },
}

struct Task {
    id: String,
    kind: &'static str,
    submitted_at: DateTime<Utc>,
    body: Value,
    verdict: Option<Ruling>,
}

#[derive(Default)]
struct Registry {
    tasks: Vec<Task>,
    /// Which task a key was accepted under, and with what body.
    keys: HashMap<String, (Value, String)>,
    /// Every request for a task, its items or the list, in order.
    asked: Vec<String>,
    submissions: Vec<Value>,
    /// Whether the list honours the order it is asked for.
    ignores_sort: bool,
    broken: Vec<String>,
}

#[derive(Clone, Default)]
pub(super) struct Published(Arc<Mutex<Registry>>);

/// A registration identifier in the published form, one for each task.
fn registration_id(index: usize) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    let last = char::from(LETTERS[index % LETTERS.len()]);
    format!("URI-JBSW-Y3DP-EHPK-3PXP-7K5{last}-7")
}

impl Published {
    /// Start it, and give the origin it answers at.
    pub(super) async fn start(&self) -> String {
        let app = Router::new()
            .route("/oauth2/token", post(token))
            .nest(
                "/api/v1",
                Router::new()
                    .route(SUBMISSION_PATH, post(submit))
                    .route(RECORD_PATH_TEMPLATE, get(record)),
            )
            .nest(
                "/dashboard/api/v1",
                Router::new()
                    .route(TASKS_PATH, get(tasks))
                    .route(TASK_PATH_TEMPLATE, get(task))
                    .route(TASK_ITEMS_PATH_TEMPLATE, get(items)),
            )
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{address}")
    }

    /// Say what became of a task.
    pub(super) fn rule(&self, task_id: &str, verdict: Ruling) {
        let mut registry = self.0.lock().unwrap();
        let task = registry.tasks.iter_mut().find(|task| task.id == task_id);
        task.expect("a task the registry opened").verdict = Some(verdict);
    }

    /// Open a task that another tool of the operator submitted, for one passport.
    pub(super) fn other_submission(&self, upi: &str, verdict: Option<Ruling>) -> String {
        let body = json!({
            "productGroup": "BATTERIES",
            "productSubGroup": "EVB",
            "submissionItems": [{ "uniqueProductIdentifier": upi, "granularity": "item" }],
        });
        self.0
            .lock()
            .unwrap()
            .open("DPP_REGISTRATION", body, verdict)
    }

    /// A task that is not a submission of passports.
    pub(super) fn organisation_task(&self) -> String {
        let kind = "ORGANISATION_VERIFICATION_SUBMISSION";
        self.0
            .lock()
            .unwrap()
            .open(kind, json!({}), Some(Ruling::Registered))
    }

    pub(super) fn ignore_sort(&self) {
        self.0.lock().unwrap().ignores_sort = true;
    }

    /// The bodies submitted, in order. A repeat under the same key is not a second one.
    pub(super) fn submissions(&self) -> Vec<Value> {
        self.0.lock().unwrap().submissions.clone()
    }

    /// What was asked of the dashboard since the last time, in order.
    pub(super) fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.0.lock().unwrap().asked)
    }

    /// Fails with every body that was not in the published form.
    #[track_caller]
    pub(super) fn assert_published(&self) {
        let broken = &self.0.lock().unwrap().broken;
        assert!(broken.is_empty(), "{}", broken.join("\n"));
    }
}

impl Registry {
    fn open(&mut self, kind: &'static str, body: Value, verdict: Option<Ruling>) -> String {
        let opened = self.tasks.len();
        let id = format!("task_{opened:04}");
        let start = Utc.with_ymd_and_hms(2027, 3, 1, 8, 0, 0).unwrap();
        self.tasks.push(Task {
            id: id.clone(),
            kind,
            submitted_at: start + Duration::minutes(i64::try_from(opened).unwrap()),
            body,
            verdict,
        });
        id
    }

    /// Hold a body to a schema of the published documents, where they are at hand.
    fn hold(&mut self, document: &str, schema: &str, body: &Value) {
        if let Some(error) = contract::violation(document, schema, body) {
            self.broken.push(format!("{schema}: {error}\n  in {body}"));
        }
    }
}

impl Task {
    fn status(&self) -> &str {
        match &self.verdict {
            None => "PROCESSING",
            Some(Ruling::Error(_)) => "ERROR",
            Some(Ruling::Words { status, .. }) => status,
            Some(_) => "COMPLETED",
        }
    }

    fn outcome(&self) -> Option<Value> {
        Some(match self.verdict.as_ref()? {
            Ruling::Registered => json!({ "outcomeResult": "SUCCEEDED" }),
            Ruling::Refused(..) => json!({
                "outcomeResult": "FAILED",
                "outcomeMessage": {
                    "code": "REJECTED",
                    "message": "DPP submission contains non-compliant items",
                },
            }),
            Ruling::Error(text) => json!({
                "outcomeResult": "FAILED",
                "outcomeMessage": { "code": "TECHNICAL_ERROR", "message": text },
            }),
            Ruling::Words { result, .. } => json!({ "outcomeResult": (*result)? }),
        })
    }

    /// The row of the list: no outcome, because none was asked for with `extended=true`.
    fn row(&self) -> Value {
        json!({
            "taskId": self.id,
            "taskType": self.kind,
            "correlationId": format!("corr_{}", self.id),
            "status": self.status(),
            "submittedAt": self.submitted_at.to_rfc3339(),
        })
    }

    fn detail(&self) -> Value {
        let mut detail = self.row();
        if let Some(outcome) = self.outcome() {
            detail["outcome"] = outcome;
            detail["completedAt"] = json!((self.submitted_at + Duration::minutes(1)).to_rfc3339());
        }
        if self.kind == "DPP_REGISTRATION" {
            detail["specificTaskData"] = json!({
                "productGroup": self.body["productGroup"],
                "productSubGroup": self.body["productSubGroup"],
            });
        }
        detail
    }

    fn items(&self, index: usize) -> Vec<Value> {
        let submitted = self.body["submissionItems"].as_array();
        let (code, details, registered) = match &self.verdict {
            None | Some(Ruling::Error(_) | Ruling::Words { .. }) => return Vec::new(),
            Some(Ruling::Registered) => ("ITEM_COMPLIANT", json!([]), true),
            Some(Ruling::Refused(code, text)) => (
                "ITEM_NON_COMPLIANT",
                json!([{ "code": code, "message": text }]),
                false,
            ),
        };
        let items = submitted.into_iter().flatten().enumerate();
        items
            .map(|(at, item)| {
                let mut data = json!({
                    "uniqueProductIdentifier": item["uniqueProductIdentifier"],
                    "granularity": item["granularity"],
                    "productGroup": self.body["productGroup"],
                    "productSubGroup": self.body["productSubGroup"],
                    "submissionRequestId": format!("reg_{}", self.id),
                });
                if registered {
                    data["uniqueRegistrationIdentifier"] = json!(registration_id(index));
                    data["registrationVersion"] = json!(1);
                    data["streamVersion"] = json!(1);
                }
                json!({
                    "taskId": self.id,
                    "taskItemIndex": at,
                    "taskType": self.kind,
                    "outcomeMessage": { "code": code, "message": code },
                    "outcomeDetails": details,
                    "specificTaskItemData": data,
                })
            })
            .collect()
    }
}

async fn token() -> Json<Value> {
    Json(json!({ "access_token": "t", "expires_in": 3600, "token_type": "Bearer" }))
}

fn not_found() -> Response {
    let body =
        json!({ "status": 404, "code": "NOT_FOUND", "message": "nothing by that identifier" });
    (StatusCode::NOT_FOUND, Json(body)).into_response()
}

async fn submit(
    State(published): State<Published>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let mut registry = published.0.lock().unwrap();
    registry.hold("registry", "DPPRegistrationSubmissionRequest", &body);
    let key = headers
        .get(IDEMPOTENCY_KEY_HEADER)
        .and_then(|key| key.to_str().ok());
    let Some(key) = key.filter(|key| key.len() <= MAX_IDEMPOTENCY_KEY_CHARS) else {
        registry
            .broken
            .push("a submission without a usable Idempotency-Key".to_owned());
        return StatusCode::BAD_REQUEST.into_response();
    };
    let task_id = match registry.keys.get(key).cloned() {
        Some((before, task_id)) if before == body => task_id,
        Some(_) => {
            let body = json!({
                "status": 409,
                "code": "CONFLICT",
                "subCode": SUB_CODE_IDEMPOTENCY_KEY_REUSED,
                "message": "Idempotency-Key was already used with a different request",
            });
            return (StatusCode::CONFLICT, Json(body)).into_response();
        }
        None => {
            let task_id = registry.open("DPP_REGISTRATION", body.clone(), None);
            registry
                .keys
                .insert(key.to_owned(), (body.clone(), task_id.clone()));
            registry.submissions.push(body);
            task_id
        }
    };
    let task = registry
        .tasks
        .iter()
        .find(|task| task.id == task_id)
        .unwrap();
    let accepted = json!({
        "taskId": task.id,
        "submittedAt": task.submitted_at.to_rfc3339(),
        "taskType": task.kind,
        "correlationId": format!("corr_{}", task.id),
    });
    registry.hold("common", "AcceptedAsyncOperation", &accepted);
    (StatusCode::ACCEPTED, Json(accepted)).into_response()
}

async fn tasks(
    State(published): State<Published>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Json<Value> {
    let mut registry = published.0.lock().unwrap();
    let asked: Vec<String> = query
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    registry.asked.push(format!("list {}", asked.join(" ")));
    let number = |name: &str, or: usize| {
        let value = query.get(name).map(|value| value.parse().unwrap());
        value.unwrap_or(or)
    };
    let (page, size) = (number("page", 0), number("size", 25));
    let kind = query.get("taskType");
    let mut rows: Vec<Value> = registry
        .tasks
        .iter()
        .filter(|task| kind.is_none_or(|kind| kind == task.kind))
        .map(Task::row)
        .collect();
    if !registry.ignores_sort {
        rows.reverse();
    }
    let total = rows.len();
    let content: Vec<Value> = rows.into_iter().skip(page * size).take(size).collect();
    let body = json!({ "page": page, "size": size, "totalElements": total, "content": content });
    registry.hold("dashboard", "PageActivityDashboardRow", &body);
    Json(body)
}

async fn task(State(published): State<Published>, Path(id): Path<String>) -> Response {
    let mut registry = published.0.lock().unwrap();
    registry.asked.push(format!("task {id}"));
    let Some(task) = registry.tasks.iter().find(|task| task.id == id) else {
        return not_found();
    };
    let detail = task.detail();
    if !matches!(task.verdict, Some(Ruling::Words { .. })) {
        registry.hold("dashboard", "ActivityTaskDetail", &detail);
    }
    Json(detail).into_response()
}

async fn items(
    State(published): State<Published>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, usize>>,
) -> Response {
    let mut registry = published.0.lock().unwrap();
    registry.asked.push(format!("items {id}"));
    let Some(index) = registry.tasks.iter().position(|task| task.id == id) else {
        return not_found();
    };
    let content = registry.tasks[index].items(index);
    let body = json!({
        "page": query["page"],
        "size": query["size"],
        "totalElements": content.len(),
        "content": content,
    });
    registry.hold("dashboard", "PageTaskProcessedItem", &body);
    Json(body).into_response()
}

async fn record(State(published): State<Published>, Path(id): Path<String>) -> Response {
    let mut registry = published.0.lock().unwrap();
    let registered = |task: &Task| matches!(task.verdict, Some(Ruling::Registered));
    let mut tasks = registry.tasks.iter().enumerate();
    let Some((_, task)) = tasks.find(|(at, task)| registered(task) && registration_id(*at) == id)
    else {
        return not_found();
    };
    let item = &task.body["submissionItems"][0];
    let body = json!({
        "uniqueProductIdentifier": item["uniqueProductIdentifier"],
        "uniqueRegistrationIdentifier": id,
        "productGroup": task.body["productGroup"],
        "productSubGroup": task.body["productSubGroup"],
        "granularityLevel": item["granularity"],
        "registrationDate": task.submitted_at.to_rfc3339(),
        "status": "registered",
        "currentVersion": 1,
        "registrationVersion": 1,
        "lastUpdated": task.submitted_at.to_rfc3339(),
    });
    registry.hold("registry", "DPPRegistrationDetails", &body);
    Json(body).into_response()
}

/// The published documents, where the environment names them.
mod contract {
    use std::sync::OnceLock;

    use jsonschema::Registry;
    use serde_json::{Value, json};

    const DOCUMENTS: [&str; 3] = ["registry", "dashboard", "common"];

    fn address(document: &str) -> String {
        format!("https://registry.invalid/openapi-dpp-{document}-public.yml")
    }

    fn documents() -> Option<&'static Registry<'static>> {
        static DOCS: OnceLock<Option<Registry<'static>>> = OnceLock::new();
        let read = || {
            let path = std::env::var_os("DPP_REGISTRY_OPENAPI")?;
            let text = std::fs::read_to_string(&path).expect("the published documents");
            let all: Value = serde_json::from_str(&text).expect("the published documents are JSON");
            let mut registry = Registry::new();
            for name in DOCUMENTS {
                let document = all[name].clone();
                assert!(document.is_object(), "no document `{name}`");
                registry = registry.add(address(name), document).expect("an address");
            }
            Some(
                registry
                    .prepare()
                    .expect("the documents refer to each other"),
            )
        };
        DOCS.get_or_init(read).as_ref()
    }

    pub(super) fn violation(document: &str, schema: &str, body: &Value) -> Option<String> {
        let documents = documents()?;
        let reference = format!("{}#/components/schemas/{schema}", address(document));
        let validator = jsonschema::draft202012::options()
            .with_registry(documents)
            .should_validate_formats(true)
            .build(&json!({ "$ref": reference }))
            .unwrap_or_else(|error| panic!("{schema}: {error}"));
        let errors: Vec<String> = validator.iter_errors(body).map(|e| e.to_string()).collect();
        (!errors.is_empty()).then(|| errors.join("; "))
    }

    /// Without this a document that is never consulted would read as one that agrees.
    #[test]
    fn a_body_outside_the_published_form_is_reported() {
        if documents().is_none() {
            return;
        }
        let without_sub_group = json!({
            "productGroup": "BATTERIES",
            "submissionItems": [{ "uniqueProductIdentifier": "https://a.example/1", "granularity": "item" }],
        });
        let request = "DPPRegistrationSubmissionRequest";
        let error = violation("registry", request, &without_sub_group).expect("a violation");
        assert!(
            error.contains("oneOf") || error.contains("productSubGroup"),
            "{error}"
        );
        let mut complete = without_sub_group;
        complete["productSubGroup"] = json!("EVB");
        assert_eq!(violation("registry", request, &complete), None);
    }
}
