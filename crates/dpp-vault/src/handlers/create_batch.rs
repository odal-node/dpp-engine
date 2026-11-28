//! `POST /api/v1/dpp/batch` — validate and create bounded batches of draft passports.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use dpp_domain::{ProductGroupData, ValidationErrors};
use dpp_types::{CreatePassportBatchRequest, MAX_CREATE_PASSPORT_BATCH_ITEMS};

use crate::{
    extract::Json,
    handlers::{
        create::{
            assemble_passport, carrier_serial_conflict,
            validate_create_request_without_product_group,
        },
        error::api_error,
    },
    middleware::scope::RequireWrite,
    state::AppState,
};

/// The per-item failure returned by a bulk passport create.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePassportBatchError {
    pub status: u16,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

/// One outcome in a bulk create. Exactly one of `passportId` and `error` is
/// present in responses from the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePassportBatchResult {
    /// Zero-based index in the submitted `items` array.
    pub index: usize,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passport_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<CreatePassportBatchError>,
}

/// Results in the same order as the submitted batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePassportBatchResponse {
    pub results: Vec<CreatePassportBatchResult>,
}

impl CreatePassportBatchResult {
    fn created(index: usize, passport_id: String) -> Self {
        Self {
            index,
            status: "created".to_owned(),
            passport_id: Some(passport_id),
            error: None,
        }
    }

    fn failed(index: usize, error: CreatePassportBatchError) -> Self {
        Self {
            index,
            status: "failed".to_owned(),
            passport_id: None,
            error: Some(error),
        }
    }
}

/// Validate product-group payloads together, then create each remaining row
/// through the same passport service path as `POST /api/v1/dpp`.
pub async fn create_batch_handler(
    State(state): State<AppState>,
    RequireWrite(auth): RequireWrite,
    Json(body): Json<CreatePassportBatchRequest>,
) -> Response {
    let item_count = body.items.len();
    if item_count == 0 || item_count > MAX_CREATE_PASSPORT_BATCH_ITEMS {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            &format!(
                "items must contain between 1 and {MAX_CREATE_PASSPORT_BATCH_ITEMS} passport requests"
            ),
        );
    }

    let product_group_rows: Vec<usize> = body
        .items
        .iter()
        .enumerate()
        .filter_map(|(index, item)| item.product_group_data.as_ref().map(|_| index))
        .collect();
    let product_group_data: Vec<ProductGroupData> = product_group_rows
        .iter()
        .filter_map(|&index| body.items[index].product_group_data.clone())
        .collect();
    let mut product_group_errors = vec![None; item_count];

    for result in dpp_domain::validate_product_group_data_batch(&product_group_data) {
        let Some(&request_index) = product_group_rows.get(result.index) else {
            continue;
        };
        if let Err(errors) = result.result {
            product_group_errors[request_index] = Some(validation_failure(&errors));
        }
    }

    let mut results = Vec::with_capacity(item_count);
    for (index, request) in body.items.into_iter().enumerate() {
        if let Some(error) = product_group_errors[index].take() {
            results.push(CreatePassportBatchResult::failed(index, error));
            continue;
        }
        if let Some(response) = validate_create_request_without_product_group(&request) {
            results.push(CreatePassportBatchResult::failed(
                index,
                response_failure(response).await,
            ));
            continue;
        }
        if let Some(response) = carrier_serial_conflict(&state, &request).await {
            results.push(CreatePassportBatchResult::failed(
                index,
                response_failure(response).await,
            ));
            continue;
        }

        let responsibility = request.responsibility.clone();
        let passport = match assemble_passport(request) {
            Ok(passport) => passport,
            Err(response) => {
                results.push(CreatePassportBatchResult::failed(
                    index,
                    response_failure(response).await,
                ));
                continue;
            }
        };

        match state
            .service
            .create_stating(passport, &auth, responsibility.as_ref())
            .await
        {
            Ok(passport) => results.push(CreatePassportBatchResult::created(
                index,
                passport.id.to_string(),
            )),
            Err(dpp_domain::DppError::Validation(errors)) => {
                results.push(CreatePassportBatchResult::failed(
                    index,
                    validation_failure(&errors),
                ));
            }
            Err(error) => {
                tracing::error!(%error, "failed to create passport in bulk request");
                results.push(CreatePassportBatchResult::failed(
                    index,
                    CreatePassportBatchError {
                        status: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                        detail: "An internal error occurred.".to_owned(),
                        field: None,
                    },
                ));
            }
        }
    }

    (
        StatusCode::OK,
        Json(CreatePassportBatchResponse { results }),
    )
        .into_response()
}

fn validation_failure(errors: &ValidationErrors) -> CreatePassportBatchError {
    CreatePassportBatchError {
        status: StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
        detail: errors.to_display(),
        field: errors
            .errors
            .first()
            .map(|error| error.field.trim_start_matches('/').to_owned())
            .filter(|field| !field.is_empty()),
    }
}

async fn response_failure(response: Response) -> CreatePassportBatchError {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap_or_default();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    CreatePassportBatchError {
        status: status.as_u16(),
        detail: body
            .get("detail")
            .or_else(|| body.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("request failed")
            .to_owned(),
        field: body
            .get("errors")
            .and_then(Value::as_array)
            .and_then(|errors| errors.first())
            .and_then(|error| error.get("field"))
            .and_then(Value::as_str)
            .map(|field| field.trim_start_matches('/').to_owned())
            .filter(|field| !field.is_empty()),
    }
}
