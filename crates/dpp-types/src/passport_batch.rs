//! Bounded bulk-create request shared by the vault and its import client.

use serde::{Deserialize, Serialize};

use crate::passport_request::CreatePassportRequest;

/// Maximum number of passport creates accepted by one bulk request.
pub const MAX_CREATE_PASSPORT_BATCH_ITEMS: usize = 25;

/// A bounded batch of new passport requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePassportBatchRequest {
    pub items: Vec<CreatePassportRequest>,
}
