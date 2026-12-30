//! Credentials for the unit tests, new at each call, so that none is written in a test.
//! `scripts/no-written-secrets.sh` refuses a written key or webhook secret.

use uuid::Uuid;

/// An API key in the shape a node mints.
pub(crate) fn new_api_key() -> String {
    format!("odal_sk_{}", Uuid::now_v7().simple())
}

/// A webhook signing secret in the shape a node mints.
pub(crate) fn new_webhook_secret() -> String {
    format!("whsec_{}", Uuid::now_v7().simple())
}

/// A password.
pub(crate) fn new_password() -> String {
    Uuid::now_v7().simple().to_string()
}
