//! `dpp-identity` — did:web identity service: key store, JWS signing, and key rotation.

pub mod config;
pub mod handlers;
pub mod key_store;
pub mod middleware;
pub mod router;
pub mod state;

#[cfg(test)]
mod test_support;
