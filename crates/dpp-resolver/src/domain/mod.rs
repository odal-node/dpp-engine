//! Domain types and re-exports for the resolver.
//!
//! JWS verification lives in `dpp_crypto::jws::verifier` (re-exported from
//! core) and is used directly by `infra::did` — no local wrapper module.

pub mod epc;
mod id;

pub use id::canonical_dpp_id;
