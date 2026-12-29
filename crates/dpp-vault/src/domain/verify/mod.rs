//! Dossier verification: independent named checks over a stored or uploaded
//! evidence dossier — a single tamper flips exactly one check, never
//! cascades into unrelated failures.

mod did_web;
mod engine;
mod jws;
mod reference;
mod transfer_chain;
mod tree;

pub use did_web::{MAX_DID_WEB_IDENTIFIER_LENGTH, did_web_url};
pub use engine::{
    DossierParseError, IssuerDocument, UploadedDossier, verify_dossier, verify_dossier_json,
};
pub(crate) use reference::public_jws_hash;
pub use reference::{
    COMPONENT_MEDIA_TYPE, RefUnverifiable, RefVerification, fetch_public_json, verify_ref,
};
pub use transfer_chain::{
    TransferChainBreak, TransferSignatureIssue, acceptance_payload, verify_transfer_chain,
};
pub use tree::{DEFAULT_NODE_CAP, NodeReport, SignatureStatus, TreeReport, verify_tree};
