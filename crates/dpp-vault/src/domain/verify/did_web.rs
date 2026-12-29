//! The address of a `did:web` DID document: dpp-core's rule, behind a length
//! limit. No I/O here, callers do their own HTTP fetch.

/// Maximum accepted `did:web` identifier size, in bytes.
pub const MAX_DID_WEB_IDENTIFIER_LENGTH: usize = 2048;

/// Resolve a `did:web` DID to the URL its document is published at, as
/// [`dpp_vc::did_web_document_url`] does.
///
/// # Errors
/// A plain string reason if `did` is longer than
/// [`MAX_DID_WEB_IDENTIFIER_LENGTH`] or is no `did:web` DID.
pub fn did_web_url(did: &str) -> Result<String, String> {
    if did.len() > MAX_DID_WEB_IDENTIFIER_LENGTH {
        return Err(format!(
            "DID exceeds the {}-byte limit.",
            MAX_DID_WEB_IDENTIFIER_LENGTH
        ));
    }
    dpp_vc::did_web_document_url(did).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pathless_did_resolves_to_well_known() {
        assert_eq!(
            did_web_url("did:web:example.com").unwrap(),
            "https://example.com/.well-known/did.json"
        );
    }

    #[test]
    fn path_did_resolves_to_path_plus_did_json() {
        assert_eq!(
            did_web_url("did:web:example.com:operators:acme").unwrap(),
            "https://example.com/operators/acme/did.json"
        );
    }

    #[test]
    fn encoded_port_is_decoded() {
        assert_eq!(
            did_web_url("did:web:example.com%3A8443").unwrap(),
            "https://example.com:8443/.well-known/did.json"
        );
    }

    #[test]
    fn non_did_web_is_an_error() {
        assert!(did_web_url("did:key:z6Mk").is_err());
        assert!(did_web_url("https://example.com").is_err());
    }

    #[test]
    fn an_overlong_did_is_refused_without_echoing_the_input() {
        let did = format!(
            "did:web:example.com:{}",
            "a".repeat(MAX_DID_WEB_IDENTIFIER_LENGTH)
        );
        let error = did_web_url(&did).unwrap_err();

        assert!(error.contains("DID exceeds the"), "{error}");
        assert!(error.len() < 128, "the error must stay bounded");
        assert!(!error.contains(&did), "the error must not echo the input");
    }

    #[test]
    fn a_did_at_the_byte_limit_is_accepted() {
        // Long in its path: a host name has a shorter limit of its own.
        let prefix = "did:web:example.com:";
        let path_len = MAX_DID_WEB_IDENTIFIER_LENGTH - prefix.len();
        let did = format!("{prefix}{}", "a".repeat(path_len));

        assert_eq!(did.len(), MAX_DID_WEB_IDENTIFIER_LENGTH);
        assert!(did_web_url(&did).is_ok());
    }

    /// The address is dpp-core's, so what the did:web method does not allow has none.
    #[test]
    fn what_the_method_does_not_allow_has_no_address() {
        for did in [
            "did:web:",
            "did:web::user",
            "did:web:127.0.0.1",
            "did:web:2130706433",
            "did:web:example.com.",
            "did:web:ex_ample.com",
            "did:web:example.com/path",
            "did:web:user@example.com",
            "did:web:example.com%40evil.example",
            "did:web:example.com%3A0",
            "did:web:example.com%3A65536",
            "did:web:example.com:",
            "did:web:example.com:..",
            "did:web:example.com:a%2Fb",
        ] {
            assert!(did_web_url(did).is_err(), "{did}: {:?}", did_web_url(did));
        }
        assert_eq!(
            did_web_url("did:web:example.com%3a8443").unwrap(),
            "https://example.com:8443/.well-known/did.json"
        );
    }
}
