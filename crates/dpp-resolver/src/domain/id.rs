//! Passport id validation.

/// The canonical text of the passport id `raw` names, or `None` when it names none.
///
/// The resolver reads the id at its own edge: it must not depend on the upstream
/// vault rejecting malformed ids for its *own* output safety. What comes back is
/// written from the parsed id and never copied from the request, so nothing a caller
/// typed reaches a server-to-server URL, a Redis cache key, or the rendered SVG/HTML.
/// A UUID can be typed in several ways (upper case, no hyphens, in braces), and all of
/// them share one cache entry.
pub fn canonical_dpp_id(raw: &str) -> Option<String> {
    uuid::Uuid::parse_str(raw).ok().map(|id| id.to_string())
}

#[cfg(test)]
mod tests {
    use super::canonical_dpp_id;

    const ID: &str = "0190a9f0-1234-7abc-8def-0123456789ab";

    #[test]
    fn every_way_to_type_an_id_gives_one_text() {
        for typed in [
            ID,
            "0190A9F0-1234-7ABC-8DEF-0123456789AB",
            "0190a9f012347abc8def0123456789ab",
            "{0190a9f0-1234-7abc-8def-0123456789ab}",
            "urn:uuid:0190a9f0-1234-7abc-8def-0123456789ab",
        ] {
            assert_eq!(canonical_dpp_id(typed).as_deref(), Some(ID), "{typed}");
        }
    }

    #[test]
    fn rejects_injection_shaped_ids() {
        // Anything that could alter a URL, a cache key, or break out of an
        // SVG/HTML context must be rejected at the edge.
        for bad in [
            "../admin",
            "x?admin=1",
            "</title><script>alert(1)</script>",
            "a:b\nc",
            "",
            "not-a-uuid",
        ] {
            assert_eq!(canonical_dpp_id(bad), None, "should reject: {bad}");
        }
    }
}
