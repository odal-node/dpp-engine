//! Rules about free text that more than one crate applies.

/// True if `s` contains characters that must never appear in DPP free text:
/// the null byte, other C0/C1 control characters (tab/newline/CR excepted), or
/// Unicode bidirectional override/isolate characters (a display-spoofing vector).
pub fn has_unsafe_text(s: &str) -> bool {
    s.chars().any(|c| {
        c == '\0'
            || (c.is_control() && c != '\t' && c != '\n' && c != '\r')
            || ('\u{202A}'..='\u{202E}').contains(&c) // LRE, RLE, PDF, LRO, RLO
            || ('\u{2066}'..='\u{2069}').contains(&c) // LRI, RLI, FSI, PDI
    })
}

#[cfg(test)]
mod security_regression {
    //! Free-text DPP fields must reject these before they reach the DB:
    //! - **F8** (null bytes / C0-C1 control chars stored verbatim)
    //! - **F12** (Unicode bidi override/isolate → display-spoofing/phishing)
    use super::has_unsafe_text;

    #[test]
    fn rejects_null_byte() {
        assert!(has_unsafe_text("ACME\0Corp")); // F8
    }

    #[test]
    fn rejects_bidi_override_and_isolate() {
        assert!(has_unsafe_text("invoice\u{202E}gpj.exe")); // F12: RLO
        assert!(has_unsafe_text("a\u{2066}b")); // F12: LRI
    }

    #[test]
    fn rejects_other_control_chars() {
        assert!(has_unsafe_text("bell\u{0007}")); // BEL (C0)
    }

    #[test]
    fn allows_normal_text_and_whitespace() {
        assert!(!has_unsafe_text(
            "Eco Jacket — 70% cotton, 30% recycled polyester"
        ));
        assert!(!has_unsafe_text("line1\nline2\tcol\r")); // tab/newline/CR are allowed
        assert!(!has_unsafe_text("Café Müller 30°C")); // accented/degree chars are fine
    }
}
