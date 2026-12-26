//! What more than one service reads from its environment, and how a connection URL is shown.

use anyhow::{Context, Result};

/// What a redacted secret renders as. One constant so every `Debug` impl in the
/// workspace produces the same, greppable string.
pub const REDACTED: &str = "[redacted]";

/// Strip embedded credentials from a connection URL before logging or
/// debug-printing it.
///
/// `postgres://odal_app:s3cr3t@host:5432/odal` → `postgres://host:5432/odal`
///
/// Connection URLs are the easiest secret in the system to leak by accident:
/// they look like configuration rather than credentials, so they end up in
/// tracing fields, `anyhow` contexts and derived `Debug` output. Keeping the
/// host, port and path preserves everything needed to diagnose a connection
/// problem. The userinfo goes, and so do the query and the fragment: `sqlx` reads a `password` from the query of a
/// PostgreSQL URL.
///
/// The user information ends at the **last** `@` of the authority, so a password containing
/// one cannot smuggle part of itself into the output. An `@` further on may close a password
/// that holds a `/` or a `?`, or belong to a value of the query, and either reading would
/// show part of the other, so nothing after the scheme is shown.
#[must_use]
pub fn redact_url_credentials(url: &str) -> String {
    let (scheme, rest) = url.split_at(url.find("://").map_or(0, |i| i + 3));
    let (authority, after) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    if after.contains('@') {
        return format!("{scheme}{REDACTED}");
    }
    let host = authority.rsplit('@').next().unwrap_or_default();
    let path = after.split(['?', '#']).next().unwrap_or_default();
    format!("{scheme}{host}{path}")
}

/// The public origin every printed data carrier resolves at.
pub const RESOLVER_BASE_URL: &str = "RESOLVER_BASE_URL";

/// Read [`RESOLVER_BASE_URL`], the one value the node and the resolver must
/// agree on.
///
/// **Required, with no default, in every binary that reads it.** The node — or
/// a standalone vault — writes it into every passport's carrier URL at publish,
/// inside the signature, so a wrong value cannot be corrected afterwards. The
/// resolver builds its GS1 Digital Link redirects and canonical links from it.
/// All three used to fall back to a hosted address that does not resolve, and
/// the resolver's copy was never handed the operator's value by the compose
/// file — so every scanned carrier redirected to a dead host while the node's
/// own configuration looked right. A default here is a guess about where
/// another component lives, which is exactly what no binary can know.
///
/// # Errors
///
/// When the variable is unset or blank, or is not a URL this value can be (see
/// [`parse_resolver_base_url`]).
pub fn resolver_base_url() -> Result<String> {
    parse_resolver_base_url(std::env::var(RESOLVER_BASE_URL).ok().as_deref())
}

/// Validate a raw `RESOLVER_BASE_URL` value and return it without a trailing
/// `/`, so every caller joins paths onto the same form.
///
/// Refuses anything that is not an absolute `http` or `https` URL with a host,
/// and anything carrying credentials, a query or a fragment: each would be
/// concatenated into every carrier this node prints.
///
/// # Errors
///
/// Names [`RESOLVER_BASE_URL`] and says what is wrong with the value. The value
/// is echoed only with its credentials, query and fragment removed: a refusal
/// is a startup error that lands in logs, and a mistyped value is exactly the
/// one likely to carry something that should not.
pub fn parse_resolver_base_url(raw: Option<&str>) -> Result<String> {
    let value = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .with_context(|| {
            format!(
                "missing required env var: {RESOLVER_BASE_URL} — the public origin \
             this deployment's resolver serves at (e.g. http://localhost:8003 \
             on a laptop). It is written into every carrier at publish and \
             cannot be changed afterwards, so there is no default"
            )
        })?;
    parse_http_url(RESOLVER_BASE_URL, value)?;
    Ok(value.trim_end_matches('/').to_owned())
}

/// The origin this deployment's DID document is served from.
pub const DID_WEB_BASE_URL: &str = "DID_WEB_BASE_URL";

/// Read [`DID_WEB_BASE_URL`], which the node and a standalone identity service
/// make their issuer's DID of.
///
/// # Errors
///
/// When the variable is unset or blank, or is not a URL this value can be (see
/// [`parse_did_web_base_url`]).
pub fn did_web_base_url() -> Result<String> {
    parse_did_web_base_url(std::env::var(DID_WEB_BASE_URL).ok().as_deref())
}

/// Validate a raw `DID_WEB_BASE_URL` value and return it as `scheme://host[:port]`.
///
/// Refuses what [`parse_resolver_base_url`] refuses, a host in another spelling than a
/// DID has, and a path. The DID is `did:web:<host>`, made of the host and the port
/// alone. Two nodes under two paths of one host would have the same DID and one DID
/// document between them, and the signatures of one of them could not be verified.
///
/// # Errors
///
/// Names [`DID_WEB_BASE_URL`] and says what is wrong with the value, echoed without
/// its credentials, query and fragment.
pub fn parse_did_web_base_url(raw: Option<&str>) -> Result<String> {
    let value = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .with_context(|| {
            format!(
                "missing required env var: {DID_WEB_BASE_URL} — the public origin that \
                 serves this deployment's /.well-known/did.json (e.g. http://localhost:8001 \
                 on a laptop)"
            )
        })?;
    let url = parse_http_url(DID_WEB_BASE_URL, value)?;
    // The DID is made of this text and not of the parsed URL, and the parser puts a good
    // deal right: `/.` is no path to it, and `ex%61mple.com` is `example.com`.
    let authority = value.split_once("://").map_or("", |(_, rest)| rest);
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if url.path() != "/" || authority.contains(['/', '\\']) {
        anyhow::bail!(
            "{DID_WEB_BASE_URL} must not carry a path: this node's DID is made of the host \
             and the port alone, and stays the same without the path. A second node on this \
             host needs a host name or a public port of its own: {}",
            shown_without_secrets(value)
        );
    }
    let written = authority.to_ascii_lowercase();
    let (name, port) = match written.rsplit_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok() => (name, format!(":{port}")),
        _ => (written.as_str(), String::new()),
    };
    let host = url.host_str().unwrap_or_default();
    if name != host {
        anyhow::bail!(
            "{DID_WEB_BASE_URL} does not spell its host the way a DID does; write it as \
             {}://{host}{port}",
            url.scheme()
        );
    }
    // The host as it was written, because the DID keeps its capitals. The scheme from the
    // parser, because `did_for` takes only a lower-case one off.
    Ok(format!("{}://{authority}", url.scheme()))
}

/// `value` as an absolute `http` or `https` URL with a host, and with no credentials,
/// query or fragment. A refusal names the variable, `name`.
fn parse_http_url(name: &str, value: &str) -> Result<url::Url> {
    let shown = shown_without_secrets(value);
    let url = url::Url::parse(value).with_context(|| {
        format!("{name} is not an absolute URL, such as https://example.com: {shown}")
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        anyhow::bail!("{name} must be an http or https URL: {shown}");
    }
    if url.host_str().is_none_or(str::is_empty) {
        anyhow::bail!("{name} names no host: {shown}");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("{name} must not carry credentials: {shown}");
    }
    if url.query().is_some() || url.fragment().is_some() {
        anyhow::bail!("{name} must not carry a query or fragment (not shown): {shown}");
    }
    Ok(url)
}

/// A rejected value, fit to print: without its credentials, query and fragment.
///
/// Not at all where a password may be anywhere else: in a value that is no URL with a
/// host, and in one with an `@` where a parser sees a path, a query or a fragment.
fn shown_without_secrets(value: &str) -> String {
    let has_at = |part: &str| part.contains('@') || part.contains("%40");
    let shown = url::Url::parse(value).ok().and_then(|url| {
        let after_host = [Some(url.path()), url.query(), url.fragment()];
        if after_host.into_iter().flatten().any(has_at) {
            return None;
        }
        let host = url.host_str()?;
        let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
        Some(format!("{}://{host}{port}{}", url.scheme(), url.path()))
    });
    shown.unwrap_or_else(|| "(not shown, because it may hold a secret)".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn userinfo_is_stripped_but_the_target_is_kept() {
        assert_eq!(
            redact_url_credentials("postgres://odal_app:s3cr3t@db.internal:5432/odal"),
            "postgres://db.internal:5432/odal"
        );
        assert_eq!(
            redact_url_credentials("redis://:s3cr3t@host:6379"),
            "redis://host:6379"
        );
    }

    #[test]
    fn a_password_containing_an_at_sign_does_not_leak() {
        // Splitting on the FIRST `@` would emit `p@ss@host`, publishing part of
        // the password. The last `@` is the userinfo delimiter.
        let out = redact_url_credentials("postgres://user:p@ssw@rd@host:5432/db");
        assert_eq!(out, "postgres://host:5432/db");
        assert!(!out.contains("ssw"), "password fragment survived: {out}");
    }

    #[test]
    fn a_url_without_credentials_is_unchanged() {
        assert_eq!(
            redact_url_credentials("postgres://host:5432/odal"),
            "postgres://host:5432/odal"
        );
        assert_eq!(
            redact_url_credentials("nats://localhost:4222"),
            "nats://localhost:4222"
        );
    }

    /// PostgreSQL URLs may name the user and the password in the query, and `sqlx` reads
    /// them there.
    #[test]
    fn a_password_in_the_query_does_not_leak() {
        for url in [
            "postgres://db.internal:5432/odal?user=odal_app&password=s3cr3t",
            "postgres://db.internal:5432/odal?password=s3%40cr3t&sslmode=require",
            "postgres://odal_app:s3cr3t@db.internal:5432/odal?password=s3cr3t#s3cr3t",
        ] {
            assert_eq!(
                redact_url_credentials(url),
                "postgres://db.internal:5432/odal",
                "{url}"
            );
        }
    }

    /// Which of the two an `@` after the authority belongs to cannot be told, so neither
    /// is shown.
    #[test]
    fn an_at_sign_after_the_authority_hides_the_rest() {
        for url in [
            "postgres://db.internal:5432/odal?password=s3@cr3t",
            "postgres://odal_app:12?s3cr3t@db.internal:5432/odal",
            "postgres://odal_app:s3/cr3t@db.internal:5432/odal",
        ] {
            assert_eq!(
                redact_url_credentials(url),
                "postgres://[redacted]",
                "{url}"
            );
        }
    }

    /// A value with no `@` at all is returned untouched, whether or not it
    /// looks like a URL.
    #[test]
    fn a_value_with_no_userinfo_is_left_alone() {
        assert_eq!(redact_url_credentials("not-a-url"), "not-a-url");
    }

    /// With no `://`, `scheme_end` is 0, so everything up to the last `@` is
    /// treated as userinfo and dropped — `user@host` becomes `host`.
    ///
    /// Asserted because it is easy to read the guard as leaving schemeless
    /// input alone, which it does not. It errs toward removing too much rather
    /// than too little, so no credential escapes either way; every real caller
    /// passes a schemed connection URL.
    #[test]
    fn a_schemeless_value_is_redacted_up_to_the_last_at() {
        assert_eq!(redact_url_credentials("user@host"), "host");
        assert_eq!(redact_url_credentials("user:pw@host"), "host");
    }

    /// No value means no carrier anyone can scan, so there is nothing to fall
    /// back to — and the refusal has to say which variable, and why.
    #[test]
    fn an_absent_or_blank_resolver_base_url_is_refused_by_name() {
        for raw in [None, Some(""), Some("   ")] {
            let msg = parse_resolver_base_url(raw).unwrap_err().to_string();
            assert!(msg.contains(RESOLVER_BASE_URL), "{msg}");
            assert!(msg.contains("no default"), "{msg}");
        }
    }

    /// `localhost:8003` parses as a URL whose *scheme* is `localhost`, so the
    /// scheme check is what refuses the most likely typo rather than signing a
    /// relative-looking carrier into every passport.
    #[test]
    fn a_resolver_base_url_that_is_not_http_is_refused() {
        for raw in [
            "localhost:8003",
            "ftp://resolver.example",
            "/dpp",
            "file:///tmp/resolver",
        ] {
            assert!(parse_resolver_base_url(Some(raw)).is_err(), "{raw}");
        }
    }

    #[test]
    fn a_resolver_base_url_carrying_credentials_a_query_or_a_fragment_is_refused() {
        for raw in [
            "https://user:pw@resolver.example",
            "https://user@resolver.example",
            "https://:pw@resolver.example",
            "https://resolver.example/?tenant=a",
            "https://resolver.example/#top",
        ] {
            assert!(parse_resolver_base_url(Some(raw)).is_err(), "{raw}");
        }
    }

    /// A refusal is a startup error, so it lands in logs. Every path that
    /// echoes the value must leave out a password or a query token — including
    /// the refusals that are about something else entirely (here, the scheme).
    #[test]
    fn a_refused_resolver_base_url_never_echoes_its_secrets() {
        for raw in [
            "ftp://user:s3cret@resolver.example",
            "https://user:s3cret@resolver.example",
            "https://resolver.example/?token=s3cret",
            "https://resolver.example/#s3cret",
            "not a url with user:s3cret@",
        ] {
            let msg = parse_resolver_base_url(Some(raw)).unwrap_err().to_string();
            assert!(!msg.contains("s3cret"), "{raw} leaked into: {msg}");
            assert!(msg.contains(RESOLVER_BASE_URL), "{msg}");
        }
    }

    /// Read from the environment, and checked the same way.
    #[test]
    #[serial_test::serial]
    fn the_resolver_base_url_comes_from_the_environment() {
        // Sound: every test here that changes the environment is serial.
        unsafe { std::env::set_var(RESOLVER_BASE_URL, "https://resolver.example/") };
        let read = resolver_base_url();
        unsafe { std::env::remove_var(RESOLVER_BASE_URL) };
        assert_eq!(read.unwrap(), "https://resolver.example");
        assert!(resolver_base_url().is_err());
    }

    /// What is left of the value has to say which one it was.
    #[test]
    fn a_refused_resolver_base_url_is_shown_without_what_it_may_not_carry() {
        for (raw, shown) in [
            (
                "ftp://user:s3cret@resolver.example/dpp",
                "ftp://resolver.example/dpp",
            ),
            (
                "https://resolver.example/a?token=s3cret",
                "https://resolver.example/a",
            ),
            (
                "https://resolver.example/b#s3cret",
                "https://resolver.example/b",
            ),
        ] {
            let msg = parse_resolver_base_url(Some(raw)).unwrap_err().to_string();
            assert!(msg.ends_with(&format!(": {shown}")), "{msg}");
        }
    }

    /// Both consumers join paths onto the value, and the GTIN redirect used it
    /// as-is — so a trailing `/` is dropped here, once, rather than by each.
    #[test]
    fn a_resolver_base_url_is_returned_without_a_trailing_slash() {
        assert_eq!(
            parse_resolver_base_url(Some(" http://localhost:8003/ ")).unwrap(),
            "http://localhost:8003"
        );
        assert_eq!(
            parse_resolver_base_url(Some("https://dpp.example.com/resolve/")).unwrap(),
            "https://dpp.example.com/resolve"
        );
    }

    #[test]
    fn a_did_web_base_url_with_a_path_is_refused_and_shown() {
        for raw in [
            "https://example.com/operators/acme",
            "https://example.com/operators/acme/",
            "https://example.com:8443/a",
            "https://example.com//",
        ] {
            let msg = parse_did_web_base_url(Some(raw)).unwrap_err().to_string();
            assert!(msg.contains(DID_WEB_BASE_URL), "{msg}");
            assert!(msg.contains("must not carry a path"), "{msg}");
            assert!(msg.ends_with(&format!(": {raw}")), "{msg}");
        }
    }

    #[test]
    fn a_did_web_base_url_is_an_origin_without_its_trailing_slash() {
        for (raw, origin) in [
            ("https://node.example.com", "https://node.example.com"),
            (" https://node.example.com/ ", "https://node.example.com"),
            (
                "https://node.example.com:8443",
                "https://node.example.com:8443",
            ),
            ("http://localhost:8001", "http://localhost:8001"),
            // The DID keeps the host as it is written, and a port that is the default.
            ("https://Node.example.com", "https://Node.example.com"),
            (
                "https://node.example.com:443",
                "https://node.example.com:443",
            ),
            // `did_for` takes a scheme off only in lower case.
            ("HTTPS://node.example.com", "https://node.example.com"),
            // This one resolves, so a node that has it keeps its DID.
            (
                "https://node.example.com:08443",
                "https://node.example.com:08443",
            ),
            ("http://[::1]:8001", "http://[::1]:8001"),
        ] {
            assert_eq!(parse_did_web_base_url(Some(raw)).unwrap(), origin);
        }
    }

    /// A blank value made the DID `did:web:`, which names nobody.
    #[test]
    fn an_absent_or_blank_did_web_base_url_is_refused_by_name() {
        for raw in [None, Some(""), Some("   ")] {
            let msg = parse_did_web_base_url(raw).unwrap_err().to_string();
            assert!(
                msg.starts_with("missing required env var: DID_WEB_BASE_URL"),
                "{msg}"
            );
        }
    }

    #[test]
    fn a_did_web_base_url_is_held_to_the_rules_of_the_resolver_s() {
        for raw in [
            "node.example.com",
            "localhost:8001",
            "ftp://node.example.com",
            "https://user:s3cret@node.example.com",
            "https://node.example.com/?token=s3cret",
            "https://node.example.com/a#s3cret",
        ] {
            let msg = parse_did_web_base_url(Some(raw)).unwrap_err().to_string();
            assert!(msg.contains(DID_WEB_BASE_URL), "{msg}");
            assert!(!msg.contains(RESOLVER_BASE_URL), "{msg}");
            assert!(!msg.contains("s3cret"), "{raw} leaked into: {msg}");
        }
    }

    /// A URL parser reads each of these as a plain host, and the DID is made of the text:
    /// it would name another host than the one the parser sees, or none at all.
    #[test]
    fn a_did_web_base_url_a_parser_would_put_right_is_refused() {
        for raw in [
            "https://example.com/.",
            "https://example.com/a/..",
            "https://example.com\\",
            "https:example.com",
            "https:///example.com",
            "https://example.com:",
            "https://exa\tmple.com",
            "https://ex%61mple.com",
            "https://b\u{fc}cher.example",
            "https://127.1",
        ] {
            assert!(parse_did_web_base_url(Some(raw)).is_err(), "{raw:?}");
        }
    }

    /// The way to write it is in the message, where there is one.
    #[test]
    fn a_did_web_base_url_with_another_spelling_of_its_host_is_told_the_right_one() {
        for port in ["", ":443", ":8443"] {
            let raw = format!("https://b\u{fc}cher.example{port}");
            let msg = parse_did_web_base_url(Some(&raw)).unwrap_err().to_string();
            let told = format!("write it as https://xn--bcher-kva.example{port}");
            assert!(msg.ends_with(&told), "{msg}");
        }
    }

    /// Where a password ends cannot always be told, and then nothing is shown.
    #[test]
    fn a_refused_address_never_echoes_what_may_be_a_password() {
        for raw in [
            "https://example.com/?mail=a@s3cret",
            "https://example.com/#a@s3cret",
            "https://user:p?s3cret@example.com",
            "https://user:s3cret#p@example.com",
            "user:s3cret@example.com",
            "s3cret?a@example.com",
            // The `@` spelled out, a `/` in the password, and no host to be seen.
            "https://user:s3cret%40example.com",
            "https://user%3As3cret%40example.com",
            "https://user/s3cret@example.com",
            "https://user/s3cret%40example.com/a",
            "user:s3cret",
            "s3cret",
        ] {
            // The resolver's address may have a path, so not all of these are refused there.
            let refused = [
                Some(parse_did_web_base_url(Some(raw)).unwrap_err()),
                parse_resolver_base_url(Some(raw)).err(),
            ];
            for msg in refused.into_iter().flatten().map(|e| e.to_string()) {
                assert!(!msg.contains("s3cret"), "{raw} leaked into: {msg}");
            }
        }
    }
}
