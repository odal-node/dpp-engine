//! SSRF guard for operator-configured outbound URLs (webhooks).
//!
//! Two layers, shared by both the create handler and the delivery drain:
//!
//! - [`validate_webhook_url`] — synchronous, create-time. Requires `https`,
//!   rejects IP-literal hosts in non-public ranges. Fast-fails obvious mistakes.
//! - [`assert_public_target`] — asynchronous, fetch-time. Requires `https` and
//!   **re-resolves** the host at the moment of the request, which is the
//!   authoritative check (it catches a hostname that resolves to an internal
//!   address, and DNS-rebinding between validation and use). Every outbound
//!   fetch to a target this node did not choose must go through it.
//! - [`ip_is_disallowed`] — the range predicate the two above share.
//!
//! `allow_private` opts out of the range check and admits plain `http` beside
//! `https`: this node is single-tenant, so a self-hosting operator may
//! legitimately deliver to their *own* internal receiver. It defaults off (the
//! Odal-hosted tier must never proxy into the metadata endpoint or Odal's
//! network); operators enable it explicitly.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

/// Validate an operator-supplied webhook URL at creation time. Returns the
/// normalised URL string on success, or a human-readable rejection reason.
///
/// When `allow_private` is true the address-range check is skipped (see module
/// docs) and plain `http` is accepted beside `https`. No other scheme is.
pub fn validate_webhook_url(raw: &str, allow_private: bool) -> Result<String, String> {
    let url = Url::parse(raw).map_err(|e| format!("invalid URL: {e}"))?;
    // `Host` parses IP literals correctly (including bracketed IPv6 like `[::1]`,
    // which `host_str()` returns with brackets and so would never parse as an IP).
    let host = url.host().ok_or("webhook URL has no host")?;
    // Trust opt-in: a self-hoster delivering to their own internal network may
    // use a private host and/or plain http — skip the range guard.
    //
    // The scheme is still checked. This branch used to return before any scheme
    // check, so it stored `file:`, `ftp:` or any scheme with a host: a target the
    // drain's HTTP client refuses, and for `file:` one that read back with no host
    // (`file://h//z:/` was stored as `file://h/z:/`, which this function then
    // refused). The `url_guard` fuzz target found it.
    if allow_private {
        if !matches!(url.scheme(), "http" | "https") {
            return Err("webhook URL must use http or https".into());
        }
        return Ok(url.to_string());
    }
    if url.scheme() != "https" {
        return Err("webhook URL must use https".into());
    }
    let disallowed = match host {
        Host::Ipv4(ip) => ip_is_disallowed(IpAddr::V4(ip)),
        Host::Ipv6(ip) => ip_is_disallowed(IpAddr::V6(ip)),
        // A hostname can't be range-checked without resolving; the delivery-time
        // DNS re-check (in the node drain) is the authoritative guard for those.
        Host::Domain(_) => false,
    };
    if disallowed {
        return Err("webhook URL host is a non-public address".into());
    }
    Ok(url.to_string())
}

fn host_is_internal_name(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || [".local", ".internal", ".localdomain", ".home.arpa"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
}

/// Validate the shape of a public outbound `https` URL, rejecting IP literals
/// in non-public ranges and host names known to be internal. DNS resolution is
/// still checked at fetch time, so this cannot identify other names that resolve
/// internally. Unlike [`validate_webhook_url`], there is no `allow_private`
/// opt-out.
pub fn validate_public_https_url(raw: &str) -> Result<String, String> {
    let url = Url::parse(raw).map_err(|e| format!("invalid URL: {e}"))?;
    let host = url.host().ok_or("URL has no host")?;
    if url.scheme() != "https" {
        return Err("URL must use https".into());
    }
    let disallowed = match host {
        Host::Ipv4(ip) => ip_is_disallowed(IpAddr::V4(ip)),
        Host::Ipv6(ip) => ip_is_disallowed(IpAddr::V6(ip)),
        Host::Domain(domain) => host_is_internal_name(domain),
    };
    if disallowed {
        return Err("URL host is a non-public address".into());
    }
    Ok(url.to_string())
}

/// Fetch-time SSRF check: require `https`, then **resolve the host now** and
/// refuse if any answer is a non-public address.
///
/// This is the authoritative DNS guard: the synchronous public URL validator
/// rejects known-internal names but cannot tell where another name resolves;
/// webhook validation does not resolve names and may opt out of the range check
/// entirely.
///
/// # This alone does not close DNS rebinding
///
/// It resolves, approves, and discards the answer — and the caller then hands
/// the *URL* to a client, which resolves the name again to connect. Two
/// resolutions, nothing binding them, so a zero-TTL record alternating a public
/// and an internal answer passes here and connects there.
///
/// Use [`resolve_public_target`] instead when about to open a connection: it
/// returns the addresses it approved so the client can be pinned to them. This
/// function remains for callers that only need the verdict.
pub async fn assert_public_target(url_str: &str) -> Result<(), String> {
    resolve_public_target(url_str).await.map(|_| ())
}

/// What [`resolve_public_target`] proved about a target.
///
/// Carries the **addresses it checked**, which is the part that makes the check
/// binding rather than advisory — see the type's own docs and
/// [`crate::outbound`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedTarget {
    /// The host as it appeared in the URL: a domain name, or an IP literal
    /// rendered back to a string.
    pub host: String,
    /// The port the connection will use.
    pub port: u16,
    /// Every address the host resolved to, all of them checked and allowed.
    ///
    /// Handing these to the client — rather than letting it resolve the name a
    /// second time — is what closes the window between the check and the
    /// connection. Without it, a zero-TTL record alternating a public and an
    /// internal answer passes the check and connects to the internal one.
    pub addrs: Vec<std::net::SocketAddr>,
}

impl CheckedTarget {
    /// True when the host was an IP literal, so there was no name to rebind and
    /// pinning buys nothing.
    #[must_use]
    pub fn is_literal(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
    }
}

/// Fetch-time SSRF check that **returns the addresses it approved**.
///
/// [`assert_public_target`] is this with the answer discarded, kept because most
/// callers only need the yes/no. A caller that is about to open a connection
/// should use this one and pin the result, because a check whose answer is
/// thrown away only constrains a resolution nobody makes.
///
/// # Errors
/// A human-readable reason when the scheme is not `https`, the URL has no host,
/// resolution fails, the name resolves to nothing, or any resolved address is
/// non-public. Every address is checked, not just the first — a name resolving
/// to one public and one internal address is refused.
pub async fn resolve_public_target(url_str: &str) -> Result<CheckedTarget, String> {
    let url = Url::parse(url_str).map_err(|e| format!("invalid URL: {e}"))?;
    if url.scheme() != "https" {
        return Err("scheme is not https".into());
    }
    let port = url.port_or_known_default().unwrap_or(443);
    // `Host` parses IP literals correctly, including bracketed IPv6.
    match url.host().ok_or("no host")? {
        Host::Ipv4(ip) => {
            reject_if_disallowed(IpAddr::V4(ip))?;
            Ok(CheckedTarget {
                host: ip.to_string(),
                port,
                addrs: vec![std::net::SocketAddr::from((ip, port))],
            })
        }
        Host::Ipv6(ip) => {
            reject_if_disallowed(IpAddr::V6(ip))?;
            Ok(CheckedTarget {
                host: ip.to_string(),
                port,
                addrs: vec![std::net::SocketAddr::from((ip, port))],
            })
        }
        Host::Domain(host) => {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| format!("DNS resolution failed: {e}"))?
                .collect();
            if addrs.is_empty() {
                return Err("host did not resolve".into());
            }
            for addr in &addrs {
                reject_if_disallowed(addr.ip())?;
            }
            Ok(CheckedTarget {
                host: host.to_owned(),
                port,
                addrs,
            })
        }
    }
}

fn reject_if_disallowed(ip: IpAddr) -> Result<(), String> {
    if ip_is_disallowed(ip) {
        Err(format!("host is a non-public address ({ip})"))
    } else {
        Ok(())
    }
}

/// Every IPv4 range that is not a public destination, as its first address and the
/// length of its prefix.
///
/// These are the ranges the IANA IPv4 Special-Purpose Address Registry does not mark
/// as globally reachable, with multicast, the space reserved for later use, and two
/// small exceptions left in: `192.0.0.9` and `192.0.0.10` are reachable, but only as
/// anycast addresses of a protocol.
const NOT_PUBLIC_V4: &[(Ipv4Addr, u32)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),       // "this network"
    (Ipv4Addr::new(10, 0, 0, 0), 8),      // private
    (Ipv4Addr::new(100, 64, 0, 0), 10),   // carrier-grade NAT (RFC 6598)
    (Ipv4Addr::new(127, 0, 0, 0), 8),     // loopback
    (Ipv4Addr::new(169, 254, 0, 0), 16),  // link-local, with the metadata address
    (Ipv4Addr::new(172, 16, 0, 0), 12),   // private
    (Ipv4Addr::new(192, 0, 0, 0), 24),    // protocol assignments
    (Ipv4Addr::new(192, 0, 2, 0), 24),    // documentation
    (Ipv4Addr::new(192, 88, 99, 0), 24),  // 6to4 relays, withdrawn
    (Ipv4Addr::new(192, 168, 0, 0), 16),  // private
    (Ipv4Addr::new(198, 18, 0, 0), 15),   // benchmarking
    (Ipv4Addr::new(198, 51, 100, 0), 24), // documentation
    (Ipv4Addr::new(203, 0, 113, 0), 24),  // documentation
    (Ipv4Addr::new(224, 0, 0, 0), 4),     // multicast
    (Ipv4Addr::new(240, 0, 0, 0), 4),     // reserved, with the broadcast address
];

/// The only IPv6 space allocated to public hosts. Loopback, unique-local, link-local,
/// site-local, multicast and what is not allocated at all are outside it.
const GLOBAL_UNICAST_V6: (Ipv6Addr, u32) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);

/// The ranges inside [`GLOBAL_UNICAST_V6`] that are not a public destination, from the
/// IANA IPv6 Special-Purpose Address Registry.
const NOT_PUBLIC_V6: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23), // protocol assignments, Teredo
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32), // documentation
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16), // 6to4, which carries an IPv4 address
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20), // documentation
];

/// The IPv6 forms that stand for the IPv4 address in their last 32 bits: `::ffff:a.b.c.d`,
/// and NAT64 (RFC 6052), which is how a host without IPv4 reaches one.
const CARRIES_V4: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
];

/// True if `ip` must never be an outbound target: any address that is not a public
/// host, such as loopback, a private network, or the cloud metadata address.
///
/// Decided from the tables above and not from the predicates of the standard library,
/// which name single ranges and left several out.
#[must_use]
pub fn ip_is_disallowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_is_disallowed(v4),
        IpAddr::V6(v6) => {
            let within = |range: &(Ipv6Addr, u32)| v6_is_in(v6, *range);
            if CARRIES_V4.iter().any(within) {
                let [.., a, b, c, d] = v6.octets();
                return v4_is_disallowed(Ipv4Addr::new(a, b, c, d));
            }
            !within(&GLOBAL_UNICAST_V6) || NOT_PUBLIC_V6.iter().any(within)
        }
    }
}

fn v4_is_disallowed(ip: Ipv4Addr) -> bool {
    NOT_PUBLIC_V4
        .iter()
        .any(|(first, prefix)| (ip.to_bits() ^ first.to_bits()) >> (32 - prefix) == 0)
}

fn v6_is_in(ip: Ipv6Addr, (first, prefix): (Ipv6Addr, u32)) -> bool {
    (ip.to_bits() ^ first.to_bits()) >> (128 - prefix) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 198.18.0.0/15 is benchmarking space, not a public destination. It was
    /// once accepted, and a webhook could then name an internal network range.
    #[test]
    fn the_benchmarking_range_is_not_a_public_destination() {
        assert!(ip_is_disallowed("198.18.0.1".parse().unwrap()));
        assert!(ip_is_disallowed("198.19.255.255".parse().unwrap()));
        assert!(!ip_is_disallowed("198.20.0.1".parse().unwrap()));
        assert!(!ip_is_disallowed("198.17.255.255".parse().unwrap()));
    }

    #[test]
    fn rejects_non_https_and_private_literals() {
        assert!(validate_webhook_url("http://example.com/hook", false).is_err());
        assert!(validate_webhook_url("https://127.0.0.1/hook", false).is_err());
        assert!(validate_webhook_url("https://10.0.0.5/hook", false).is_err());
        assert!(validate_webhook_url("https://169.254.169.254/latest/meta-data", false).is_err());
        assert!(validate_webhook_url("https://[::1]/hook", false).is_err());
        assert!(validate_webhook_url("https://example.com/hook", false).is_ok());
    }

    #[test]
    fn public_https_url_is_strict_with_no_private_opt_out() {
        assert!(validate_public_https_url("https://id.odal-node.io/dpp/x").is_ok());
        assert!(validate_public_https_url("http://id.odal-node.io/dpp/x").is_err());
        assert!(validate_public_https_url("https://127.0.0.1/dpp/x").is_err());
        assert!(validate_public_https_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_public_https_url("https://[::1]/dpp/x").is_err());
        assert!(validate_public_https_url("not a url").is_err());
    }

    #[test]
    fn public_https_url_rejects_known_internal_names() {
        for host in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "printer.localhost",
            "printer.localhost.",
            "printer.local",
            "printer.local.",
            "node.internal",
            "node.internal.",
            "host.localdomain",
            "host.localdomain.",
            "router.home.arpa",
            "router.home.arpa.",
        ] {
            let url = format!("https://{host}/x");
            assert!(
                validate_public_https_url(&url).is_err(),
                "known-internal host {host} must be refused"
            );
        }

        for url in [
            "https://example.com/x",
            "https://notlocalhost.example/x",
            "https://my.local.example/x",
        ] {
            assert!(
                validate_public_https_url(url).is_ok(),
                "{url} must be accepted"
            );
        }
    }

    /// The fetch-time guard refuses the same address ranges as the literal
    /// checks, and refuses plain http. `localhost` is the case the literal
    /// guards miss — it is a *name*, so only the resolving check catches it.
    #[tokio::test]
    async fn fetch_time_guard_refuses_internal_targets() {
        for url in [
            "http://example.com/.well-known/did.json",
            "https://127.0.0.1/.well-known/did.json",
            "https://[::1]/.well-known/did.json",
            "https://10.0.0.5/.well-known/did.json",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost:8080/.well-known/did.json",
            "not a url",
        ] {
            assert!(
                assert_public_target(url).await.is_err(),
                "{url} must be refused"
            );
        }
    }

    /// A name that does not resolve is refused rather than passed through — the
    /// guard fails closed on a DNS failure.
    #[tokio::test]
    async fn fetch_time_guard_refuses_an_unresolvable_host() {
        assert!(
            assert_public_target("https://nonexistent.invalid/.well-known/did.json")
                .await
                .is_err()
        );
    }

    #[test]
    fn allow_private_permits_internal_and_non_https_targets() {
        assert!(validate_webhook_url("https://10.0.0.5/hook", true).is_ok());
        assert!(validate_webhook_url("http://10.0.0.5/hook", true).is_ok());
        // A malformed URL is still rejected even in trust mode.
        assert!(validate_webhook_url("not a url", true).is_err());
    }

    /// Trust mode admits plain http, and no scheme a delivery cannot use.
    /// `file://h//z:/` is the `url_guard` fuzz target's finding: it used to be
    /// accepted and stored as `file://h/z:/`, which has no host when read back.
    #[test]
    fn trust_mode_refuses_a_scheme_no_delivery_can_use() {
        for raw in [
            "file://h//z:/",
            "file://receiver.internal/hook",
            "ftp://10.0.0.5/hook",
            "gopher://10.0.0.5/hook",
        ] {
            assert_eq!(
                validate_webhook_url(raw, true),
                Err("webhook URL must use http or https".to_owned()),
                "{raw}"
            );
        }
    }

    /// The webhook service stores the URL this returns, and the drain parses it
    /// again, so the stored form must check the same the second time. Each of
    /// these is rewritten by normalisation.
    #[test]
    fn a_stored_webhook_url_checks_the_same_when_read_back() {
        for raw in [
            "HTTPS://Example.COM:443/a/../hook?x=1#f",
            "http://10.0.0.5:8080/a/./b//hook",
            "https://[0:0:0:0:0:ffff:a00:5]/hook",
        ] {
            let stored = validate_webhook_url(raw, true).expect(raw);
            assert_ne!(stored, raw, "normalisation left {raw} as it was");
            assert_eq!(
                validate_webhook_url(&stored, true),
                Ok(stored.clone()),
                "{raw} was stored as {stored}"
            );
        }
    }

    /// Each range ends where it should: its first and last address are refused, and the
    /// address before and after it is allowed where no other range begins there.
    #[test]
    fn each_refused_range_ends_where_the_registry_ends_it() {
        // First, last, whether the neighbour before is public, and the one after.
        for (first, last, before, after) in [
            ("0.0.0.0", "0.255.255.255", false, true),
            ("10.0.0.0", "10.255.255.255", true, true),
            ("100.64.0.0", "100.127.255.255", true, true),
            ("127.0.0.0", "127.255.255.255", true, true),
            ("169.254.0.0", "169.254.255.255", true, true),
            ("172.16.0.0", "172.31.255.255", true, true),
            ("192.0.0.0", "192.0.0.255", true, true),
            ("192.0.2.0", "192.0.2.255", true, true),
            ("192.88.99.0", "192.88.99.255", true, true),
            ("192.168.0.0", "192.168.255.255", true, true),
            ("198.18.0.0", "198.19.255.255", true, true),
            ("198.51.100.0", "198.51.100.255", true, true),
            ("203.0.113.0", "203.0.113.255", true, true),
            // Multicast runs into the reserved space, and that to the last address.
            ("224.0.0.0", "239.255.255.255", true, false),
            ("240.0.0.0", "255.255.255.255", false, false),
        ] {
            let bits = |ip: &str| ip.parse::<Ipv4Addr>().unwrap().to_bits();
            let refused = |bits: u32| ip_is_disallowed(Ipv4Addr::from_bits(bits).into());
            assert!(refused(bits(first)), "{first}");
            assert!(refused(bits(last)), "{last}");
            if let Some(ip) = bits(first).checked_sub(1) {
                assert_eq!(!refused(ip), before, "before {first}");
            }
            if let Some(ip) = bits(last).checked_add(1) {
                assert_eq!(!refused(ip), after, "after {last}");
            }
        }
    }

    /// Public IPv6 is `2000::/3` without four ranges, so an address nobody has thought
    /// of is refused, and one of those four is refused although it lies inside.
    #[test]
    fn only_allocated_ipv6_outside_the_special_ranges_is_public() {
        for ip in [
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", // the last before 2000::/3
            "4000::",                                  // the first after it
            "100::1",                                  // discard only
            "5f00::1",                                 // segment routing
            "fec0::1",                                 // site-local, withdrawn
            "64:ff9b:1::1",                            // NAT64 for local use
            "2001::1",                                 // Teredo
            "2001:1ff:ffff::1",
            "2001:db8::1",
            "2002:808:808::1", // 6to4, even of a public IPv4 address
            "3fff:fff::1",
            "::7f00:1", // 127.0.0.1 in the withdrawn compatible form
        ] {
            assert!(ip_is_disallowed(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "2000::1",
            "2001:200::1",
            "2001:db7::1",
            "2001:db9::1",
            "2003::1",
            "3fff:1000::1",
            "2a00:1450:4001:82a::200e",
        ] {
            assert!(!ip_is_disallowed(ip.parse().unwrap()), "{ip}");
        }
    }

    /// An IPv6 form that stands for an IPv4 address is judged as that address. NAT64
    /// has to stay open for the public ones: on a network without IPv4 it is how every
    /// receiver that has only IPv4 resolves.
    #[test]
    fn an_ipv4_address_inside_an_ipv6_one_is_judged_as_itself() {
        for prefix in ["::ffff:", "64:ff9b::"] {
            for (v4, refused) in [
                ("127.0.0.1", true),
                ("169.254.169.254", true),
                ("10.0.0.1", true),
                ("240.0.0.1", true),
                ("8.8.8.8", false),
            ] {
                let ip: IpAddr = format!("{prefix}{v4}").parse().unwrap();
                assert_eq!(ip_is_disallowed(ip), refused, "{ip}");
            }
        }
    }

    #[test]
    fn range_predicate_covers_the_usual_suspects() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "255.255.255.255",
            "192.0.2.1",
            "224.0.0.1",
            "::",
            "::1",
            "ff02::1",
            "fe80::1",
            "fc00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(
                ip_is_disallowed(ip.parse().unwrap()),
                "{ip} should be disallowed"
            );
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            // Beside the shared address space, and with its second byte only.
            "100.63.255.255",
            "100.128.0.1",
            "8.64.0.1",
            "2606:4700:4700::1111",
        ] {
            assert!(
                !ip_is_disallowed(ip.parse().unwrap()),
                "{ip} should be allowed"
            );
        }
    }

    use proptest::prelude::*;

    proptest! {
        /// For every IPv4 literal, `validate_webhook_url` rejects iff the address
        /// is in a disallowed range — the two guards can never disagree.
        #[test]
        fn validate_agrees_with_range_predicate_v4(
            a in any::<u8>(), b in any::<u8>(), c in any::<u8>(), d in any::<u8>()
        ) {
            let ip = Ipv4Addr::new(a, b, c, d);
            let disallowed = ip_is_disallowed(IpAddr::V4(ip));
            let rejected = validate_webhook_url(&format!("https://{ip}/hook"), false).is_err();
            prop_assert_eq!(rejected, disallowed);
        }

        /// Same invariant for IPv6 literals (the bracketed form that once slipped
        /// past a naive `host_str().parse()` check).
        #[test]
        fn validate_agrees_with_range_predicate_v6(
            segs in proptest::array::uniform8(any::<u16>())
        ) {
            let ip = Ipv6Addr::from(segs);
            let disallowed = ip_is_disallowed(IpAddr::V6(ip));
            let rejected = validate_webhook_url(&format!("https://[{ip}]/hook"), false).is_err();
            prop_assert_eq!(rejected, disallowed);
        }
    }
}
