//! What the resolver reads from its environment.
//!
//! One test in a file of its own, so in a process of its own: it changes the environment,
//! which is only sound while no other thread reads it.

use dpp_resolver::config::Config;

const READ: [&str; 8] = [
    "REDIS_URL",
    "RESOLVER_BASE_URL",
    "CACHE_TTL_SECS",
    "RESOLVER_PORT",
    "PORT",
    "LOG_LEVEL",
    "METRICS_ADDR",
    "RATE_LIMIT_RPM",
];

fn read_with(set: &[(&str, &str)]) -> anyhow::Result<Config> {
    for name in READ {
        // SAFETY: the only test in this process, and it starts no thread.
        unsafe { std::env::remove_var(name) };
    }
    for (name, value) in set {
        // SAFETY: as above.
        unsafe { std::env::set_var(name, value) };
    }
    Config::from_env()
}

#[test]
fn the_resolver_starts_from_two_settings_and_keeps_its_metrics_private() {
    let needed = [
        ("REDIS_URL", "redis://cache:6379"),
        ("RESOLVER_BASE_URL", "https://id.example.com/"),
    ];
    let config = read_with(&needed).expect("the two are enough");
    assert_eq!(config.redis_url, "redis://cache:6379");
    assert_eq!(config.resolver_base_url, "https://id.example.com");
    assert_eq!(config.cache_ttl_secs, 30);
    assert_eq!(config.port, 8003);
    assert_eq!(config.rate_limit_rpm, 120);
    assert_eq!(config.metrics_addr.as_deref(), Some("127.0.0.1:9101"));

    for (given, served_at) in [
        ("10.0.0.5:9101", Some("10.0.0.5:9101")),
        ("", None),
        (" ", None),
    ] {
        let config = read_with(&[needed[0], needed[1], ("METRICS_ADDR", given)]).expect("settings");
        assert_eq!(config.metrics_addr.as_deref(), served_at, "{given:?}");
    }

    for (left, missing) in [(needed[1], "REDIS_URL"), (needed[0], "RESOLVER_BASE_URL")] {
        let refusal = read_with(&[left]).expect_err("it is required").to_string();
        assert!(refusal.contains(missing), "{refusal}");
    }
}
