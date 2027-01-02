//! Waiting for a started stack. `docker compose up -d` returns once the containers
//! exist, whatever becomes of the programs in them.

use std::{
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow};
use reqwest::Client;
use serde_json::Value;

use super::infra::compose_command;
use crate::http::local_client;

/// How long the programs may take to answer. A migration is not part of it: compose
/// runs that to its end before it starts the node.
const READY_WITHIN: Duration = Duration::from_secs(120);

/// The services that answer requests, each with its port inside the container and the
/// route that says it is ready.
const SERVED: [(&str, u16, &str); 2] =
    [("node", 8000, "/vault/ready"), ("resolver", 8003, "/ready")];

/// Wait until every service in [`SERVED`] says it is ready.
///
/// # Errors
/// When one of them stops, with the reason it gave in its log, and when one is not
/// ready within [`READY_WITHIN`].
pub(super) async fn wait_until_ready(compose_file: &Path) -> Result<()> {
    let client = local_client();
    let deadline = Instant::now() + READY_WITHIN;
    loop {
        let containers = containers(compose_file)?;
        let mut waiting_for = None;
        for (service, port, route) in SERVED {
            let Some(container) = containers.iter().find(|c| c["Service"] == service) else {
                continue;
            };
            if has_stopped(container) {
                return Err(why_it_stopped(compose_file, service));
            }
            if !is_ready(&client, container, port, route).await {
                waiting_for = Some(service);
            }
        }
        let Some(service) = waiting_for else {
            return Ok(());
        };
        if Instant::now() >= deadline {
            anyhow::bail!(
                "the {service} was started and is not ready after {} seconds. \
                 `odal status` shows how far it is.",
                READY_WITHIN.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// The project's containers as `docker compose ps` describes them, the ended ones too.
fn containers(compose_file: &Path) -> Result<Vec<Value>> {
    let output = compose_command(compose_file)
        .args(["ps", "-a", "--format", "json"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "docker compose ps failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).map_err(Into::into))
        .collect()
}

/// Whether the program in `container` has ended. `restarting` is that too: Docker
/// starts it again after every end, so a program that refuses to start never stays
/// `exited`.
fn has_stopped(container: &Value) -> bool {
    matches!(
        container["State"].as_str(),
        Some("restarting" | "exited" | "dead")
    )
}

/// Whether the service answers on its readiness route. One whose port is not
/// published cannot be asked from here, and its own health check decides.
async fn is_ready(client: &Client, container: &Value, port: u16, route: &str) -> bool {
    let Some(address) = published(container, port) else {
        return container["Health"] == "healthy";
    };
    client
        .get(format!("http://{address}{route}"))
        .send()
        .await
        .is_ok_and(|answer| answer.status().is_success())
}

/// Where this machine reaches `port` of the container.
fn published(container: &Value, port: u16) -> Option<String> {
    let publisher = container["Publishers"]
        .as_array()?
        .iter()
        .find(|p| p["TargetPort"] == port && p["PublishedPort"].as_u64() > Some(0))?;
    let host = match publisher["URL"].as_str()? {
        // Every interface, so the loopback one as well.
        "" | "0.0.0.0" | "::" => "127.0.0.1".to_owned(),
        v6 if v6.contains(':') => format!("[{v6}]"),
        other => other.to_owned(),
    };
    Some(format!("{host}:{}", publisher["PublishedPort"]))
}

fn why_it_stopped(compose_file: &Path, service: &str) -> anyhow::Error {
    let log = compose_command(compose_file)
        .args(["logs", "--no-log-prefix", "--no-color", "--tail", "100"])
        .arg(service)
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    anyhow!(
        "the {service} does not start: {}\n\
         Docker keeps trying until you run `odal down`.",
        last_error(&log).unwrap_or_else(|| "it wrote nothing to its log".to_owned())
    )
}

/// The last error in a program's log: its last `ERROR` line in either log format, and
/// its last line of any kind where it has none.
fn last_error(log: &str) -> Option<String> {
    let log = console::strip_ansi_codes(log);
    let lines = || log.lines().map(str::trim).filter(|line| !line.is_empty());
    lines()
        .rev()
        .find_map(|line| {
            let entry: Value = serde_json::from_str(line).ok()?;
            (entry["level"] == "ERROR").then_some(())?;
            entry["fields"]["message"].as_str().map(str::to_owned)
        })
        .or_else(|| {
            lines()
                .rev()
                .find(|line| line.contains(" ERROR "))
                .map(str::to_owned)
        })
        .or_else(|| lines().next_back().map(str::to_owned))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_last_error_is_found_in_either_log_format() {
        for (log, reason) in [
            (
                "{\"level\":\"ERROR\",\"fields\":{\"message\":\"an earlier start\"}}\n\
                 {\"level\":\"INFO\",\"fields\":{\"message\":\"starting\"}}\n\
                 {\"level\":\"ERROR\",\"fields\":{\"message\":\"SIGNING_KEY_MISSING: root\"}}\n\
                 {\"level\":\"INFO\",\"fields\":{\"message\":\"closing the pool\"}}\n",
                "SIGNING_KEY_MISSING: root",
            ),
            (
                "  2027-01-02T10:00:00Z \u{1b}[31mERROR\u{1b}[0m dpp_common::telemetry: no key\n\
                 \x20   at crates/dpp-common/src/telemetry.rs:33\n",
                "2027-01-02T10:00:00Z ERROR dpp_common::telemetry: no key",
            ),
            // A release before the reason became a log line.
            (
                "{\"level\":\"INFO\",\"fields\":{\"message\":\"starting\"}}\nError: no passphrase\n\n",
                "Error: no passphrase",
            ),
        ] {
            assert_eq!(last_error(log).as_deref(), Some(reason));
        }
        assert_eq!(last_error("\n"), None);
    }

    #[test]
    fn a_service_is_asked_where_this_machine_reaches_it() {
        let on = |url: &str, published: u16| {
            json!({"Publishers": [
                {"URL": "127.0.0.1", "TargetPort": 9101, "PublishedPort": 9101},
                {"URL": url, "TargetPort": 8003, "PublishedPort": published},
            ]})
        };
        for (url, address) in [
            ("0.0.0.0", "127.0.0.1:18003"),
            ("::", "127.0.0.1:18003"),
            ("192.0.2.10", "192.0.2.10:18003"),
            ("::1", "[::1]:18003"),
        ] {
            assert_eq!(published(&on(url, 18003), 8003).as_deref(), Some(address));
        }
        // Exposed and not published, and a container that is not running.
        assert_eq!(published(&on("", 0), 8003), None);
        assert_eq!(published(&json!({"Publishers": null}), 8003), None);
    }

    /// The ports are the ones the shipped compose file gives the two services.
    #[test]
    fn the_ports_are_those_of_the_compose_file() {
        let compose = include_str!("../../../docker/docker-compose.yml");
        for (_, port, _) in SERVED {
            assert!(compose.contains(&format!("}}:{port}\"")), "{port}");
        }
    }
}
