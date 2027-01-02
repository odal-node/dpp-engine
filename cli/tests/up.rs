//! `odal up` ends when the node is up, or says why it is not.
//!
//! A stand-in for `docker` on the PATH describes the containers, and a local server
//! answers for the programs in them.
#![cfg(unix)]

mod helpers;
use helpers::{Run, odal, odal_env, static_server};

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

/// Run `odal up` in a scaffolded install whose `docker` shows `first` when it is asked
/// for the containers, then `later`, and `log` as the log of any of them.
fn up(first: &[Value], later: &[Value], log: &str) -> Run {
    let home = TempDir::new().unwrap();
    let init = odal(home.path(), &["init"]);
    assert_eq!(init.code, 0, "{}", init.output());

    let bin = home.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let lines = |containers: &[Value]| containers.iter().map(|c| format!("{c}\n")).collect();
    let (first, later): (String, String) = (lines(first), lines(later));
    for (name, content) in [("first", first.as_str()), ("later", &later), ("log", log)] {
        std::fs::write(bin.join(name), content).unwrap();
    }
    let docker = bin.join("docker");
    // `ps` before `up` is the check for another install, which finds none.
    std::fs::write(
        &docker,
        r#"#!/bin/sh
here=$(dirname "$0")
case " $* " in
*" up -d "*) touch "$here/started" ;;
*" logs "*) cat "$here/log" ;;
*" ps "*)
    [ -f "$here/started" ] || exit 0
    cat "$here/first"
    cp "$here/later" "$here/first" ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();

    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    odal_env(home.path(), &["up"], &[("PATH", &path)])
}

fn container(service: &str, state: &str, inside: u16, published: u16) -> Value {
    json!({
        "Service": service,
        "Name": format!("odal-node-{service}-1"),
        "State": state,
        "Publishers": [{"URL": "0.0.0.0", "TargetPort": inside, "PublishedPort": published}],
    })
}

/// A server that is ready on `route`, and the port it has on this machine.
fn ready_on(route: &str) -> u16 {
    let origin = static_server(vec![(route.to_owned(), "{}".to_owned())]);
    origin.rsplit(':').next().unwrap().parse().unwrap()
}

/// A migration that ended is no program that stopped, and a service that is not ready at
/// first is asked again.
#[test]
fn it_succeeds_once_the_node_and_the_resolver_are_ready() {
    let node = container("node", "running", 8000, ready_on("/vault/ready"));
    let resolver = container("resolver", "running", 8003, ready_on("/ready"));
    let migrate = json!({"Service": "migrate", "State": "exited", "Publishers": null});
    let created = json!({"Service": "node", "State": "created", "Publishers": null});

    let run = up(
        &[migrate.clone(), created, resolver.clone()],
        &[migrate, node, resolver],
        "",
    );
    assert_eq!(run.code, 0, "{}", run.output());
    assert!(run.output().contains("are ready"), "{}", run.output());
}

/// A node that answers its health check but not its readiness route is not ready, and a
/// container that restarts is one whose program ended.
#[test]
fn it_fails_with_the_reason_when_a_program_does_not_start() {
    let alive_only = container("node", "running", 8000, ready_on("/health"));
    for stopped in ["node", "resolver"] {
        let started = Instant::now();
        let run = up(
            std::slice::from_ref(&alive_only),
            &[json!({"Service": stopped, "State": "restarting", "Publishers": null})],
            "{\"level\":\"INFO\",\"fields\":{\"message\":\"starting\"}}\n\
             {\"level\":\"ERROR\",\"fields\":{\"message\":\"SIGNING_KEY_MISSING: no root key\"}}\n",
        );
        assert_ne!(run.code, 0, "{}", run.output());
        for said in [stopped, "SIGNING_KEY_MISSING: no root key", "odal down"] {
            assert!(
                run.output().contains(said),
                "no {said:?} in {}",
                run.output()
            );
        }
        assert!(!run.output().contains("are ready"), "{}", run.output());
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "waited to the end"
        );
    }
}
