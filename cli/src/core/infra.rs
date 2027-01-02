//! Docker Compose infrastructure actions (up/down/update/status) and install-root discovery.

use std::{
    collections::HashMap,
    fs,
    path::{Component, Path, PathBuf},
    time::Instant,
};

use anyhow::{Context, Result};
use dpp_common::secret;

use super::{
    startup::wait_until_ready,
    types::{ContainerHealth, ServiceHealth, ServiceStatus, StatusReport},
};
use crate::{
    config::{Config, EnvKind},
    http::OdalClient,
};

/// Walk up from CWD to find the installation root — the directory that contains
/// a `docker/` folder with either compose file (dev or prod).
pub fn find_install_root() -> Result<PathBuf> {
    let mut dir = std::env::current_dir()?;
    loop {
        let docker = dir.join("docker");
        if docker.join("docker-compose.yml").exists()
            || docker.join("docker-compose.dev.yml").exists()
        {
            return Ok(dir);
        }
        if !dir.pop() {
            anyhow::bail!(
                "No docker/ compose file found in '{}' or any parent directory.\n\
                 Run `odal` and choose Setup / Reconfigure to configure your node.",
                std::env::current_dir()?.display()
            );
        }
    }
}

/// The compose file `odal` operates: the full self-host stack (node + resolver +
/// infra). The infra-only `docker-compose.dev.yml` is for engine development
/// (`just infra` + `cargo run`), not driven by `odal`.
pub const COMPOSE_FILE: &str = "docker-compose.yml";

/// The canonical compose file embedded at build time, used to scaffold
/// `docker/docker-compose.yml` for installs that don't ship the source tree
/// (`odal init` and the console's guided setup). Single source of truth so the
/// two scaffolders never drift.
pub const COMPOSE_TEMPLATE: &str = include_str!("../../../docker/docker-compose.yml");

/// The role-provisioning hook and the SQL it runs, embedded for the same reason
/// as [`COMPOSE_TEMPLATE`].
///
/// The compose file bind-mounts both of these out of `<root>/ops/bootstrap/`.
/// Docker does not fail on a missing bind-mount source — it creates an empty
/// **directory** in its place — and the Postgres entrypoint silently skips a
/// directory. An install scaffolded without them therefore starts, reports
/// success, and never sets the `odal_app` password, leaving the node retrying
/// `password authentication failed` for as long as it runs.
pub const PG_INIT_TEMPLATE: &str = include_str!("../../../ops/bootstrap/pg-init.sh");
pub const BOOTSTRAP_SQL_TEMPLATE: &str = include_str!("../../../ops/bootstrap/bootstrap.sql");

/// The engine's own `.env.example`, embedded so an install without the source
/// tree gets the file every setup instruction starts from. The compose file
/// refuses to start without `.env` values it has no default for, and an
/// operator outside a clone otherwise has nowhere to copy them from.
pub const ENV_EXAMPLE_TEMPLATE: &str = include_str!("../../../.env.example");

/// One file an install root needs, and what to write into it.
struct ScaffoldFile {
    rel: &'static str,
    contents: &'static str,
    /// The Postgres entrypoint runs an executable `.sh` hook and *sources* a
    /// non-executable one. `pg-init.sh` uses `set -e` and `exit 1`, which mean
    /// different things to a sourced script, so it is written executable.
    executable: bool,
    /// Whether the stack reads this file when it starts, so that `odal up`
    /// must refuse without it. `.env.example` is only copied from; an install
    /// scaffolded before it existed still starts.
    required: bool,
}

const SCAFFOLD: &[ScaffoldFile] = &[
    ScaffoldFile {
        rel: "docker/docker-compose.yml",
        contents: COMPOSE_TEMPLATE,
        executable: false,
        required: true,
    },
    ScaffoldFile {
        rel: "ops/bootstrap/pg-init.sh",
        contents: PG_INIT_TEMPLATE,
        executable: true,
        required: true,
    },
    ScaffoldFile {
        rel: "ops/bootstrap/bootstrap.sql",
        contents: BOOTSTRAP_SQL_TEMPLATE,
        executable: false,
        required: true,
    },
    // Never `.env` itself: that holds the operator's secrets, and a scaffolder
    // that wrote one would start a node on the template's values.
    ScaffoldFile {
        rel: ".env.example",
        contents: ENV_EXAMPLE_TEMPLATE,
        executable: false,
        required: false,
    },
];

/// Write every file the compose stack needs under `root`, leaving any that
/// already exist untouched. Returns the paths actually created.
///
/// Scaffolding the compose file alone is not enough, and the gap is silent
/// rather than loud — see [`PG_INIT_TEMPLATE`]. Both scaffolders call this so
/// neither can write a partial install.
pub fn scaffold_install(root: &Path) -> Result<Vec<PathBuf>> {
    let mut created = Vec::new();
    for file in SCAFFOLD {
        let path = root.join(file.rel);
        if path.exists() {
            continue;
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create {}", parent.display()))?;
        }
        fs::write(&path, file.contents)
            .with_context(|| format!("Failed to write {}", path.display()))?;
        if file.executable {
            make_executable(&path)?;
        }
        created.push(path);
    }
    Ok(created)
}

/// Report which of the compose stack's files are missing from `root`.
///
/// Used before invoking compose, because Docker fabricates an empty directory
/// for a missing bind-mount source instead of refusing — so without this the
/// stack comes up and fails later, somewhere unrelated to the cause.
pub fn missing_scaffold_files(root: &Path) -> Vec<&'static str> {
    SCAFFOLD
        .iter()
        .filter(|f| f.required && !root.join(f.rel).is_file())
        .map(|f| f.rel)
        .collect()
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("Failed to set permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<()> {
    // Windows has no executable bit; Docker applies its own mode to the mount.
    Ok(())
}

/// True when the compose file's `build:` context resolves — that is, when this
/// install carries the engine source tree.
///
/// `odal up` used to decide whether to build from the profile *kind*. That asks
/// "is this a production deployment" and was being read as "does this operator
/// have the engine source". The two coincide only for someone developing the
/// engine: every self-hosted node is reached over localhost and therefore
/// infers `dev`, so every packaged install was forced down a build path with no
/// source to build from.
pub fn source_tree_present(compose_file: &Path) -> bool {
    // The compose file lives at `<root>/docker/<file>`, and its `build.context`
    // is `../..` from there, with `dpp-engine/docker/node.Dockerfile` inside.
    compose_file
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .is_some_and(|context| {
            context
                .join("dpp-engine")
                .join("docker")
                .join("node.Dockerfile")
                .is_file()
        })
}

/// Resolve the full-stack compose file at the install root, erroring helpfully
/// if it is absent.
pub fn compose_file() -> Result<PathBuf> {
    let root = find_install_root()?;
    let path = root.join("docker").join(COMPOSE_FILE);
    if !path.exists() {
        anyhow::bail!(
            "expected {} at the install root, but it was not found.\n\
             Run `odal` and choose Setup / Reconfigure to scaffold it.",
            path.display()
        );
    }
    Ok(path)
}

/// What a production stack's environment must carry before it starts.
const PROD_REQUIRED: &[&str] = &[
    "DATABASE_POSTGRES_PASS",
    "DATABASE_APP_PASS",
    "KEY_STORE_PASSPHRASE",
    "DID_WEB_BASE_URL",
    "RESOLVER_BASE_URL",
];

/// The local admin login, which the node has only where both are set. A node past
/// onboarding does without it, so neither is required; one alone is a mistake.
const ADMIN_LOGIN: [&str; 2] = ["ADMIN_USERNAME", "ADMIN_PASSWORD"];

/// What a start says where there is no [`ADMIN_LOGIN`].
const NO_ADMIN_LOGIN: &str = "This node has no admin login, so `odal bootstrap` will not work \
                              until ADMIN_USERNAME and ADMIN_PASSWORD are set.";

/// The checked settings the compose file interpolates, where a value exported in the
/// shell wins over `.env`. Every other one reaches the node through `env_file`, which
/// reads `.env` alone.
const INTERPOLATED: &[&str] = &[
    "DATABASE_POSTGRES_PASS",
    "DATABASE_APP_PASS",
    "RESOLVER_BASE_URL",
];

/// Values the templates ship, which a production node must not start on.
const INSECURE_DEFAULTS: &[&str] = &[
    "dev_only_password",
    "change_me_in_env",
    "dev-passphrase-change-in-prod",
    "admin",
];

/// Production preflight: a prod stack must not boot on missing or dev-default
/// secrets. Verifies the deployment `.env` (next to the compose file's parent)
/// has every required secret set to a non-default value — judged on the value
/// compose will actually use, which is the shell's for an [`INTERPOLATED`] one.
///
/// Returns [`NO_ADMIN_LOGIN`] where that is so.
fn preflight_prod_env(compose_file: &Path) -> Result<Option<&'static str>> {
    // compose lives at <root>/docker/<file>; the deployment .env is at <root>/.env.
    let root = compose_file
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or_else(|| Path::new("."));
    let env_path = root.join(".env");

    if !env_path.exists() {
        anyhow::bail!(
            "no .env found at {} — a production node needs its secrets set first.\n\
             Required: {}",
            env_path.display(),
            PROD_REQUIRED.join(", ")
        );
    }

    let vars = parse_env(&fs::read_to_string(&env_path)?);
    let problems = prod_env_problems(&vars, &|key| std::env::var(key).ok(), root);
    if !problems.is_empty() {
        anyhow::bail!(
            "production .env at {} is not safe to start:\n{}\nEdit it and try again.",
            env_path.display(),
            problems.join("\n")
        );
    }
    Ok(admin_login_note(&vars))
}

/// [`NO_ADMIN_LOGIN`], where the file does not set both halves of it.
fn admin_login_note(file: &HashMap<String, String>) -> Option<&'static str> {
    let has_login = ADMIN_LOGIN.iter().all(|key| is_given(file, key));
    (!has_login).then_some(NO_ADMIN_LOGIN)
}

/// Whether the file sets `key`, in itself or as the path of a file. A blank setting
/// counts as unset, as it does for the node.
fn is_given(file: &HashMap<String, String>, key: &str) -> bool {
    let set = |key: &str| file.get(key).is_some_and(|v| !v.trim().is_empty());
    set(key) || (secret::NAMES.contains(&key) && set(&format!("{key}_FILE")))
}

/// Every reason [`preflight_prod_env`] refuses, judged on the value compose
/// will interpolate for each key.
///
/// 🚨 **A variable exported in the invoking shell overrides the same key in
/// `.env`** for compose interpolation, and `odal up` hands compose its own
/// environment. Reading `.env` alone passed a file holding a real resolver
/// origin while a stale `RESOLVER_BASE_URL=http://localhost:8003` in the shell
/// was what got signed into every carrier. It does so for the [`INTERPOLATED`]
/// settings only: a passphrase exported in the shell never reaches the node, and
/// must not hide the one in `.env` that does. `shell` is that environment, a
/// parameter so the rule is testable without mutating the process's own.
fn prod_env_problems(
    file: &HashMap<String, String>,
    shell: &dyn Fn(&str) -> Option<String>,
    root: &Path,
) -> Vec<String> {
    // A blank setting counts as unset, as it does for the node.
    let in_file = |key: &str| file.get(key).filter(|v| !v.trim().is_empty());

    let mut problems = Vec::new();
    for key in PROD_REQUIRED.iter().chain(&ADMIN_LOGIN) {
        // A secret given as a file is judged with the other files below.
        if secret::NAMES.contains(key) && in_file(&format!("{key}_FILE")).is_some() {
            continue;
        }
        let exported = INTERPOLATED.contains(key).then(|| shell(key)).flatten();
        let (value, source) = match exported {
            Some(v) => (Some(v), " (exported in your shell, which overrides .env)"),
            None => (file.get(*key).cloned(), ""),
        };
        match value.as_deref() {
            None | Some("") => {
                let file_form = if secret::NAMES.contains(key) {
                    format!(" (or {key}_FILE)")
                } else {
                    String::new()
                };
                if !ADMIN_LOGIN.contains(key) {
                    problems.push(format!("  • {key}{file_form} is missing or empty{source}"));
                } else if ADMIN_LOGIN.iter().any(|other| is_given(file, other)) {
                    problems.push(format!(
                        "  • {key}{file_form} is missing or empty, and the other half of the \
                         admin login is set: set both, or neither once API keys exist"
                    ));
                }
            }
            Some(v) if INSECURE_DEFAULTS.contains(&v) => {
                problems.push(format!("  • {key} is still a dev default ({v}){source}"))
            }
            Some(v) if *key == "RESOLVER_BASE_URL" => {
                if let Some(host) = loopback_host(v) {
                    problems.push(format!(
                        "  • RESOLVER_BASE_URL points at this machine ({host}){source} — a \
                         production node signs it into every carrier, and no customer can \
                         scan one"
                    ));
                }
            }
            _ => {}
        }
    }

    // Compose interpolates this one, so the shell's value wins here too.
    let secrets_dir = shell("SECRETS_DIR").or_else(|| file.get("SECRETS_DIR").cloned());
    for name in secret::NAMES {
        let setting = format!("{name}_FILE");
        let Some(path) = in_file(&setting) else {
            continue;
        };
        if in_file(name).is_some() {
            problems.push(format!(
                "  • both {name} and {setting} are set: set one of them"
            ));
        } else if let Err(problem) = check_secret_file(name, path, secrets_dir.as_deref(), root) {
            problems.push(format!("  • {setting}: {problem}"));
        }
    }
    problems
}

/// Where Compose mounts `SECRETS_DIR` in the node.
const SECRETS_MOUNT: &str = "/run/secrets/";

/// The file on this machine that the node reads at `path`: `SECRETS_DIR`, and
/// what follows [`SECRETS_MOUNT`] in `path`.
fn host_secret_path(secrets_dir: Option<&str>, path: &str) -> Result<PathBuf, String> {
    let rest = Path::new(path.strip_prefix(SECRETS_MOUNT).ok_or_else(|| {
        format!("the path has to be under {SECRETS_MOUNT}, where Compose mounts SECRETS_DIR")
    })?);
    if rest.as_os_str().is_empty()
        || !rest
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(format!(
            "the path has to name a file under {SECRETS_MOUNT}, without `..`"
        ));
    }
    let dir = secrets_dir
        .filter(|dir| !dir.trim().is_empty())
        .ok_or("set SECRETS_DIR to the folder on this machine that holds the secret files")?;
    if !Path::new(dir).is_absolute() {
        // Not repeated: it is no path on this machine, so it may be anything.
        return Err("SECRETS_DIR has to be an absolute path".to_owned());
    }
    Ok(Path::new(dir).join(rest))
}

/// The secret `name` from `host`, read as the node reads it.
fn read_host_secret(name: &str, host: &Path) -> Result<String, secret::SecretError> {
    let setting = format!("{name}_FILE");
    secret::resolve_required(name, |asked| {
        (asked == setting).then(|| host.to_string_lossy().into_owned())
    })
}

/// The group the node runs as in its container.
#[cfg(unix)]
const NODE_GROUP: u32 = 1000;

/// Whether a file of this `mode` and `group` can be read by somebody besides its
/// owner and the node, or changed by somebody besides its owner.
#[cfg(unix)]
fn open_to_others(mode: u32, group: u32) -> bool {
    mode & 0o027 != 0 || (mode & 0o050 != 0 && group != NODE_GROUP)
}

/// Why the node's secret file for `name` is not fit to start on.
///
/// The files belong to the user the container runs as, so what `odal` is not
/// allowed to look at is left for the node to judge.
fn check_secret_file(
    name: &str,
    path: &str,
    secrets_dir: Option<&str>,
    root: &Path,
) -> Result<(), String> {
    let denied = |e: &std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
    let host = host_secret_path(secrets_dir, path)?;
    let shown = host.display();

    let dir = Path::new(secrets_dir.unwrap_or_default());
    match fs::metadata(dir) {
        Ok(found) if found.is_dir() => {}
        Err(e) if denied(&e) => return Ok(()),
        _ => return Err(format!("SECRETS_DIR is not a folder: {}", dir.display())),
    }
    if let (Ok(dir), Ok(root)) = (fs::canonicalize(dir), fs::canonicalize(root))
        && dir.starts_with(&root)
    {
        return Err(format!(
            "SECRETS_DIR has to be outside the install, {}",
            root.display()
        ));
    }

    // Whoever can write to a folder can put another file in the place of this one.
    #[cfg(unix)]
    for folder in host.ancestors().skip(1).take_while(|f| f.starts_with(dir)) {
        use std::os::unix::fs::MetadataExt;
        if fs::metadata(folder).is_ok_and(|found| found.mode() & 0o022 != 0) {
            return Err(format!(
                "others can write to {}: leave that to its owner with `chmod go-w`",
                folder.display()
            ));
        }
    }

    let found = match fs::metadata(&host) {
        Ok(found) => found,
        Err(e) if denied(&e) => return Ok(()),
        Err(e) => return Err(format!("cannot read {shown}: {e}")),
    };
    if !found.is_file() {
        return Err(format!("{shown} is not a file"));
    }
    if found.len() == 0 {
        return Err(format!("{shown} is empty"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_to_others(found.mode(), found.gid()) {
            return Err(format!(
                "others have access to {shown}: leave it to its owner with \
                 `chmod go-rwx`, or let group {NODE_GROUP}, the node's, read it"
            ));
        }
    }
    if fs::File::open(&host).is_err_and(|e| denied(&e)) {
        return Ok(());
    }
    let value = read_host_secret(name, &host).map_err(|e| {
        // The reader names the setting, which the caller does already.
        let said = e.to_string();
        let reason = said
            .strip_prefix(&format!("{name}_FILE: "))
            .unwrap_or(&said);
        format!("{shown}: {reason}")
    })?;
    if INSECURE_DEFAULTS.contains(&value.as_str()) {
        // The value itself is never printed.
        return Err(format!("{shown} still holds a dev default"));
    }
    Ok(())
}

/// The host of `value` when it names this machine — `localhost` (or a
/// subdomain of it), a loopback or unspecified address, or a loopback address
/// in IPv4-mapped IPv6 form — however it is spelled: a trailing `/`, a path,
/// `127.0.0.2`, `[::1]`, `[::ffff:127.0.0.1]`, `0.0.0.0` all normalise to the
/// same answer. `None` for anything else, including a value that does not
/// parse: whether it is a usable URL is the node's refusal to make at boot, not
/// this preflight's.
fn loopback_host(value: &str) -> Option<String> {
    let url = url::Url::parse(value.trim()).ok()?;
    let this_machine = match url.host()? {
        url::Host::Domain(d) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost")
        }
        url::Host::Ipv4(ip) => ip.is_loopback() || ip.is_unspecified(),
        // `Ipv6Addr::is_loopback` is `::1` only, so `::ffff:127.0.0.1` — the
        // same address, mapped — has to be unwrapped to be recognised.
        url::Host::Ipv6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    };
    this_machine.then(|| url.host_str().unwrap_or_default().to_owned())
}

/// The admin password of an install that keeps it in a file, from
/// `ADMIN_PASSWORD_FILE` and `SECRETS_DIR` in the shell or else the deployment
/// `.env`. `None` when no file is named.
///
/// # Errors
/// A file is named and cannot be read from here.
pub fn admin_password_file() -> Result<Option<String>> {
    admin_password_from_file(&|key| {
        std::env::var(key)
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| deployment_env_var(key))
    })
}

/// [`admin_password_file`] over an arbitrary lookup.
fn admin_password_from_file(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Option<String>> {
    let Some(path) = lookup("ADMIN_PASSWORD_FILE").filter(|v| !v.trim().is_empty()) else {
        return Ok(None);
    };
    let host = host_secret_path(lookup("SECRETS_DIR").as_deref(), &path)
        .map_err(|e| anyhow::anyhow!("ADMIN_PASSWORD_FILE: {e}"))?;
    // The path on this machine may be shown: it is under `SECRETS_DIR`.
    read_host_secret("ADMIN_PASSWORD", &host)
        .with_context(|| format!("reading {}", host.display()))
        .map(Some)
}

/// Read a single variable from the deployment `.env` at the install root.
/// Returns `None` if the install root, the file, or the key is absent.
pub fn deployment_env_var(key: &str) -> Option<String> {
    let root = find_install_root().ok()?;
    let content = fs::read_to_string(root.join(".env")).ok()?;
    parse_env(&content).get(key).cloned()
}

/// Minimal `.env` parser: `KEY=VALUE` per line, ignoring blanks and `#` comments,
/// trimming whitespace and a single pair of surrounding quotes.
fn parse_env(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_owned(), parse_env_value(v));
        }
    }
    map
}

/// Read one `.env` value the way Docker Compose reads it.
///
/// Both parsers read the same file — `odal` for the preflight and the port
/// lookups, Compose via `--env-file` — so disagreeing about what a line means
/// would be worse than either rule on its own. These are Compose's, confirmed
/// by running it against a file containing each case:
///
/// | line                | value             |
/// |---------------------|-------------------|
/// | `X=value  # note`   | `value`           |
/// | `X=value#nospace`   | `value#nospace`   |
/// | `X="value # inside"`| `value # inside`  |
/// | `X=p@ss#word`       | `p@ss#word`       |
///
/// Only whole-line comments were handled before, so a trailing one became part
/// of the value. That silently defeated `preflight_prod_env`: `ADMIN_USERNAME=admin
/// # the operator login` parsed as `admin  # the operator login`, which is not
/// the string `admin` the insecure-default check looks for, so the guard passed
/// a credential it exists to reject.
///
/// The `#`-needs-preceding-whitespace rule is what keeps a password containing
/// `#` intact — truncating at the first `#` would replace one silent failure
/// with another.
#[allow(
    clippy::string_slice,
    reason = "each cut is at a position `char_indices` gave"
)]
fn parse_env_value(raw: &str) -> String {
    let v = raw.trim_start();

    // A quoted value ends at its closing quote; anything after it is a comment,
    // and a `#` inside the quotes is part of the value.
    for quote in ['"', '\''] {
        if let Some(rest) = v.strip_prefix(quote)
            && let Some((value, _)) = rest.split_once(quote)
        {
            return value.to_owned();
        }
    }

    // Unquoted: an inline comment is a `#` with whitespace in front of it.
    match v
        .char_indices()
        .find(|&(i, c)| c == '#' && i > 0 && v[..i].ends_with(char::is_whitespace))
    {
        Some((i, _)) => v[..i].trim_end().to_owned(),
        None => v.trim_end().to_owned(),
    }
}

/// Map a network error message to a short display category.
pub fn classify_error(msg: &str) -> &'static str {
    let m = msg.to_lowercase();
    if m.contains("connection refused") || m.contains("actively refused") {
        "not running (connection refused)"
    } else if m.contains("timed out") || m.contains("timeout") {
        "timeout"
    } else if m.contains("dns") || m.contains("no such host") {
        "DNS error"
    } else {
        "unreachable"
    }
}

/// Report service health for the active profile.
///
/// Always probes the node's service trio (vault / identity / resolver) over HTTP
/// so the output is consistent everywhere. For a self-hosted node it also
/// appends the Docker container health that `odal up` manages
/// (postgres/redis/nats, plus node/resolver in prod) — so the operator sees both
/// "is the node serving?" and "are the containers up?". A remote/managed node
/// has no local containers, so only the HTTP trio is shown.
pub async fn action_status(client: &OdalClient, cfg: &Config) -> Result<StatusReport> {
    let probes = http_probes(client, cfg).await?;
    let containers = if cfg.is_localhost() {
        infra_container_status().unwrap_or_default()
    } else {
        Vec::new()
    };
    // The trust posture lives on the authenticated `/node/state`, while the
    // probes above need no credential. `status` must keep answering for a
    // caller who has none, so an unreadable posture is absent, not fatal.
    //
    // Only asked when the vault answered its health probe: `/node/state` is on
    // the same origin, so a vault that did not respond cannot serve it either,
    // and asking anyway spends a second connection timeout to learn nothing.
    let vault_is_up = probes.iter().any(|p| p.name == "vault" && p.status.is_ok());
    let node = if vault_is_up {
        crate::core::onboarding::action_node_state(client, cfg)
            .await
            .ok()
    } else {
        None
    };
    Ok(StatusReport {
        probes,
        containers,
        node,
    })
}

/// Probe the node's HTTP health endpoints (vault / identity / resolver).
async fn http_probes(client: &OdalClient, cfg: &Config) -> Result<Vec<ServiceHealth>> {
    #[allow(clippy::type_complexity)]
    let endpoints: &[(&'static str, fn(&Config) -> String)] = &[
        ("vault", |c| format!("{}/health", c.vault_url)),
        ("identity", |c| format!("{}/health", c.identity_url)),
        ("resolver", |c| format!("{}/health", c.resolver_url)),
    ];

    let mut probes = Vec::with_capacity(endpoints.len());
    for (name, url_fn) in endpoints {
        let url = url_fn(cfg);
        let start = Instant::now();
        let result = client.get_public(&url).await;
        let latency_ms = start.elapsed().as_millis() as u64;

        let status = match result {
            Ok((s, _)) if s.is_success() => ServiceStatus::Ok,
            Ok((s, _)) => ServiceStatus::HttpError(s.as_u16()),
            Err(e) => ServiceStatus::Failed(classify_error(&e.to_string()).to_owned()),
        };
        probes.push(ServiceHealth {
            name: (*name).to_owned(),
            url,
            status,
            latency_ms,
        });
    }

    Ok(probes)
}

/// The install root a running deployment was started from, when that is not
/// this one.
///
/// The compose file fixes the project name (`name: odal-node`), and Compose
/// resolves a project by that name wherever it is invoked from. So `odal up` in
/// a second install root does not start a second deployment — it recreates the
/// first one's containers with *this* root's `.env`, against the first one's
/// volumes. One of those volumes holds the Ed25519 signing key, and the compose
/// file is explicit that a recreate which loses it invalidates every passport
/// ever signed.
///
/// The failure is silent: nothing clashes, no port is taken, the command
/// reports success. Docker labels each container with the directory it was
/// composed from, so the takeover is at least detectable.
///
/// Returns `None` when nothing is running, when Docker cannot be reached, or
/// when the deployment belongs to this root — this is a guard, not a
/// dependency, and it must never be the reason `up` fails.
pub fn deployment_owned_elsewhere(compose_file: &Path) -> Option<String> {
    let ours = compose_file.parent()?;

    let listed = compose_command(compose_file)
        .args(["ps", "-a", "--format", "json"])
        .output()
        .ok()?;
    if !listed.status.success() {
        return None;
    }
    let container = String::from_utf8_lossy(&listed.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok())
        .find_map(|v| v.get("Name").and_then(|n| n.as_str()).map(str::to_owned))?;

    let inspected = std::process::Command::new("docker")
        .args([
            "inspect",
            &container,
            "--format",
            "{{index .Config.Labels \"com.docker.compose.project.working_dir\"}}",
        ])
        .output()
        .ok()?;
    let theirs = String::from_utf8_lossy(&inspected.stdout).trim().to_owned();
    if theirs.is_empty() {
        return None;
    }

    // Compare resolved paths so `./docker` and an absolute path to the same
    // directory are not read as two different install roots.
    let same = match (fs::canonicalize(ours), fs::canonicalize(&theirs)) {
        (Ok(a), Ok(b)) => a == b,
        _ => Path::new(&theirs) == ours,
    };
    (!same).then_some(theirs)
}

/// Every check a start must pass before compose runs, whichever command starts
/// the stack.
///
/// `odal up`, `odal update`'s rebuild, guided setup and the console's Start and
/// Update all end in [`action_up`]. Each used to carry its own subset of these
/// checks and only `up` had all three, so an update or a console start could
/// boot a stack `up` refuses: one missing a bind-mount source, or one belonging
/// to another install, recreated against that install's signing-key volume. One
/// function, so a check added here reaches every start.
///
/// Returns what the operator should know before a start that is allowed.
pub fn preflight_start(compose_file: &Path, kind: EnvKind) -> Result<Option<&'static str>> {
    // Production must not boot on missing or dev-default secrets.
    let note = if matches!(kind, EnvKind::Prod) {
        preflight_prod_env(compose_file)?
    } else {
        None
    };

    // The compose file bind-mounts the database role-provisioning hook. Docker
    // fabricates an empty directory for a missing mount source rather than
    // failing, so without this check the stack starts, reports success, and the
    // node then retries authentication forever against a role whose password
    // was never set. Refuse up front instead, and say what to do about it.
    if let Some(root) = compose_file.parent().and_then(Path::parent) {
        let missing = missing_scaffold_files(root);
        if !missing.is_empty() {
            anyhow::bail!(
                "this install is missing files the stack needs:\n{}\n\
                 Run `odal init` to scaffold them, then try again.",
                missing
                    .iter()
                    .map(|f| format!("  • {f}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }
    }

    // Compose fixes the project name, so a second install root does not get a
    // second deployment — it takes over the first one's containers and volumes,
    // including the one holding the signing key. Refuse rather than adopt.
    if let Some(owner) = deployment_owned_elsewhere(compose_file) {
        anyhow::bail!(
            "a deployment of this project is already running, started from:\n  {owner}\n\
             Starting it from here would recreate those containers with this \
             directory's .env, against that deployment's volumes — including the \
             one holding the signing key.\n\n\
             Run `odal` from that directory instead, or set \
             COMPOSE_PROJECT_NAME to give this install its own deployment."
        );
    }
    Ok(note)
}
/// Report Docker container health for the full-stack compose project.
pub(crate) fn infra_container_status() -> Result<Vec<ContainerHealth>> {
    let compose = compose_file()?;
    let output = compose_command(&compose)
        .args(["ps", "--format", "json"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "docker compose ps failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    // `docker compose ps --format json` emits one JSON object per line.
    let mut services = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line)?;
        let name = v.get("Service").and_then(|s| s.as_str()).unwrap_or("?");
        let container = v.get("Name").and_then(|s| s.as_str()).unwrap_or("");
        let state = v.get("State").and_then(|s| s.as_str()).unwrap_or("");
        let health = v.get("Health").and_then(|s| s.as_str()).unwrap_or("");
        let status_text = v.get("Status").and_then(|s| s.as_str()).unwrap_or(state);

        // Healthy, or running with no healthcheck defined, counts as OK.
        let status = if health == "healthy" || (health.is_empty() && state == "running") {
            ServiceStatus::Ok
        } else {
            ServiceStatus::Failed(status_text.to_owned())
        };
        services.push(ContainerHealth {
            service: name.to_owned(),
            container: container.to_owned(),
            status,
        });
    }

    if services.is_empty() {
        services.push(ContainerHealth {
            service: "infrastructure".to_owned(),
            container: String::new(),
            status: ServiceStatus::Failed("not running — run `odal up`".to_owned()),
        });
    }

    Ok(services)
}

/// Build a `docker compose -f <file>` command.
///
/// The deployment `.env` lives at the install root (the parent of `docker/`),
/// but `${VAR}` interpolation defaults to looking in the project directory,
/// which Compose derives from the compose file's own directory (`docker/`). We
/// point interpolation at the real `.env` with `--env-file` rather than
/// overriding `--project-directory`: the latter would also re-root the relative
/// bind mounts (`../ops/bootstrap/pg-init.sh` and its SQL), which resolve
/// against the compose file's dir (`docker/`), not the install root.
/// `--env-file` fixes `.env` discovery without touching mount resolution.
pub(super) fn compose_command(compose_file: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new("docker");
    cmd.args(["compose", "-f"]).arg(compose_file);
    if let Some(root) = compose_file.parent().and_then(|p| p.parent()) {
        let env_path = root.join(".env");
        if env_path.exists() {
            cmd.args(["--env-file"]).arg(env_path);
        }
    }
    cmd
}

/// Start services via `docker compose up -d`, and wait until they answer.
///
/// When `build` is set, images are built from source first (`--build`) — used
/// when the install carries the engine source (see [`source_tree_present`]).
/// Otherwise compose runs the published image, pulling it if it is missing.
///
/// # Errors
/// When compose fails, and when a program it started stops or does not get ready.
pub async fn action_up(compose_file: &Path, build: bool) -> Result<()> {
    let mut cmd = compose_command(compose_file);
    cmd.args(["up", "-d"]);
    if build {
        cmd.arg("--build");
    }
    let status = cmd.status()?;
    if !status.success() {
        anyhow::bail!(
            "docker compose up failed with exit code: {:?}",
            status.code()
        );
    }
    wait_until_ready(compose_file).await
}

/// Stop services via `docker compose down`.
pub async fn action_down(compose_file: &Path) -> Result<()> {
    let status = compose_command(compose_file).args(["down"]).status()?;
    if !status.success() {
        anyhow::bail!(
            "docker compose down failed with exit code: {:?}",
            status.code()
        );
    }
    Ok(())
}

/// Pull latest images via `docker compose pull`.
pub async fn action_update(compose_file: &Path) -> Result<()> {
    let status = compose_command(compose_file).args(["pull"]).status()?;
    if !status.success() {
        anyhow::bail!(
            "docker compose pull failed with exit code: {:?}",
            status.code()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The compose file bind-mounts the two `ops/bootstrap/` files, and Docker
    /// fabricates an empty directory for a missing mount source instead of
    /// failing. A scaffolder that writes only the compose file therefore
    /// produces an install that starts and then fails at role provisioning.
    #[test]
    fn scaffolding_writes_every_file_the_stack_mounts() {
        let root = tempfile::TempDir::new().unwrap();
        let created = scaffold_install(root.path()).unwrap();

        assert_eq!(created.len(), SCAFFOLD.len());
        for file in SCAFFOLD {
            let path = root.path().join(file.rel);
            assert!(path.is_file(), "{} was not written", file.rel);
            assert!(path.metadata().unwrap().len() > 0, "{} is empty", file.rel);
        }
        assert!(missing_scaffold_files(root.path()).is_empty());
    }

    /// A production `.env` that passes every check, with the resolver origin
    /// left for the caller to fill in.
    fn prod_env_file(resolver: &str) -> HashMap<String, String> {
        parse_env(&format!(
            "DATABASE_POSTGRES_PASS=pg-strong\n\
             DATABASE_APP_PASS=app-strong\n\
             KEY_STORE_PASSPHRASE=ks-strong\n\
             DID_WEB_BASE_URL=https://acme.example\n\
             RESOLVER_BASE_URL={resolver}\n\
             ADMIN_USERNAME=acme-admin\n\
             ADMIN_PASSWORD=admin-strong\n"
        ))
    }

    /// An empty shell, so these tests judge the file alone. The real one is not
    /// hermetic: `just` loads the developer's own `.env` into the environment
    /// every recipe — and so every test — inherits.
    fn no_shell(_: &str) -> Option<String> {
        None
    }

    /// The laptop value `.env.example` ships is right for a demo and wrong for a
    /// production node, where it would be signed into every carrier it prints.
    #[test]
    fn a_production_env_left_on_the_laptop_resolver_is_refused() {
        // Every spelling of "this machine", not only the one `.env.example`
        // ships — the node trims a trailing `/` before signing, so a literal
        // comparison would have passed the second one straight through.
        for local in [
            "http://localhost:8003",
            "http://localhost:8003/",
            "http://LOCALHOST.:8003",
            "http://demo.localhost:8003",
            "http://127.0.0.1:8003",
            "http://127.0.0.2:8003/resolve",
            "http://[::1]:8003",
            "http://[::ffff:127.0.0.1]:8003",
            "http://0.0.0.0:8003",
            "http://[::]:8003",
        ] {
            let problems = prod_env_problems(&prod_env_file(local), &no_shell, no_root());
            assert!(
                problems.iter().any(|p| p.contains("RESOLVER_BASE_URL")),
                "{local} passed: {problems:?}"
            );
        }

        for public in [
            "https://dpp.acme.example",
            "https://localhost.acme.example",
            "http://192.0.2.10:8003",
            "http://[2001:db8::10]:8003",
        ] {
            let problems = prod_env_problems(&prod_env_file(public), &no_shell, no_root());
            assert!(problems.is_empty(), "{public} was refused: {problems:?}");
        }
    }

    /// Compose interpolates the shell's value over `.env`'s, so a stale export
    /// in the operator's shell is what gets signed — the file is not the whole
    /// answer. Judged in both directions, and the refusal says where the value
    /// came from, since the operator will look in `.env` and find it fine.
    #[test]
    fn a_shell_export_is_judged_over_the_env_file() {
        let file = prod_env_file("https://dpp.acme.example");

        let laptop_in_shell =
            |key: &str| (key == "RESOLVER_BASE_URL").then(|| "http://localhost:8003".to_owned());
        let problems = prod_env_problems(&file, &laptop_in_shell, no_root());
        assert!(
            problems
                .iter()
                .any(|p| p.contains("RESOLVER_BASE_URL") && p.contains("shell")),
            "a shell export of the laptop resolver passed: {problems:?}"
        );

        let weak_in_shell =
            |key: &str| (key == "DATABASE_APP_PASS").then(|| "dev_only_password".to_owned());
        let problems = prod_env_problems(&file, &weak_in_shell, no_root());
        assert!(
            problems.iter().any(|p| p.contains("DATABASE_APP_PASS")),
            "a shell-exported dev default passed: {problems:?}"
        );

        // And the other way: a real origin exported in the shell rescues a
        // laptop value left in the file, because the shell's is what is used.
        let public_in_shell =
            |key: &str| (key == "RESOLVER_BASE_URL").then(|| "https://dpp.acme.example".to_owned());
        let problems = prod_env_problems(
            &prod_env_file("http://localhost:8003"),
            &public_in_shell,
            no_root(),
        );
        assert!(problems.is_empty(), "{problems:?}");
    }

    /// What the node is given through `env_file` comes from `.env` alone, so a good
    /// value exported in the shell does not stand in for it.
    #[test]
    fn a_shell_export_does_not_stand_in_for_a_setting_compose_does_not_interpolate() {
        for key in PROD_REQUIRED.iter().chain(&ADMIN_LOGIN) {
            assert_eq!(
                COMPOSE_TEMPLATE.contains(&format!("${{{key}")),
                INTERPOLATED.contains(key),
                "{key}"
            );
        }

        let exported = |_: &str| Some("exported-and-strong".to_owned());
        let mut file = prod_env_file("https://dpp.acme.example");
        file.remove("DID_WEB_BASE_URL");
        file.insert("KEY_STORE_PASSPHRASE".into(), "change_me_in_env".into());
        let problems = prod_env_problems(&file, &exported, no_root());
        assert_eq!(problems.len(), 2, "{problems:?}");
        for key in ["DID_WEB_BASE_URL", "KEY_STORE_PASSPHRASE"] {
            assert!(problems.iter().any(|p| p.contains(key)), "{problems:?}");
        }
    }

    /// The runbook has the admin login removed once API keys exist.
    #[test]
    fn a_production_env_may_have_no_admin_login_but_not_half_of_one() {
        let judged = |file: &HashMap<String, String>| {
            let problems = prod_env_problems(file, &no_shell, no_root());
            (problems, admin_login_note(file))
        };

        let both = prod_env_file("https://dpp.acme.example");
        assert_eq!(judged(&both), (vec![], None));

        let mut neither = both.clone();
        for key in ADMIN_LOGIN {
            neither.remove(key);
        }
        assert_eq!(judged(&neither), (vec![], Some(NO_ADMIN_LOGIN)));
        // As the template leaves them when they are uncommented and not filled in.
        for key in ADMIN_LOGIN {
            neither.insert(key.to_owned(), String::new());
        }
        assert_eq!(judged(&neither), (vec![], Some(NO_ADMIN_LOGIN)));

        for missing in ADMIN_LOGIN {
            let mut half = both.clone();
            half.remove(missing);
            let (problems, _) = judged(&half);
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(
                problems[0].contains(missing) && problems[0].contains("set both, or neither"),
                "{problems:?}"
            );
        }
    }

    /// An install root for the tests that give no file.
    fn no_root() -> &'static Path {
        Path::new("/nonexistent/install")
    }

    // ── Secrets given as files ──────────────────────────────────────────────

    /// An install, a secrets folder outside it, and a `.env` that names the
    /// key-store passphrase and the admin password in files there.
    struct FromFiles {
        root: tempfile::TempDir,
        secrets: tempfile::TempDir,
        env: HashMap<String, String>,
        admin_password: String,
    }

    /// A value made up for one run.
    fn generated() -> String {
        uuid::Uuid::now_v7().simple().to_string()
    }

    impl FromFiles {
        fn new() -> Self {
            let root = tempfile::TempDir::new().unwrap();
            let secrets = tempfile::TempDir::new().unwrap();
            // Made with the user's umask, which may let a group write to it.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(secrets.path(), fs::Permissions::from_mode(0o700)).unwrap();
            }
            let mut env = prod_env_file("https://dpp.acme.example");
            env.remove("KEY_STORE_PASSPHRASE");
            env.remove("ADMIN_PASSWORD");
            env.insert(
                "SECRETS_DIR".into(),
                secrets.path().to_str().unwrap().to_owned(),
            );
            let mut this = Self {
                root,
                secrets,
                env,
                admin_password: generated(),
            };
            for (setting, name, value) in [
                (
                    "KEY_STORE_PASSPHRASE_FILE",
                    "key_store_passphrase",
                    generated(),
                ),
                (
                    "ADMIN_PASSWORD_FILE",
                    "admin_password",
                    this.admin_password.clone(),
                ),
            ] {
                this.write(name, &format!("{value}\n"));
                this.set(setting, &format!("/run/secrets/{name}"));
            }
            this
        }

        fn set(&mut self, key: &str, value: &str) {
            self.env.insert(key.to_owned(), value.to_owned());
        }

        fn write(&self, name: &str, content: &str) -> PathBuf {
            let path = self.secrets.path().join(name);
            fs::write(&path, content).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            path
        }

        fn problems(&self) -> Vec<String> {
            prod_env_problems(&self.env, &no_shell, self.root.path())
        }

        /// The one problem there is, which has to name each of `words`.
        fn refused_for(&self, words: &[&str]) -> String {
            let problems = self.problems();
            assert_eq!(problems.len(), 1, "{problems:?}");
            for word in words {
                assert!(problems[0].contains(word), "no {word:?} in {problems:?}");
            }
            problems[0].clone()
        }
    }

    #[test]
    fn the_two_required_secrets_may_be_given_as_files() {
        let setup = FromFiles::new();
        assert!(setup.problems().is_empty(), "{:?}", setup.problems());
    }

    #[test]
    fn a_secret_set_both_ways_is_a_problem_that_names_both() {
        let mut setup = FromFiles::new();
        setup.set("ADMIN_PASSWORD", &generated());
        setup.refused_for(&["both ADMIN_PASSWORD and ADMIN_PASSWORD_FILE"]);
    }

    /// Compose mounts `SECRETS_DIR` there and nothing else of the host's.
    #[test]
    fn a_secret_file_outside_run_secrets_is_refused() {
        // The last is the secret itself, put where its path belongs.
        let secret = generated();
        for outside in [
            "/etc/odal/passphrase",
            "run/secrets/x",
            "/run/secretsx/y",
            &secret,
        ] {
            let mut setup = FromFiles::new();
            setup.set("KEY_STORE_PASSPHRASE_FILE", outside);
            let problem = setup.refused_for(&["KEY_STORE_PASSPHRASE_FILE", "/run/secrets/"]);
            assert!(!problem.contains(outside), "{problem}");
        }
    }

    #[test]
    fn a_secret_path_with_two_dots_is_refused() {
        let mut setup = FromFiles::new();
        setup.set("KEY_STORE_PASSPHRASE_FILE", "/run/secrets/../secrets/x");
        setup.refused_for(&["KEY_STORE_PASSPHRASE_FILE", ".."]);
    }

    #[test]
    fn the_secrets_folder_has_to_be_set_absolute_existing_and_outside_the_install() {
        // Both secrets are in files, so both are refused.
        let refused = |setup: &FromFiles, said: &str| {
            let problems = setup.problems();
            assert!(
                problems.len() == 2 && problems.iter().all(|p| p.contains(said)),
                "{said:?}: {problems:?}"
            );
        };
        for (value, said) in [
            (None, "set SECRETS_DIR"),
            (Some(""), "set SECRETS_DIR"),
            (Some("relative-folder"), "absolute"),
            (Some("/nonexistent/secrets"), "not a folder"),
        ] {
            let mut setup = FromFiles::new();
            match value {
                Some(value) => setup.set("SECRETS_DIR", value),
                None => {
                    setup.env.remove("SECRETS_DIR");
                }
            }
            refused(&setup, said);
            // What is not a path on this machine may be a secret put there.
            assert!(
                !setup.problems().join("").contains("relative-folder"),
                "{value:?}"
            );
        }

        let mut setup = FromFiles::new();
        let inside = setup.root.path().join("secrets");
        fs::create_dir(&inside).unwrap();
        setup.set("SECRETS_DIR", inside.to_str().unwrap());
        refused(&setup, "outside the install");
    }

    #[test]
    fn a_secret_that_is_missing_is_asked_for_in_either_form() {
        let mut env = prod_env_file("https://dpp.acme.example");
        env.remove("KEY_STORE_PASSPHRASE");
        env.remove("ADMIN_PASSWORD");
        env.remove("DATABASE_APP_PASS");
        let problems = prod_env_problems(&env, &no_shell, no_root());
        assert_eq!(
            problems,
            [
                "  • DATABASE_APP_PASS is missing or empty",
                "  • KEY_STORE_PASSPHRASE (or KEY_STORE_PASSPHRASE_FILE) is missing or empty",
                "  • ADMIN_PASSWORD (or ADMIN_PASSWORD_FILE) is missing or empty, and the other \
                 half of the admin login is set: set both, or neither once API keys exist",
            ]
        );
    }

    #[test]
    fn compose_takes_the_secrets_folder_from_the_shell_over_the_env_file() {
        let mut setup = FromFiles::new();
        let right = setup.env["SECRETS_DIR"].clone();
        setup.set("SECRETS_DIR", "/nonexistent/secrets");
        let shell = |key: &str| (key == "SECRETS_DIR").then(|| right.clone());
        let problems = prod_env_problems(&setup.env, &shell, setup.root.path());
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn a_missing_secret_file_is_a_problem() {
        let mut setup = FromFiles::new();
        setup.set("KEY_STORE_PASSPHRASE_FILE", "/run/secrets/absent");
        setup.refused_for(&["KEY_STORE_PASSPHRASE_FILE", "absent"]);
    }

    #[test]
    fn a_secret_file_that_is_a_folder_is_a_problem() {
        let mut setup = FromFiles::new();
        fs::create_dir(setup.secrets.path().join("folder")).unwrap();
        setup.set("KEY_STORE_PASSPHRASE_FILE", "/run/secrets/folder");
        setup.refused_for(&["KEY_STORE_PASSPHRASE_FILE", "not a file"]);
    }

    #[test]
    fn an_empty_secret_file_is_a_problem() {
        for empty in ["", "\n"] {
            let setup = FromFiles::new();
            setup.write("key_store_passphrase", empty);
            setup.refused_for(&["KEY_STORE_PASSPHRASE_FILE", "empty"]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_file_other_users_can_read_is_a_problem() {
        use std::os::unix::fs::PermissionsExt;

        for mode in [0o604, 0o602, 0o601, 0o620] {
            let setup = FromFiles::new();
            let path = setup.write("admin_password", &generated());
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            setup.refused_for(&["ADMIN_PASSWORD_FILE", "others have access"]);
        }
    }

    /// Whoever can write to a folder can put another file in the place of one they
    /// may not write to.
    #[cfg(unix)]
    #[test]
    fn a_folder_others_can_write_to_is_a_problem() {
        use std::os::unix::fs::PermissionsExt;

        for (mode, open) in [
            (0o700, false),
            (0o750, false),
            (0o720, true),
            (0o702, true),
            (0o777, true),
        ] {
            for nested in [false, true] {
                let mut setup = FromFiles::new();
                let inner = setup.secrets.path().join("inner");
                fs::create_dir(&inner).unwrap();
                fs::set_permissions(&inner, fs::Permissions::from_mode(0o700)).unwrap();
                setup.write("inner/admin_password", &generated());
                setup.set("ADMIN_PASSWORD_FILE", "/run/secrets/inner/admin_password");
                let folder = if nested { &inner } else { setup.secrets.path() };
                fs::set_permissions(folder, fs::Permissions::from_mode(mode)).unwrap();

                let named = setup
                    .problems()
                    .iter()
                    .filter(|p| p.contains(&format!("others can write to {}:", folder.display())))
                    .count();
                // Both secrets are in the outer folder, one of them in the inner one.
                let expected = if nested { 1 } else { 2 };
                assert_eq!(
                    named,
                    if open { expected } else { 0 },
                    "{mode:o}, nested: {nested}"
                );
            }
        }
    }

    /// A store that runs as a user of its own can hand a file to the node through
    /// the group, and only through the one the node runs as.
    #[cfg(unix)]
    #[test]
    fn a_group_may_read_a_secret_file_only_if_it_is_the_nodes() {
        for (mode, group, open) in [
            (0o400, 1234, false),
            (0o600, 1234, false),
            (0o440, NODE_GROUP, false),
            (0o440, 1234, true),
            (0o410, 1234, true),
            (0o460, NODE_GROUP, true),
            (0o420, NODE_GROUP, true),
            (0o404, NODE_GROUP, true),
        ] {
            assert_eq!(open_to_others(mode, group), open, "{mode:o} {group}");
        }
    }

    #[test]
    fn a_sample_value_in_a_file_is_refused_and_not_printed() {
        let setup = FromFiles::new();
        setup.write("key_store_passphrase", "dev-passphrase-change-in-prod\n");
        let problem = setup.refused_for(&["KEY_STORE_PASSPHRASE_FILE", "dev default"]);
        assert!(
            !problem.contains("dev-passphrase-change-in-prod"),
            "{problem}"
        );
    }

    /// The secrets belong to the user the container runs as. `odal`, run by
    /// another, leaves them to the node.
    #[cfg(unix)]
    #[test]
    fn a_secret_file_odal_may_not_read_is_not_a_problem() {
        use std::os::unix::fs::PermissionsExt;

        let setup = FromFiles::new();
        let path = setup.write("admin_password", &generated());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(setup.problems().is_empty(), "{:?}", setup.problems());
        fs::set_permissions(setup.secrets.path(), fs::Permissions::from_mode(0o000)).unwrap();
        let problems = setup.problems();
        fs::set_permissions(setup.secrets.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn every_setting_with_a_file_form_is_held_to_the_same_rules() {
        for name in dpp_common::secret::NAMES {
            let mut setup = FromFiles::new();
            setup.env.remove(name);
            setup.set(&format!("{name}_FILE"), "/elsewhere/secret");
            let problems = setup.problems();
            assert!(
                problems.iter().any(|p| p.contains(&format!("{name}_FILE"))),
                "{name}: {problems:?}"
            );
        }
    }

    #[test]
    fn the_admin_password_is_found_in_the_file_on_the_host() {
        let setup = FromFiles::new();
        let lookup = |key: &str| setup.env.get(key).cloned();
        let found = admin_password_from_file(&lookup).unwrap();
        assert_eq!(found.as_ref(), Some(&setup.admin_password));
        assert!(admin_password_from_file(&|_| None).unwrap().is_none());

        let absent = |key: &str| match key {
            "ADMIN_PASSWORD_FILE" => Some("/run/secrets/absent".to_owned()),
            other => setup.env.get(other).cloned(),
        };
        let refused = format!("{:#}", admin_password_from_file(&absent).unwrap_err());
        assert!(refused.contains("ADMIN_PASSWORD_FILE"), "{refused}");
        // The place on this machine, which is what the operator can look at.
        let host = setup.secrets.path().join("absent");
        assert!(refused.contains(host.to_str().unwrap()), "{refused}");

        let secret = generated();
        let pasted = |key: &str| (key == "ADMIN_PASSWORD_FILE").then(|| secret.clone());
        let refused = format!("{:#}", admin_password_from_file(&pasted).unwrap_err());
        assert!(!refused.contains(&secret), "{refused}");
    }

    /// Re-running `odal init` on a configured install must not overwrite an
    /// operator's edited compose file.
    #[test]
    fn scaffolding_leaves_existing_files_alone() {
        let root = tempfile::TempDir::new().unwrap();
        scaffold_install(root.path()).unwrap();

        let compose = root.path().join("docker").join(COMPOSE_FILE);
        fs::write(&compose, "# edited by the operator\n").unwrap();

        assert!(scaffold_install(root.path()).unwrap().is_empty());
        assert_eq!(
            fs::read_to_string(&compose).unwrap(),
            "# edited by the operator\n"
        );
    }

    /// An install outside a clone has no other copy of the variables the
    /// compose file refuses to start without. The example is written; the
    /// operator's `.env` is not, since a scaffolded one would start a node on
    /// the template's values.
    #[test]
    fn scaffolding_writes_the_example_env_and_never_the_env_itself() {
        let root = tempfile::TempDir::new().unwrap();
        scaffold_install(root.path()).unwrap();

        let example = fs::read_to_string(root.path().join(".env.example")).unwrap();
        assert_eq!(example, ENV_EXAMPLE_TEMPLATE);
        for var in [
            "DATABASE_POSTGRES_PASS",
            "DATABASE_APP_PASS",
            "RESOLVER_BASE_URL",
        ] {
            assert!(
                COMPOSE_TEMPLATE.contains(&format!("${{{var}:?")),
                "the compose file no longer requires {var}"
            );
            assert!(
                example.contains(&format!("\n{var}=")),
                "the scaffolded example does not set {var}, which compose requires"
            );
        }
        assert!(!root.path().join(".env").exists());
    }

    /// The example is copied from, never read by the stack, so an install
    /// scaffolded before it was part of the scaffold still starts.
    #[test]
    fn an_install_without_the_example_env_still_starts() {
        let root = tempfile::TempDir::new().unwrap();
        scaffold_install(root.path()).unwrap();
        fs::remove_file(root.path().join(".env.example")).unwrap();

        assert!(missing_scaffold_files(root.path()).is_empty());
    }

    /// What `odal up` checks before invoking compose. A mount source that is a
    /// *directory* is exactly what Docker leaves behind, so it must not count
    /// as present.
    #[test]
    fn a_fabricated_directory_does_not_count_as_a_scaffolded_file() {
        let root = tempfile::TempDir::new().unwrap();
        scaffold_install(root.path()).unwrap();

        let hook = root.path().join("ops/bootstrap/pg-init.sh");
        fs::remove_file(&hook).unwrap();
        fs::create_dir_all(&hook).unwrap();

        assert_eq!(
            missing_scaffold_files(root.path()),
            vec!["ops/bootstrap/pg-init.sh"]
        );
    }

    /// The check every start makes, not only `odal up`: an update's rebuild and
    /// the console's Start used to skip it and boot a stack whose role hook was
    /// missing. Refused before Docker is consulted, so no daemon is needed here.
    #[test]
    fn a_start_is_refused_while_a_mounted_file_is_missing() {
        let root = tempfile::TempDir::new().unwrap();
        scaffold_install(root.path()).unwrap();
        fs::remove_file(root.path().join("ops/bootstrap/pg-init.sh")).unwrap();

        let compose = root.path().join("docker").join(COMPOSE_FILE);
        let refused = preflight_start(&compose, EnvKind::Dev)
            .expect_err("a start with a missing mount source is refused")
            .to_string();
        assert!(refused.contains("ops/bootstrap/pg-init.sh"), "{refused}");
    }

    /// Whether to build is decided by the source tree being present, not by the
    /// profile kind — every self-hosted node is on localhost and so infers
    /// `dev`, which used to force a source build on installs with no source.
    #[test]
    fn source_tree_is_detected_from_the_build_context() {
        let parent = tempfile::TempDir::new().unwrap();

        // A packaged install: <root>/docker/docker-compose.yml, no sibling source.
        let packaged = parent.path().join("install");
        scaffold_install(&packaged).unwrap();
        let compose = packaged.join("docker").join(COMPOSE_FILE);
        assert!(!source_tree_present(&compose));

        // Now place the Dockerfile where the compose `build.context` expects it:
        // `../..` from the compose file's directory, then dpp-engine/docker/.
        let dockerfile = parent
            .path()
            .join("dpp-engine")
            .join("docker")
            .join("node.Dockerfile");
        fs::create_dir_all(dockerfile.parent().unwrap()).unwrap();
        fs::write(&dockerfile, "FROM scratch\n").unwrap();
        assert!(source_tree_present(&compose));
    }
    #[test]
    fn compose_file_is_the_full_stack() {
        assert_eq!(COMPOSE_FILE, "docker-compose.yml");
    }

    /// The process that answers requests is not given the login that may change the
    /// schema. `env_file` hands the node everything in `.env`, which holds that login
    /// under both names, so each has to be blanked for it to be true.
    #[test]
    fn only_the_migration_is_given_the_superuser_login() {
        let (_, from_node) = COMPOSE_TEMPLATE
            .split_once("\n  node:\n")
            .expect("a node service");
        let (node, _) = from_node
            .split_once("\n  resolver:\n")
            .expect("the resolver follows the node");
        for blanked in [
            "DATABASE_MIGRATE_URL: \"\"",
            "DATABASE_MIGRATE_URL_FILE: \"\"",
            "DATABASE_POSTGRES_PASS: \"\"",
        ] {
            assert!(node.contains(blanked), "the node is not given {blanked}");
        }
        assert!(
            !node.contains("${DATABASE_POSTGRES_PASS"),
            "the node is given the superuser password"
        );
        assert!(COMPOSE_TEMPLATE.contains("command: [\"migrate\"]"));
    }

    /// The Postgres image runs its init scripts against a temporary server that
    /// listens on the socket only. A probe without a host uses that socket, and
    /// reports the database healthy before `odal_app` exists.
    #[test]
    fn the_database_is_probed_over_tcp() {
        let dev = include_str!("../../../docker/docker-compose.dev.yml");
        for (file, compose) in [
            (COMPOSE_FILE, COMPOSE_TEMPLATE),
            ("docker-compose.dev.yml", dev),
        ] {
            let probes: Vec<&str> = compose
                .lines()
                .filter(|line| line.contains("pg_isready"))
                .collect();
            assert!(!probes.is_empty(), "{file} has no pg_isready probe");
            for probe in probes {
                assert!(
                    probe.contains("pg_isready -h 127.0.0.1 "),
                    "{file} probes the database over its socket: {probe}"
                );
            }
        }
    }

    #[test]
    fn parse_env_handles_comments_quotes_and_blanks() {
        let password = crate::test_support::new_password();
        let content = format!(
            "\
            # a comment\n\
            \n\
            DATABASE_APP_PASS={password}\n\
            DID_WEB_BASE_URL=\"https://acme.example\"\n\
            ADMIN_USERNAME='admin'\n\
            EMPTY=\n"
        );
        let vars = parse_env(&content);
        assert_eq!(vars.get("DATABASE_APP_PASS"), Some(&password));
        assert_eq!(
            vars.get("DID_WEB_BASE_URL").unwrap(),
            "https://acme.example"
        );
        assert_eq!(vars.get("ADMIN_USERNAME").unwrap(), "admin");
        assert_eq!(vars.get("EMPTY").unwrap(), "");
        assert!(!vars.contains_key("# a comment"));
    }

    /// The cases were taken from running `docker compose --env-file` against a
    /// file containing each one, so this pins agreement with the other parser
    /// that reads the same file rather than a rule invented here.
    #[test]
    fn env_values_are_read_the_way_compose_reads_them() {
        let vars = parse_env(
            "SPACED=value  # trailing comment\n\
             TIGHT=value#nospace\n\
             QUOTED=\"value # inside quotes\"\n\
             SINGLE='value # inside singles'\n\
             PASSWORD=p@ss#word\n\
             TRAILING_WS=value   \n",
        );
        assert_eq!(vars["SPACED"], "value");
        assert_eq!(vars["TIGHT"], "value#nospace");
        assert_eq!(vars["QUOTED"], "value # inside quotes");
        assert_eq!(vars["SINGLE"], "value # inside singles");
        // Truncating at the first `#` would corrupt this, which is why the rule
        // requires whitespace in front of it.
        assert_eq!(vars["PASSWORD"], "p@ss#word");
        assert_eq!(vars["TRAILING_WS"], "value");
    }

    /// The reason this matters: an inline comment used to become part of the
    /// value, so the string the insecure-default check looks for never matched
    /// and a `prod` stack booted on the credential the guard exists to refuse.
    #[test]
    fn an_inline_comment_no_longer_hides_an_insecure_default() {
        let vars = parse_env("ADMIN_USERNAME=admin  # the operator login\n");
        assert_eq!(vars["ADMIN_USERNAME"], "admin");
    }
}
