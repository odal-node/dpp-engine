//! A secret setting, given as `NAME` or as the file that `NAME_FILE` names.
//!
//! A secret store hands a node its secrets as files, often in memory only. This
//! is the one reader of the names in [`NAMES`], so that each of them takes both
//! forms and follows the same rules.
//!
//! A file that cannot be used is an error, never an unset setting: a node must
//! not start on a fallback because its secret could not be read. A message names
//! settings and the operating system's reason, and nothing that a setting or a
//! file holds.

/// Every setting that can be read from a file.
pub const NAMES: [&str; 11] = [
    "KEY_STORE_PASSPHRASE",
    "ADMIN_PASSWORD",
    "DATABASE_URL",
    "DATABASE_MIGRATE_URL",
    "NATS_URL",
    "REDIS_URL",
    "MTLS_PROXY_SHARED_SECRET",
    "EU_REGISTRY_CLIENT_SECRET",
    "BACKUP_S3_SECRET_ACCESS_KEY",
    "SNAPSHOT_S3_SECRET_ACCESS_KEY",
    "SEAL_EIDEASY_HMAC_KEY",
];

/// Why a secret setting cannot be used. It names settings, never what they hold.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SecretError(String);

/// The setting `name`: the value of `name`, or the content of the file that
/// `name_FILE` names, less one trailing line ending. `None` when neither is set;
/// a blank one counts as unset.
///
/// # Errors
/// Both forms set, or a named file that is missing, unreadable, a directory, not
/// UTF-8, empty or only white space.
pub fn resolve(
    name: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<String>, SecretError> {
    let file_setting = format!("{name}_FILE");
    let set = |name: &str| lookup(name).filter(|v| !v.trim().is_empty());
    match (set(name), set(&file_setting)) {
        (Some(_), Some(_)) => Err(SecretError(format!(
            "both {name} and {file_setting} are set: set one of them"
        ))),
        (value, None) => Ok(value),
        (None, Some(path)) => read_file(&file_setting, &path).map(Some),
    }
}

/// The secret in the file at `path`, which `setting` names.
///
/// No message repeats `path`: an operator may put the secret itself where its
/// path belongs.
fn read_file(setting: &str, path: &str) -> Result<String, SecretError> {
    let mut content = std::fs::read_to_string(path)
        .map_err(|e| SecretError(format!("{setting}: cannot read the file it names: {e}")))?;
    if content.ends_with('\n') {
        content.pop();
        if content.ends_with('\r') {
            content.pop();
        }
    }
    if content.trim().is_empty() {
        return Err(SecretError(format!(
            "{setting}: the file it names is empty or only white space"
        )));
    }
    Ok(content)
}

/// [`resolve`], for a setting that has to be there.
///
/// # Errors
/// As [`resolve`], and when neither form is set.
pub fn resolve_required(
    name: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<String, SecretError> {
    resolve(name, lookup)?
        .ok_or_else(|| SecretError(format!("missing required env var: {name} (or {name}_FILE)")))
}

/// The process environment, as [`resolve`] reads it. A path that is not Unicode
/// is kept, so that it fails to open: read as unset, it would let a start go on
/// without the secret.
pub fn env_lookup(name: &str) -> Option<String> {
    if name.ends_with("_FILE") {
        std::env::var_os(name).map(|path| path.to_string_lossy().into_owned())
    } else {
        std::env::var(name).ok()
    }
}

/// [`resolve`] over the process environment.
///
/// # Errors
/// As [`resolve`].
pub fn optional(name: &str) -> Result<Option<String>, SecretError> {
    resolve(name, env_lookup)
}

/// [`resolve_required`] over the process environment.
///
/// # Errors
/// As [`resolve_required`].
pub fn required(name: &str) -> Result<String, SecretError> {
    resolve_required(name, env_lookup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    /// A setting's two forms, without the process environment.
    fn vars(set: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        move |name| {
            set.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    /// A value made up for one run.
    fn generated() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    fn file(dir: &Path, content: &[u8]) -> PathBuf {
        let path = dir.join("secret");
        std::fs::write(&path, content).expect("write the secret file");
        path
    }

    /// What `S` reads as when only `S_FILE` is set, to a file holding `content`.
    fn read(content: &[u8]) -> Result<Option<String>, SecretError> {
        let dir = tempfile::tempdir().expect("a directory");
        let path = file(dir.path(), content);
        resolve("S", vars(&[("S_FILE", path.to_str().expect("UTF-8"))]))
    }

    /// The refusal for `S_FILE=path`, which has to name the setting and not what
    /// it holds.
    fn refusal(path: &Path) -> String {
        let shown = path.to_str().expect("UTF-8");
        let message = resolve("S", vars(&[("S_FILE", shown)]))
            .expect_err("the file cannot be used")
            .to_string();
        assert!(message.contains("S_FILE"), "{message}");
        assert!(!message.contains(shown), "{message}");
        message
    }

    #[test]
    fn the_value_is_taken_as_it_is() {
        let value = resolve("S", vars(&[("S", " a value \n")])).unwrap();
        assert_eq!(value.as_deref(), Some(" a value \n"));
    }

    #[test]
    fn a_file_is_read_where_only_the_file_form_is_set() {
        let value = generated();
        assert_eq!(read(value.as_bytes()).unwrap(), Some(value));
    }

    #[test]
    fn exactly_one_trailing_line_ending_is_removed_and_nothing_else() {
        for (content, value) in [
            ("s\n", "s"),
            ("s\r\n", "s"),
            ("s\n\n", "s\n"),
            ("s\r\n\r\n", "s\r\n"),
            ("s\r", "s\r"),
            (" s \t", " s \t"),
            ("\ns\n", "\ns"),
        ] {
            let got = read(content.as_bytes()).unwrap();
            assert_eq!(got.as_deref(), Some(value), "{content:?}");
        }
    }

    #[test]
    fn neither_form_is_unset_and_a_blank_one_counts_as_unset() {
        for set in [
            &[][..],
            &[("S", "")],
            &[("S", " \t")],
            &[("S_FILE", "")],
            &[("S_FILE", " ")],
            &[("S", ""), ("S_FILE", " ")],
        ] {
            assert_eq!(resolve("S", vars(set)).unwrap(), None, "{set:?}");
        }
    }

    #[test]
    fn a_blank_form_leaves_the_other_one_in_force() {
        let dir = tempfile::tempdir().expect("a directory");
        let value = generated();
        let path = file(dir.path(), value.as_bytes());
        let path = path.to_str().expect("UTF-8");

        let from_file = resolve("S", vars(&[("S", ""), ("S_FILE", path)])).unwrap();
        assert_eq!(from_file, Some(value));
        let from_value = resolve("S", vars(&[("S", "v"), ("S_FILE", " ")])).unwrap();
        assert_eq!(from_value.as_deref(), Some("v"));
    }

    #[test]
    fn both_forms_set_is_refused_and_both_are_named() {
        let dir = tempfile::tempdir().expect("a directory");
        let (value, content) = (generated(), generated());
        let path = file(dir.path(), content.as_bytes());
        let path = path.to_str().expect("UTF-8");
        let message = resolve("S", vars(&[("S", &value), ("S_FILE", path)]))
            .expect_err("two sources for one secret")
            .to_string();
        assert!(message.contains("S and S_FILE"), "{message}");
        assert!(!message.contains(&value), "{message}");
        assert!(!message.contains(&content), "{message}");
    }

    #[test]
    fn a_missing_file_is_refused_with_the_systems_reason() {
        let dir = tempfile::tempdir().expect("a directory");
        let message = refusal(&dir.path().join("absent"));
        let reason = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(
            message.contains("os error") || message.contains(&reason.to_string()),
            "{message}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_may_not_be_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("a directory");
        let path = file(dir.path(), generated().as_bytes());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        if std::fs::read(&path).is_ok() {
            // Run as a user no permission stops, such as root.
            return;
        }
        let message = refusal(&path);
        assert!(message.contains("ermission denied"), "{message}");
    }

    #[test]
    fn a_directory_is_refused() {
        let dir = tempfile::tempdir().expect("a directory");
        refusal(dir.path());
    }

    #[test]
    fn a_file_that_is_not_utf_8_is_refused_without_its_content() {
        let dir = tempfile::tempdir().expect("a directory");
        let content = generated();
        let bytes = [content.as_bytes(), &[0xff, 0xfe]].concat();
        let message = refusal(&file(dir.path(), &bytes));
        assert!(message.contains("UTF-8"), "{message}");
        assert!(!message.contains(&content), "{message}");
    }

    #[test]
    fn an_empty_file_and_one_of_white_space_are_refused() {
        for content in ["", "\n", "\r\n", "  \t\n\n"] {
            let dir = tempfile::tempdir().expect("a directory");
            let message = refusal(&file(dir.path(), content.as_bytes()));
            assert!(message.contains("empty"), "{content:?}: {message}");
        }
    }

    /// An operator who puts the secret itself where its path belongs.
    #[test]
    fn a_secret_given_as_the_path_is_not_shown() {
        let secret = format!("{}/{}", generated(), generated());
        let message = resolve("S", vars(&[("S_FILE", &secret)]))
            .expect_err("not a file")
            .to_string();
        assert!(message.contains("S_FILE"), "{message}");
        for part in secret.split('/') {
            assert!(!message.contains(part), "{message}");
        }
    }

    #[test]
    fn a_required_setting_that_is_unset_names_both_forms() {
        let message = resolve_required("S", vars(&[("S", " ")]))
            .expect_err("required")
            .to_string();
        assert_eq!(message, "missing required env var: S (or S_FILE)");
    }
}
