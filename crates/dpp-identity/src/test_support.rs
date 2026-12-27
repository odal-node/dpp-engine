pub(crate) fn temp_keystore_passphrase() -> (tempfile::TempDir, String) {
    let dir = tempfile::Builder::new()
        .rand_bytes(24)
        .tempdir()
        .expect("temp dir");
    let passphrase = dir
        .path()
        .file_name()
        .expect("a named directory")
        .to_string_lossy()
        .into_owned();
    (dir, passphrase)
}
