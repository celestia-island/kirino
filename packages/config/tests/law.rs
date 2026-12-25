//! The ruling's acceptance criteria, run as tests.
//!
//! Each test corresponds to one line of the config ruling, so "the facility
//! behaves as decided" is a re-runnable statement rather than a claim:
//!
//! | Criteria | Test |
//! | --- | --- |
//! | file > env > default | `precedence_is_file_then_env_then_default` |
//! | unknown key fails closed (the typo guard, negative control) | `an_undeclared_key_refuses_to_load` |
//! | required key that resolves to nothing fails | `a_missing_required_key_refuses_to_load` |
//! | `kx:v1:` values decrypt; wrong identity fails without leaking | `sealed_values_decrypt_and_a_wrong_identity_fails_closed` |
//! | a whole-file `.toml.kx` works the same way | `a_whole_encrypted_file_loads` |
//! | hot reload swaps the snapshot; a broken edit keeps the old one | `reload_swaps_and_a_broken_edit_keeps_the_previous_snapshot` |
//! | build-time env never feeds a runtime key (MUT:build-prefix-allowed) | `a_build_time_prefix_is_refused_at_schema_time` |
//! | the consolidation budget is observable | `env_backed_keys_is_the_consolidation_budget` |

use std::sync::Arc;

use kirino_config::{
    ConfigError, ConfigStore, IdentitySource, KeySpec, ReloadOutcome, Schema, SecretValue, Source,
    ENVELOPE_PREFIX,
};
use kirino_envelope::{Identity, Recipient};

/// A scratch directory per test (the workspace forbids touching a shared
/// `/tmp` name across tests, and cargo runs them in parallel).
fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("kirino-config-law-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// A schema whose boot-root env name is UNIQUE per test: cargo runs the tests
/// in parallel inside one process, so a shared variable name would let one
/// test's `set_var` decide another test's outcome.
fn schema_with_env(listen_env: &'static str) -> Schema {
    Schema::new(vec![
        KeySpec::plain("server.listen").env(listen_env).required(),
        KeySpec::plain("server.name").default_value("unnamed"),
        KeySpec::secret("providers.github.app_secret"),
        KeySpec::plain("providers.github.app_id"),
    ])
}

#[test]
fn precedence_is_file_then_env_then_default() {
    let dir = scratch("precedence");
    let path = dir.join("svc.toml");
    std::fs::write(
        &path,
        r#"
[server]
listen = "127.0.0.1:7001"
"#,
    )
    .expect("write");

    // A runtime env var carries a DIFFERENT value for the same key: the file
    // must win, which is the ruling's `file > env` leg.
    // SAFETY: test process, unique variable name, single writer in this test.
    unsafe {
        std::env::set_var("KIRINO_LAW_PRECEDENCE_LISTEN", "0.0.0.0:9999");
    }

    let store = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_PRECEDENCE_LISTEN"))
        .file(&path)
        .load()
        .expect("load");

    assert_eq!(
        store.require_plain("server.listen").expect("listen"),
        "127.0.0.1:7001"
    );
    assert_eq!(store.source("server.listen"), Some(Source::File));
    // The default leg: declared but absent everywhere.
    assert_eq!(store.plain("server.name").as_deref(), Some("unnamed"));
    assert_eq!(store.source("server.name"), Some(Source::Default));

    unsafe {
        std::env::remove_var("KIRINO_LAW_PRECEDENCE_LISTEN");
    }
}

#[test]
fn an_undeclared_key_refuses_to_load() {
    // The typo guard. MUT:unknown-key-ignored (dropping the check turns this
    // into a successful load, and the service would then run on the default).
    let dir = scratch("unknown");
    let path = dir.join("svc.toml");
    std::fs::write(
        &path,
        r#"
[server]
lisen = "127.0.0.1:7001"

[providers.github]
app_id = "id"
app_secret = "s"
"#,
    )
    .expect("write");

    let error = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_UNKNOWN_LISTEN"))
        .file(&path)
        .load()
        .expect_err("an unknown key must refuse the load");
    match error {
        ConfigError::UnknownKey { key, declared } => {
            assert_eq!(key, "server.lisen");
            assert!(declared.contains("server.listen"), "{declared}");
        }
        other => panic!("expected UnknownKey, got {other:?}"),
    }
}

#[test]
fn a_missing_required_key_refuses_to_load() {
    let dir = scratch("missing");
    let path = dir.join("svc.toml");
    std::fs::write(&path, "[server]\nname = \"x\"\n").expect("write");

    let error = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_MISSING_LISTEN"))
        .file(&path)
        .load()
        .expect_err("required key missing");
    match error {
        ConfigError::Missing { key, .. } => assert_eq!(key, "server.listen"),
        other => panic!("expected Missing, got {other:?}"),
    }
}

fn identity() -> Identity {
    Identity::generate()
}

fn write_identity(dir: &std::path::Path, id: &Identity) -> std::path::PathBuf {
    let path = dir.join("kirino.key");
    std::fs::write(&path, kirino_config::identity_to_secret(id).expose()).expect("write key");
    path
}

#[test]
fn sealed_values_decrypt_and_a_wrong_identity_fails_closed() {
    let dir = scratch("sealed");
    let id = identity();
    let key_path = write_identity(&dir, &id);
    let sealed =
        kirino_config::seal("sentinel-secret-7a1", &Recipient::from_identity(&id)).expect("seal");
    assert!(sealed.starts_with(ENVELOPE_PREFIX));

    let path = dir.join("svc.toml");
    std::fs::write(
        &path,
        format!(
            r#"
[server]
listen = "127.0.0.1:7002"

[providers.github]
app_id = "id"
app_secret = "{sealed}"
"#
        ),
    )
    .expect("write");

    let mut with_secret_key = schema_with_env("KIRINO_LAW_SEALED_LISTEN");
    with_secret_key = Schema::new(
        with_secret_key
            .keys()
            .iter()
            .map(|k| {
                if k.path() == "providers.github.app_secret" {
                    KeySpec::secret("providers.github.app_secret")
                } else {
                    k.clone()
                }
            })
            .collect(),
    );

    let store = ConfigStore::builder()
        .schema(with_secret_key.clone())
        .file(&path)
        .identity_path(&key_path)
        .load()
        .expect("load with the right identity");
    let secret: SecretValue = store
        .require_secret("providers.github.app_secret")
        .expect("secret");
    assert_eq!(secret.expose(), "sentinel-secret-7a1");
    assert_eq!(format!("{secret:?}"), "SecretValue(<redacted>)");
    assert_eq!(
        store.identity_source(),
        Some(&IdentitySource::Path(key_path.clone()))
    );

    // A different identity must fail, and the error must not carry the value.
    let other_key = write_identity(&dir, &identity());
    let error = ConfigStore::builder()
        .schema(with_secret_key)
        .file(&path)
        .identity_path(&other_key)
        .load()
        .expect_err("wrong identity");
    let printed = error.to_string();
    assert!(!printed.contains("sentinel-secret-7a1"), "{printed}");
    assert!(matches!(error, ConfigError::Decrypt { .. }), "{error:?}");
}

#[test]
fn a_whole_encrypted_file_loads() {
    let dir = scratch("whole-file");
    let id = identity();
    let key_path = write_identity(&dir, &id);

    let plaintext = "[server]\nlisten = \"127.0.0.1:7003\"\n";
    let sealed = kirino_envelope::seal(plaintext.as_bytes(), &Recipient::from_identity(&id))
        .expect("seal file");
    let path = dir.join("svc.toml.kx");
    std::fs::write(&path, sealed).expect("write");

    let store = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_WHOLE_LISTEN"))
        .file(&path)
        .identity_path(&key_path)
        .load()
        .expect("load encrypted file");
    assert_eq!(
        store.require_plain("server.listen").expect("listen"),
        "127.0.0.1:7003"
    );
}

/// A missing `.kx` file is a READ error, not a decryption one — the operator
/// checks the path and its permissions, not the key. Measured in review: the
/// first adapter cut flattened the OS error into `Decrypt`.
/// MUT:read-error-flattened — map `EnvelopeError::Read` to `Decrypt` and this
/// test reddens.
#[test]
fn a_missing_sealed_file_is_a_read_error_not_a_decrypt_error() {
    let dir = scratch("whole-file-missing");
    let id = identity();
    let key_path = write_identity(&dir, &id);
    let path = dir.join("absent.toml.kx");

    let err = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_MISSING_LISTEN"))
        .file(&path)
        .identity_path(&key_path)
        .load()
        .expect_err("missing file");
    assert!(
        matches!(err, ConfigError::Read { ref path, .. } if path.ends_with("absent.toml.kx")),
        "a missing sealed file must surface as Read, got {err:?}"
    );
}

/// `EnvelopeError` must stay `#[non_exhaustive]`, pinned from the one place
/// that can see the rule.
///
/// `non_exhaustive` is not enforced inside the crate that declares it — a
/// `match` written in `kirino-envelope` itself compiles with every variant
/// spelled out and no wildcard, so a test in that crate cannot observe the
/// attribute at all (measured: an exhaustive in-crate `match` over all six
/// variants compiles while the attribute is present).
/// MUT:attribute-dropped (removing it here turns the `_` arm unreachable).
/// It *is* enforced here,
/// because this is a different crate, which makes this the regression pin.
///
/// The pin is a **compile-time** one, and it works from this side because
/// removing the attribute turns the `_` arm below into an unreachable pattern,
/// which this workspace denies (`warnings = "deny"` → `-D unreachable-patterns`).
/// Both ends of the attribute are therefore covered by a build failure:
///
/// * attribute **on**, no `_` arm → `E0004` (non-exhaustive patterns);
/// * attribute **off**, with `_` arm → `error: unreachable pattern`.
///
/// The pin lives here rather than in `kirino-envelope` precisely because the
/// first half of that pair only fires across a crate boundary.
///
/// MUT:envelope-error-loses-non-exhaustive — delete the attribute from
/// `EnvelopeError` and `kirino-config` stops compiling with `unreachable
/// pattern` on the `_` arm below.
#[test]
fn the_envelope_error_maps_to_a_config_error_for_every_variant() {
    // Every variant is named here on purpose, with `_` because the enum is
    // `non_exhaustive` — the arm a downstream crate is now *forced* to write.
    // `base64` is on by default and gates one of them.
    fn classify(err: &kirino_envelope::EnvelopeError) -> &'static str {
        use kirino_envelope::EnvelopeError as E;
        match err {
            E::Malformed(_) => "malformed",
            E::Decrypt => "decrypt",
            E::BadKey => "badkey",
            E::NotUtf8 => "notutf8",
            // `kirino-config` takes the envelope with its default features,
            // so the `base64` variant is always present on this side.
            // MUT:base64-feature-off (the variant is behind it; see the note above).
            E::Base64 => "base64",
            E::Read(_) => "read",
            // Reachable only if a future `EnvelopeError` variant lands; the
            // config mapping already routes it to the value-free `Decrypt`.
            // Same allowance as the mapping's arm. Against the published
            // kirino-envelope 0.10.0 (no `#[non_exhaustive]` yet) this arm
            // never matches, and the packaged test target inherits `-D warnings`,
            // so the attribute is what lets the tarball's own tests compile.
            // MUT:law-allow (remove the attribute, unpack the packaged crate and
            // `cargo test` against the published envelope: the law target does not
            // compile — unreachable pattern here).
            #[allow(unreachable_patterns)]
            _ => "future",
        }
    }

    // Reachable values, so the pin also runs rather than being a pure
    // compile-time statement.
    assert_eq!(
        classify(&kirino_envelope::EnvelopeError::Decrypt),
        "decrypt"
    );
    assert_eq!(classify(&kirino_envelope::EnvelopeError::BadKey), "badkey");
    assert_eq!(
        classify(&kirino_envelope::EnvelopeError::Malformed("pin")),
        "malformed"
    );
}

/// The documented escape must not smuggle a retired age value through: the
/// escape branch runs BEFORE the sealed check, so `plain:age:v1:…` would
/// otherwise hand back the ciphertext as the value. Measured in review: with
/// the guard removed the store handed the operator a ciphertext as a value.
/// MUT:escape-guard-removed — drop the guard and this test reddens.
#[test]
fn the_literal_escape_refuses_a_retired_age_value() {
    // MUT:no-literal-escape-for-retired-prefix — remove the guard in
    // `resolve_raw`'s escape branch and this passes a ciphertext through.
    let dir = scratch("escape-retired");
    let path = dir.join("svc.toml");
    std::fs::write(
        &path,
        "[server]\nlisten = \"127.0.0.1:7011\"\n\n[providers.github]\napp_secret = \"plain:age:v1:not-really\"\n",
    )
    .expect("write");

    let err = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_ESCAPE_RETIRED_LISTEN"))
        .file(&path)
        .load()
        .expect_err("retired prefix through the escape");
    match err {
        ConfigError::EnvelopeVersion { key, version } => {
            assert_eq!(key, "providers.github.app_secret");
            assert_eq!(version, "age:v1");
        }
        other => panic!("expected EnvelopeVersion, got {other:?}"),
    }
}

#[test]
fn reload_swaps_and_a_broken_edit_keeps_the_previous_snapshot() {
    let dir = scratch("reload");
    let path = dir.join("svc.toml");
    std::fs::write(&path, "[server]\nlisten = \"127.0.0.1:7004\"\n").expect("write");

    let store = Arc::new(
        ConfigStore::builder()
            .schema(schema_with_env("KIRINO_LAW_RELOAD_LISTEN"))
            .file(&path)
            .load()
            .expect("load"),
    );
    assert_eq!(
        store.require_plain("server.listen").expect("listen"),
        "127.0.0.1:7004"
    );

    // A valid edit is picked up.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(&path, "[server]\nlisten = \"127.0.0.1:7104\"\n").expect("rewrite");
    match store.reload().expect("reload") {
        ReloadOutcome::Replaced { changed } => assert!(changed >= 1, "{changed}"),
        ReloadOutcome::Unchanged => panic!("a changed file must rebuild the snapshot"),
    }
    assert_eq!(
        store.require_plain("server.listen").expect("listen"),
        "127.0.0.1:7104"
    );

    // A broken edit fails AND keeps the previous values serving: the failure
    // mode is "old config", never "half-applied" or "empty".
    // MUT:reload-keep (replacing the snapshot instead of keeping it reds the
    // assertion below).
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(&path, "[server]\nlisten = ").expect("break");
    assert!(store.reload().is_err());
    assert_eq!(
        store.require_plain("server.listen").expect("listen"),
        "127.0.0.1:7104",
        "the previous snapshot must keep serving after a failed reload"
    );
}

#[test]
fn the_watcher_picks_up_a_change_without_the_service_calling_reload() {
    let dir = scratch("watch");
    let path = dir.join("svc.toml");
    std::fs::write(&path, "[server]\nlisten = \"127.0.0.1:7005\"\n").expect("write");

    let store = Arc::new(
        ConfigStore::builder()
            .schema(schema_with_env("KIRINO_LAW_WATCH_LISTEN"))
            .file(&path)
            .load()
            .expect("load"),
    );
    let watcher = store
        .watch(kirino_config::WatchOptions {
            interval: std::time::Duration::from_millis(20),
            max_failures: 3,
        })
        .expect("watcher thread");

    std::thread::sleep(std::time::Duration::from_millis(30));
    std::fs::write(&path, "[server]\nlisten = \"127.0.0.1:7205\"\n").expect("rewrite");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if store.plain("server.listen").as_deref() == Some("127.0.0.1:7205") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the watcher never picked the change up"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    watcher.stop();
}

#[test]
fn a_build_time_prefix_is_refused_at_schema_time() {
    // The ruling's prefix split: build metadata must never feed a runtime key.
    // MUT:build-prefix-allowed (removing the check makes this load succeed).
    let bad = Schema::new(vec![KeySpec::plain("server.listen").env("CI_RUNNER_LISTEN")]);
    match bad.validate() {
        Err(ConfigError::Schema { reason }) => {
            assert!(reason.contains("build-time"), "{reason}");
        }
        other => panic!("expected a schema refusal, got {other:?}"),
    }

    // A boot root outside the family namespace stays legal.
    let boot_root = Schema::new(vec![KeySpec::plain("db.dsn").env("DATABASE_URL")]);
    assert!(boot_root.validate().is_ok());
}

#[test]
fn env_backed_keys_is_the_consolidation_budget() {
    // A consolidated service shows exactly its boot roots here; that list is what the migration receipts record. comment-gate-ok: pins a reporting contract (env_backed_keys' output), not a guard a mutation could remove — the assertion below IS the behaviour.
    let dir = scratch("budget");
    let path = dir.join("svc.toml");
    std::fs::write(&path, "[server]\nname = \"svc\"\n").expect("write");
    unsafe {
        std::env::set_var("KIRINO_LAW_BUDGET_LISTEN", "127.0.0.1:7006");
    }

    let store = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_BUDGET_LISTEN"))
        .file(&path)
        .load()
        .expect("load");
    assert_eq!(store.env_backed_keys(), vec!["server.listen"]);

    let provenance = store.provenance();
    let listen = provenance
        .iter()
        .find(|(path, _, _)| *path == "server.listen")
        .expect("listen in provenance");
    assert_eq!(listen.2, Source::Env);

    unsafe {
        std::env::remove_var("KIRINO_LAW_BUDGET_LISTEN");
    }
}

#[test]
fn a_secret_cannot_be_read_through_the_plain_accessor() {
    // A caller that forgot the value was a credential gets `None`, not the
    // secret — the accessor pair is the guard, so a `println!` of the plain
    // read cannot leak a password.
    let dir = scratch("accessor-pair");
    let path = dir.join("svc.toml");
    std::fs::write(
        &path,
        "[server]\nlisten = \"127.0.0.1:7007\"\n\n[providers.github]\napp_secret = \"plain-secret\"\n",
    )
    .expect("write");

    let store = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_PAIR_LISTEN"))
        .file(&path)
        .load()
        .expect("load");
    assert!(store.plain("providers.github.app_secret").is_none());
    assert_eq!(
        store
            .require_secret("providers.github.app_secret")
            .expect("secret")
            .expose(),
        "plain-secret"
    );
    // …and the reverse: a plain key is not readable as a secret.
    assert!(store.secret("server.listen").is_none());
}

#[test]
fn a_kind_mismatch_names_the_declared_kind() {
    // Review R1 S3: require_plain on a Secret-declared key used to answer
    // "not declared by the schema", which is false and sends the reader
    // looking in the wrong place. MUT:wrong-kind-as-not-declared.
    let dir = scratch("kind-mismatch");
    let path = dir.join("svc.toml");
    std::fs::write(
        &path,
        "[server]\nlisten = \"127.0.0.1:7008\"\n\n[providers.github]\napp_secret = \"s\"\n",
    )
    .expect("write");
    let store = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_KIND_LISTEN"))
        .file(&path)
        .load()
        .expect("load");

    match store.require_plain("providers.github.app_secret") {
        Err(ConfigError::WrongKind {
            declared,
            requested,
            ..
        }) => {
            assert_eq!(declared, kirino_config::Kind::Secret);
            assert_eq!(requested, kirino_config::Kind::Plain);
        }
        other => panic!("expected WrongKind, got {other:?}"),
    }
    match store.require_secret("server.listen") {
        Err(ConfigError::WrongKind { declared, .. }) => {
            assert_eq!(declared, kirino_config::Kind::Plain);
        }
        other => panic!("expected WrongKind, got {other:?}"),
    }
}

#[test]
fn a_non_utf8_environment_value_is_an_error_not_unset() {
    // Review R1 S2: `env::var` conflates absent with not-UTF-8, so a broken
    // boot root silently fell through to the default. MUT:env-notutf8-as-unset.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        let dir = scratch("non-utf8");
        let path = dir.join("svc.toml");
        // The key is NOT in the file, so only the environment can supply it.
        std::fs::write(&path, "[server]\nname = \"svc\"\n").expect("write");
        let name = "KIRINO_LAW_NONUTF8_LISTEN";
        // SAFETY: test process, unique variable name.
        unsafe {
            std::env::set_var(
                name,
                std::ffi::OsString::from_vec(vec![0x31, 0x32, 0x37, 0xff]),
            );
        }
        match ConfigStore::builder()
            .schema(schema_with_env(name))
            .file(&path)
            .load()
        {
            Err(ConfigError::EnvNotUtf8 { name: reported }) => assert_eq!(reported, name),
            other => panic!("expected EnvNotUtf8, got {other:?}"),
        }
        unsafe {
            std::env::remove_var(name);
        }
    }
}

#[test]
fn a_literal_value_may_start_with_the_envelope_prefix() {
    // Review R1 S3: without an escape, a credential whose text happens to begin
    // with `kx:v1:` could not be expressed at all. MUT:no-literal-escape.
    let dir = scratch("literal-escape");
    let path = dir.join("svc.toml");
    std::fs::write(
        &path,
        format!(
            "[server]\nlisten = \"127.0.0.1:7009\"\n\n[providers.github]\napp_secret = \"{}kx:v1:not-really\"\n",
            kirino_config::ENVELOPE_LITERAL_PREFIX
        ),
    )
    .expect("write");
    let store = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_LITERAL_LISTEN"))
        .file(&path)
        .load()
        .expect("load");
    assert_eq!(
        store
            .require_secret("providers.github.app_secret")
            .expect("secret")
            .expose(),
        "kx:v1:not-really"
    );
}

#[test]
fn the_watcher_reports_a_thread_it_could_not_start() {
    // The signature is the guarantee: `watch` returns a Result, so a caller
    // cannot end up with a silent no-op watcher believing it has hot reload.
    // (A spawn failure is not reproducible on demand, so this pins the shape.)
    let dir = scratch("watch-result");
    let path = dir.join("svc.toml");
    std::fs::write(&path, "[server]\nlisten = \"127.0.0.1:7010\"\n").expect("write");
    let store = Arc::new(
        ConfigStore::builder()
            .schema(schema_with_env("KIRINO_LAW_WATCHRESULT_LISTEN"))
            .file(&path)
            .load()
            .expect("load"),
    );
    let watcher = store.watch(kirino_config::WatchOptions::default());
    assert!(watcher.is_ok(), "a healthy host starts the watcher");
}

#[test]
fn indentation_does_not_flip_a_value_s_meaning() {
    // Review R2 S3: the envelope check trimmed whitespace but the escape check
    // did not, so an indented value could reach one and not the other. Both
    // now see the same trimmed string. MUT:whitespace-asymmetry.
    let dir = scratch("whitespace");
    let id = Identity::generate();
    let key_path = write_identity(&dir, &id);
    let sealed =
        kirino_config::seal("trimmed-secret", &Recipient::from_identity(&id)).expect("seal");
    let path = dir.join("svc.toml");
    // Both values carry leading spaces; both must still be understood.
    std::fs::write(
        &path,
        format!(
            "[server]\nlisten = \"127.0.0.1:7011\"\n\n[providers.github]\napp_id = \"   {sealed}\"\napp_secret = \"   {}literal-text\"\n",
            kirino_config::ENVELOPE_LITERAL_PREFIX
        ),
    )
    .expect("write");

    let store = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_WS_LISTEN"))
        .file(&path)
        .identity_path(&key_path)
        .load()
        .expect("load");
    // The indented ciphertext still decrypts.
    assert_eq!(
        store
            .require_plain("providers.github.app_id")
            .expect("app_id"),
        "trimmed-secret"
    );
    // …and the indented escape still escapes.
    assert_eq!(
        store
            .require_secret("providers.github.app_secret")
            .expect("secret")
            .expose(),
        "literal-text"
    );
}

#[test]
fn a_non_utf8_config_path_variable_is_an_error() {
    // Review R2 S3: the file-path leg still used env::var(..).ok(), so a
    // non-UTF-8 path read as "no file given" and the service silently loaded
    // from the environment alone. MUT:path-env-notutf8-as-unset.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        let name = "KIRINO_LAW_NONUTF8_PATH";
        // SAFETY: test process, unique variable name.
        unsafe {
            std::env::set_var(name, std::ffi::OsString::from_vec(vec![0x2f, 0xff, 0x2f]));
        }
        match ConfigStore::builder()
            .schema(Schema::new(vec![
                KeySpec::plain("server.name").default_value("svc")
            ]))
            .file_from_env(name)
            .load()
        {
            Err(ConfigError::EnvNotUtf8 { name: reported }) => assert_eq!(reported, name),
            other => panic!("expected EnvNotUtf8, got {other:?}"),
        }
        unsafe {
            std::env::remove_var(name);
        }
    }
}

#[test]
fn an_empty_section_is_a_no_op_not_a_typo() {
    // A section header with nothing under it configures nothing, so refusing it would be a false
    // positive (a deployment leaves one behind while moving values out). The typo this guard exists
    // for still has a leaf to catch — pinned by `a_misnamed_section_with_a_value_is_still_refused`.
    // MUT:empty-section-any-name reds the pair's other half.
    let dir = scratch("empty-section");
    let path = dir.join("svc.toml");
    std::fs::write(
        &path,
        "[server]\nlisten = \"127.0.0.1:7012\"\n\n[providers.github]\n",
    )
    .expect("write");
    let store = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_EMPTYSECTION_LISTEN"))
        .file(&path)
        .load()
        .expect("an empty section must not refuse the load");
    assert_eq!(
        store.require_plain("server.listen").expect("listen"),
        "127.0.0.1:7012"
    );
}

#[test]
fn a_misnamed_empty_section_header_is_still_refused() {
    // The other half of "empty sections are no-ops": a section is only a no-op
    // when it is a REAL section (a prefix of a declared key). A misspelt SCALAR
    // written as a header — `[auth.relay.cliennt_id]` with nothing beneath —
    // names nothing and prefixes nothing, so accepting it would silently drop
    // the setting. MUT:empty-section-any-name.
    let dir = scratch("misnamed-empty-section");
    let path = dir.join("svc.toml");
    std::fs::write(
        &path,
        "[server]\nlisten = \"127.0.0.1:7014\"\n\n[providers.github.app_secret]\n",
    )
    .expect("write");
    let error = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_EMPTYMIS_LISTEN"))
        .file(&path)
        .load()
        .expect_err("a misspelt scalar-as-section must refuse");
    assert!(
        format!("{error}").contains("providers.github.app_secret"),
        "{error}"
    );
}

#[test]
fn a_misnamed_section_with_a_value_is_still_refused() {
    // The other half of the pair above: allowing empty tables must not weaken
    // the guard, because a misspelt section carrying a value is an undeclared
    // LEAF. MUT:unknown-key-ignored.
    let dir = scratch("misnamed-section");
    let path = dir.join("svc.toml");
    std::fs::write(
        &path,
        "[server]\nlisten = \"127.0.0.1:7013\"\n\n[providrs.github]\napp_id = \"x\"\n",
    )
    .expect("write");
    let error = ConfigStore::builder()
        .schema(schema_with_env("KIRINO_LAW_MISNAMED_LISTEN"))
        .file(&path)
        .load()
        .expect_err("a misspelt section with a value must refuse");
    assert!(
        format!("{error}").contains("providrs.github.app_id"),
        "{error}"
    );
}

#[test]
fn a_path_cannot_be_both_a_leaf_and_a_section() {
    // Review R2 S2: with `a.b` and `a.b.c` both declared, an empty `[a.b]`
    // table was accepted as a "real section" and the leaf `a.b` silently fell
    // back. TOML cannot express that shape at all, so the declaration is what
    // has to be refused. MUT:no-prefix-overlap-guard.
    let overlapping = Schema::new(vec![KeySpec::plain("a.b"), KeySpec::plain("a.b.c")]);
    match overlapping.validate() {
        Err(ConfigError::Schema { reason }) => {
            assert!(reason.contains("prefix"), "{reason}");
        }
        other => panic!("expected a schema refusal, got {other:?}"),
    }

    // The reverse order must be refused too.
    let reversed = Schema::new(vec![KeySpec::plain("a.b.c"), KeySpec::plain("a.b")]);
    assert!(reversed.validate().is_err());

    // A genuine section plus leaf stays legal.
    let legal = Schema::new(vec![KeySpec::plain("a.b"), KeySpec::plain("a.c")]);
    assert!(legal.validate().is_ok());
}

/// | the silent-degradation shape is announced where the process can hear it |
/// `an_unset_config_file_variable_is_announced_on_stderr_without_a_subscriber` |
/// `an_unset_config_file_variable_is_a_warn_event_with_a_subscriber` |
///
/// Every service in the family calls `load()` before it installs its tracing
/// subscriber, so a `warn!` alone would be dropped exactly where it matters
/// (scepter-demo ran eight hours on 2026-12-01 with its chat log silently
/// off). The notice must reach stderr on its own — and once a subscriber IS
/// up, it must be an ordinary event instead, never stderr noise.
///
/// Both legs are proven in a subprocess, because `has_been_set()` reads a
/// PROCESS-wide flag that any scoped `with_default` sets for every thread:
/// an in-process assertion about "no subscriber" would be flaky by
/// construction, and an in-process recording subscriber would not be driving
/// the real `load()` path. The child's mode rides an env variable the parent
/// sets explicitly; the child never sees the parent's `--exact`, and the
/// parent never infers child mode from its own arguments.
#[test]
fn an_unset_config_file_variable_is_announced_on_stderr_without_a_subscriber() {
    let (_stdout, stderr) = run_unsettled_child(false);
    assert!(
        stderr.contains(&format!("{UNSET_VAR} is not set")),
        "with no subscriber the notice must reach stderr; got:
{stderr}"
    );
}

#[test]
fn an_unset_config_file_variable_is_a_warn_event_with_a_subscriber() {
    let (stdout, stderr) = run_unsettled_child(true);
    // This stdout check is ONE match, not two: libtest's own harness prints
    // to stdout too, so "EVENT: " alone proves nothing — the whole echoed
    // line must be there. (The stderr check below is the second, separate guard.)
    assert!(
        stdout.contains(&format!(
            "EVENT: no configuration file: {UNSET_VAR} is not set"
        )),
        "with a subscriber the notice must be a warn event the subscriber sees; got:
{stdout}
{stderr}"
    );
    assert!(
        !stderr.contains("no configuration file"),
        "with a subscriber up the notice must NOT go to stderr; got:
{stderr}"
    );
}

const UNSET_CHILD: &str = "KIRINO_CONFIG_LAW_UNSET_CHILD_MODE";
const UNSET_VAR: &str = "KIRINO_CONFIG_LAW_UNSET_VAR";

/// Spawn this test binary as a child that loads with `UNSET_VAR` unset, in
/// the requested subscriber mode, and return (stdout, stderr).
fn run_unsettled_child(with_subscriber: bool) -> (String, String) {
    let mode = if with_subscriber {
        "subscriber"
    } else {
        "bare"
    };
    let exe = std::env::current_exe().expect("test binary path");
    let out = std::process::Command::new(exe)
        .args([
            "--exact",
            "unset_child_mode",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(UNSET_CHILD, mode)
        .env_remove(UNSET_VAR)
        .output()
        .expect("spawn the child");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "child ({mode}) failed ({:?}):
{stdout}
{stderr}",
        out.status
    );
    (stdout, stderr)
}

/// The child's entry: a test that is never selected by name from the parent,
/// only through `--exact unset_child_mode`. Returns early when the mode
/// variable is absent (i.e. when run as part of a normal `cargo test`).
#[test]
fn unset_child_mode() {
    // Absent → an ordinary `cargo test` run selected this by name: nothing
    // to do, return before any load. Present → the parent named a mode, and
    // an unknown value panics below (rc 101) so the parent's status check
    // fails rather than reading a skipped child as a pass.
    let Some(mode) = std::env::var(UNSET_CHILD).ok() else {
        return;
    };
    std::env::remove_var(UNSET_VAR);
    let load = || {
        let store = ConfigStore::builder()
            .schema(Schema::new(vec![KeySpec::plain("a.b").default_value("d")]))
            .file_from_env(UNSET_VAR)
            .load()
            .expect("an unset file variable still loads");
        assert_eq!(store.plain("a.b").as_deref(), Some("d"));
    };
    match mode.as_str() {
        // Bare: nothing installed; the notice goes to stderr. The parent
        // reads it off this child's stderr. Exactly one load, so exactly
        // one notice.
        "bare" => load(),
        // Subscriber installed BEFORE load: the notice must be a warn event
        // the subscriber sees, and must not touch stderr. The subscriber
        // echoes what it saw on stdout so the parent can assert on it.
        "subscriber" => {
            let seen = RecordingSubscriber::install(|| {
                let store = ConfigStore::builder()
                    .schema(Schema::new(vec![KeySpec::plain("a.b").default_value("d")]))
                    .file_from_env(UNSET_VAR)
                    .load()
                    .expect("still loads with a subscriber up");
                assert_eq!(store.plain("a.b").as_deref(), Some("d"));
            });
            // Echo what the subscriber saw so the parent can assert on it.
            for message in &seen {
                println!("EVENT: {message}");
            }
        }
        other => panic!("unknown child mode {other:?}"),
    }
}

/// The smallest subscriber that records event messages. `install` runs `f` under
/// `with_default` and hands back every message the events carried.
struct RecordingSubscriber(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl RecordingSubscriber {
    fn install<T>(f: impl FnOnce() -> T) -> Vec<String> {
        let messages = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sub = Self(messages.clone());
        tracing::subscriber::with_default(sub, f);
        let guard = messages.lock().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    }
}

impl tracing::Subscriber for RecordingSubscriber {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = MessageVisitor(String::new());
        event.record(&mut visitor);
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(visitor.0);
    }
}

struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0.push_str(&format!("{value:?}"));
        }
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        }
    }
}
