//! Shared fixtures for the `PostgreSQL` integration tests.
//!
//! Only compiled for tests, and only when the DB session feature is on: these
//! helpers exist so the `rbac_sessions` / `kirino_subject_versions` DDL and the
//! connection policy have one home shared by `database::db_session`'s tests and
//! `rbac::session::db`'s. Two copies would drift, and a drifted fixture is how a
//! broken store passes its own test.
//!
//! Guards that must not be relaxed:
//!
//! - **No default database.** `DATABASE_URL` is required. These tests truncate
//!   tables, and a silent fallback to `localhost:5432/kirino_test` would wipe a
//!   developer's local database of the same name. A missing variable is a
//!   failure that explains how to set it, not a default.
//! - **Loopback only.** The URL's host must be `127.0.0.1`, `::1` or
//!   `localhost`. The suite destroys data; refusing a remote host means a
//!   mistyped or inherited `DATABASE_URL` cannot point it at anything shared.

use std::env;

use lacrymira_pg::PgExecutor;

#[cfg(feature = "rbac-db-session")]
use crate::database::raw;

/// A one-shot latch a test arms to make the store fail at a chosen point.
///
/// Only compiled for tests: the production path never consults it, so the
/// rollback it lets a test observe is the rollback the real method performs.
#[cfg(feature = "rbac-db-session")]
#[derive(Default)]
pub(crate) struct AnchorFault {
    armed: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "rbac-db-session")]
impl AnchorFault {
    /// Arms the fault for the next attempt.
    pub(crate) fn trigger(&self) {
        self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the fault is armed (it is not consumed: a test wants a
    /// deterministic failure for as long as it is set).
    pub(crate) fn is_armed(&self) -> bool {
        self.armed.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(feature = "rbac-db-session")]
impl Clone for AnchorFault {
    fn clone(&self) -> Self {
        Self {
            armed: std::sync::atomic::AtomicBool::new(self.is_armed()),
        }
    }
}

#[cfg(feature = "rbac-db-session")]
impl std::fmt::Debug for AnchorFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnchorFault")
            .field("armed", &self.is_armed())
            .finish()
    }
}

/// One process-wide lock every database test in the crate takes first.
///
/// Tests run in parallel threads and share one database, and `setup_schema`
/// truncates: without this, one test's truncate erases another's rows and the
/// failure reads as a store bug. Serialising here means the suite is safe
/// whatever `--test-threads` the caller passes, and `--include-ignored` keeps
/// ignored tests in the same binary so the lock spans both sets.
///
/// Scope: this is **in-process serialisation only**. Two test processes (or two
/// crates) pointed at the same database still race, and no lock here can make a
/// multi-replica concurrency scenario reproducible - such a test would need its
/// own database. Do not read a green run as evidence about concurrent callers.
static PG_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Waits for exclusive use of the shared database.
pub(crate) async fn pg_guard() -> tokio::sync::MutexGuard<'static, ()> {
    PG_LOCK.lock().await
}

/// The configured database URL, refusing anything that is not obviously a
/// throwaway loopback instance.
///
/// # Panics
///
/// When `DATABASE_URL` is unset, unparsable, or names a host other than
/// `127.0.0.1` / `::1` / `localhost`. Each panic message says what to do: the
/// tests destroy data, so a wrong target must stop the run, not be worked
/// around.
pub(crate) fn database_url() -> String {
    let url = env::var("DATABASE_URL").unwrap_or_else(|_| {
        panic!(
            "DATABASE_URL is not set. These tests truncate tables, so there is no default target. \
             Start one and point at it, e.g.\n  \
             docker run -d --name kirino-pg -e POSTGRES_HOST_AUTH_METHOD=trust \
             -e POSTGRES_USER=kirino -e POSTGRES_DB=kirino_test -p 127.0.0.1:55432:5432 \
             postgres:16-alpine\n  \
             export DATABASE_URL=postgres://kirino@127.0.0.1:55432/kirino_test\n\
             (or `docker compose up -d` with POSTGRES_PASSWORD set, see docker-compose.yml)."
        )
    });
    assert_loopback_url(&url);
    url
}

/// Fails unless **every** host `url` names is a loopback address.
///
/// A PostgreSQL URL can name hosts in two ways, and both are checked:
///
/// - the authority, which may be a comma-separated list of
///   `host[:port]` entries (`postgres://u@h1:5432,h2:5432/db`) - every entry
///   must be loopback, not just the first;
/// - query parameters `host` / `hostaddr`, which can add or override hosts
///   (`postgres://u@127.0.0.1/db?host=db.internal`) - a non-loopback value is
///   refused even when the authority looks local.
///
/// Anything this cannot parse is refused too: the guard exists to stop the
/// suite from truncating the wrong database, so "not understood" must fail
/// closed rather than be allowed through.
fn assert_loopback_url(url: &str) {
    let hosts = hosts_of(url);
    assert!(
        !hosts.is_empty(),
        "DATABASE_URL {url:?} names no host that could be checked; refusing to run"
    );
    for host in &hosts {
        assert!(
            is_loopback_host(host),
            "DATABASE_URL {url:?} names host {host:?}; these tests truncate tables and only run \
             against a loopback instance (127.0.0.1, localhost or ::1). Refusing to touch a \
             remote database."
        );
    }
}

/// Whether `host` is a loopback address or name.
fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Every host named by `url`, from the authority list and from the `host` /
/// `hostaddr` query parameters.
///
/// # Panics
///
/// When the URL has no scheme, no authority, or an unterminated IPv6 literal -
/// the cases where a host exists but cannot be read out, which must not be
/// mistaken for "no remote host".
fn hosts_of(url: &str) -> Vec<String> {
    let Some((scheme, rest)) = url.split_once("://") else {
        panic!("DATABASE_URL {url:?} is not a URL with a scheme; refusing to run");
    };
    assert!(
        scheme.starts_with("postgres"),
        "DATABASE_URL {url:?} is not a PostgreSQL URL; refusing to run"
    );

    // Split off the query string first: `?host=` can name a host of its own and
    // must not be mistaken for part of the path.
    let (authority_and_path, query) = match rest.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (rest, None),
    };
    // Drop any userinfo, then the path.
    let authority = authority_and_path
        .rsplit_once('@')
        .map_or(authority_and_path, |(_, authority)| authority);
    let authority = authority.split('/').next().unwrap_or_default();
    assert!(
        !authority.is_empty(),
        "DATABASE_URL {url:?} has no authority to read a host from; refusing to run"
    );

    let mut hosts = Vec::new();
    for entry in authority.split(',') {
        let entry = entry.trim();
        assert!(
            !entry.is_empty(),
            "DATABASE_URL {url:?} has an empty host entry; refusing to run"
        );
        let host = if let Some(rest) = entry.strip_prefix('[') {
            // Bracketed IPv6 literal, e.g. `[::1]:5432`.
            rest.split_once(']')
                .unwrap_or_else(|| {
                    panic!("DATABASE_URL {url:?} has an unterminated IPv6 literal; refusing to run")
                })
                .0
        } else {
            // `host[:port]`; a bare `:5432` means "default host", which is not
            // loopback unless EXPLICITLY said so elsewhere - refuse it.
            match entry.split_once(':') {
                Some((host, _port)) if !host.is_empty() => host,
                Some(_) => panic!(
                    "DATABASE_URL {url:?} names an empty host (default host); name it explicitly \
                     so the loopback check can see it"
                ),
                None => entry,
            }
        };
        hosts.push(host.to_string());
    }

    for pair in query.unwrap_or_default().split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key == "host" || key == "hostaddr" {
            for host in value.split(',') {
                assert!(
                    !host.trim().is_empty(),
                    "DATABASE_URL {url:?} has an empty {key} parameter; refusing to run"
                );
                hosts.push(host.trim().to_string());
            }
        }
    }
    hosts
}

/// Connects using [`database_url`], panicking with the URL on failure - a test
/// that cannot reach its database should say where it looked, not fail a
/// lookup later.
pub(crate) async fn connect() -> PgExecutor {
    let url = database_url();
    PgExecutor::connect(&url)
        .await
        .unwrap_or_else(|e| panic!("failed to connect to PostgreSQL at {url}: {e}"))
}

/// Creates the tables the session stores need if they do not exist, then
/// truncates them so each test starts empty.
///
/// Two tables: `rbac_sessions` (the session rows) and
/// `kirino_subject_versions` (the per-subject version anchor, which must
/// outlive the rows). The DDL mirrors the statements in `DbSessionStore` and
/// is emitted here rather than through migration tooling, so the tests do not
/// depend on a host's migrations - but it is the same contract the store's
/// `ensure_schema` creates, and both are checked against each other by the
/// tests that run the warm-up.
#[cfg(feature = "rbac-db-session")]
pub(crate) async fn setup_schema(conn: &PgExecutor) {
    conn.execute(&raw::sql(
        "CREATE TABLE IF NOT EXISTS rbac_sessions ( \
            id UUID PRIMARY KEY, \
            subject_id TEXT NOT NULL, \
            active_roles JSONB NOT NULL, \
            context JSONB, \
            version BIGINT NOT NULL DEFAULT 0, \
            expires_at TIMESTAMPTZ NOT NULL, \
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW() \
        )",
        Vec::new(),
    ))
    .await
    .expect("create rbac_sessions table");
    conn.execute(&raw::sql(
        "CREATE TABLE IF NOT EXISTS kirino_subject_versions ( \
            subject_id TEXT PRIMARY KEY, \
            version BIGINT NOT NULL, \
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW() \
        )",
        Vec::new(),
    ))
    .await
    .expect("create kirino_subject_versions table");
    conn.execute(&raw::sql("TRUNCATE TABLE rbac_sessions", Vec::new()))
        .await
        .expect("truncate rbac_sessions table");
    conn.execute(&raw::sql(
        "TRUNCATE TABLE kirino_subject_versions",
        Vec::new(),
    ))
    .await
    .expect("truncate kirino_subject_versions table");
}

/// The instant with sub-microsecond precision dropped.
///
/// `TIMESTAMPTZ` stores whole microseconds while `chrono` keeps nanoseconds, so
/// a row that goes through the database comes back rounded to the microsecond.
/// Comparing at that granularity is the strictest assertion the column can
/// support; tests that care about the *value* (a past instant, a bump) use
/// differences far larger than a microsecond.
#[cfg(feature = "rbac-db-session")]
pub(crate) fn to_stored_precision(
    value: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    let nanos = value.timestamp_subsec_nanos();
    value - chrono::Duration::nanoseconds(i64::from(nanos % 1_000))
}

#[cfg(test)]
mod tests {
    //! Offline checks for the guards above. They need no database: they assert
    //! on the *decision* the fixture makes, which is the part that must never
    //! silently change.

    #[test]
    fn database_url_must_be_loopback() {
        for good in [
            "postgres://kirino@127.0.0.1:55432/kirino_test",
            "postgres://kirino:secret@localhost:5432/kirino_test",
            "postgres://kirino@[::1]:5432/kirino_test",
            "postgresql://127.0.0.1/kirino_test",
            // Every host in a multi-host DSN is loopback.
            "postgres://kirino@127.0.0.1:5432,localhost:5433/kirino_test",
            // A loopback override cannot make a non-loopback authority safe,
            // and a loopback one is fine either way.
            "postgres://kirino@127.0.0.1/kirino_test?host=localhost",
        ] {
            super::assert_loopback_url(good);
        }
    }

    #[test]
    fn database_url_rejects_non_loopback() {
        for bad in [
            "postgres://kirino@db.internal:5432/kirino_test",
            "postgres://kirino@10.1.2.3:5432/kirino_test",
            "postgres://kirino@0.0.0.0:5432/kirino_test",
            "postgres://kirino@[2001:db8::1]:5432/kirino_test",
            // A later host in a multi-host DSN is still a host.
            "postgres://kirino@127.0.0.1:5432,db.internal:5432/kirino_test",
            // A query parameter can point the connection elsewhere entirely.
            "postgres://kirino@127.0.0.1:5432/kirino_test?host=192.0.2.50",
            "postgres://kirino@127.0.0.1:5432/kirino_test?hostaddr=192.0.2.50",
            "postgres://kirino@127.0.0.1:5432/kirino_test?sslmode=disable&host=db.internal",
            // Unparsable: refuse rather than guess.
            "not-a-url",
            "mysql://kirino@127.0.0.1/kirino_test",
            "postgres:///kirino_test",
            "postgres://kirino@:5432/kirino_test",
            "postgres://kirino@[::1/kirino_test",
        ] {
            let panicked = std::panic::catch_unwind(|| super::assert_loopback_url(bad)).is_err();
            assert!(
                panicked,
                "{bad} must be refused by the loopback guard (it is either remote or unparsable)"
            );
        }
    }
}
