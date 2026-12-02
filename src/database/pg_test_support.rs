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

use crate::database::raw;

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

/// Fails unless `url` names a loopback host.
fn assert_loopback_url(url: &str) {
    let Some((_, rest)) = url.split_once("://") else {
        panic!("DATABASE_URL {url:?} is not a URL with a scheme");
    };
    // Strip any userinfo before the host, then the port and path after it.
    let host_port = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        // Bracketed IPv6 literal, e.g. `[::1]:5432`.
        rest.split_once(']')
            .unwrap_or_else(|| panic!("DATABASE_URL {url:?} has an unterminated IPv6 literal"))
            .0
    } else {
        host_port.split([':', '/', '?']).next().unwrap_or_default()
    };
    assert!(
        matches!(host, "127.0.0.1" | "localhost" | "::1"),
        "DATABASE_URL {url:?} points at host {host:?}; these tests truncate tables and only run \
         against a loopback instance (127.0.0.1, localhost or ::1). Refusing to touch a remote \
         database."
    );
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
        ] {
            super::assert_loopback_url(good);
        }
        for bad in [
            "postgres://kirino@db.internal:5432/kirino_test",
            "postgres://kirino@10.1.2.3:5432/kirino_test",
            "postgres://kirino@0.0.0.0:5432/kirino_test",
            "postgres://kirino@[2001:db8::1]:5432/kirino_test",
        ] {
            let panicked = std::panic::catch_unwind(|| super::assert_loopback_url(bad)).is_err();
            assert!(
                panicked,
                "{bad} names a non-loopback host and must be refused"
            );
        }
    }
}
