//! Shared fixtures for the `PostgreSQL` integration tests.
//!
//! Only compiled for tests, and only when the DB session feature is on: these
//! helpers exist so the `rbac_sessions` DDL and the connection policy have one
//! home shared by `database::db_session`'s tests and `rbac::session::db`'s.
//! Two copies would drift, and a drifted fixture is how a broken store shard
//! passes its own test.

use std::env;

use lacrymira_pg::PgExecutor;

use crate::database::raw;

/// Default connection string used when `DATABASE_URL` is unset. Matches the
/// `docker-compose.yml` defaults.
const DEFAULT_DATABASE_URL: &str = "postgres://kirino:kirino@localhost:5432/kirino_test";

/// One process-wide lock every database test in the crate takes first.
///
/// Tests run in parallel threads and share one database, and `setup_schema`
/// truncates: without this, one test's truncate erases another's rows and the
/// failure reads as a store bug. Serialising here means the suite is safe
/// whatever `--test-threads` the caller passes, and `--include-ignored` keeps
/// ignored tests in the same binary so the lock spans both sets.
static PG_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Waits for exclusive use of the shared database.
pub(crate) async fn pg_guard() -> tokio::sync::MutexGuard<'static, ()> {
    PG_LOCK.lock().await
}

/// Connects using `DATABASE_URL`, panicking with the URL on failure - a test
/// that cannot reach its database should say where it looked, not fail a
/// lookup later.
pub(crate) async fn connect() -> PgExecutor {
    let url = env::var("DATABASE_URL").unwrap_or_else(|_| DEFAULT_DATABASE_URL.to_string());
    PgExecutor::connect(&url)
        .await
        .unwrap_or_else(|e| panic!("failed to connect to PostgreSQL at {url}: {e}"))
}

/// Creates the `rbac_sessions` table if it does not exist, then truncates it so
/// each test starts from an empty table.
///
/// The DDL mirrors the statements in `DbSessionStore` and is emitted here
/// rather than through migration tooling, so the tests do not depend on a
/// host's migrations. The `version` column is part of it because
/// `save_session` and `bump_version` write it and `load_session` reads it back;
/// `updated_at` is database-maintained.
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
    conn.execute(&raw::sql("TRUNCATE TABLE rbac_sessions", Vec::new()))
        .await
        .expect("truncate rbac_sessions table");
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
