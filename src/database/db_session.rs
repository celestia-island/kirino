use anyhow::Result;
use uuid::Uuid;

use async_trait::async_trait;
use lacrymira::Value;
use lacrymira_pg::PgExecutor;

use crate::{
    database::raw,
    rbac::store::persistence::{PersistentSessionStore, SessionRow},
};

#[derive(Debug, Clone)]
pub struct DbSessionStore {
    conn: PgExecutor,
}

impl DbSessionStore {
    pub fn new(conn: PgExecutor) -> Self {
        Self { conn }
    }

    /// Deletes every session row of `subject_id` and reports how many were
    /// deleted. One statement, so replicas revoking the same subject
    /// concurrently cannot interleave a read of the ids with the delete.
    async fn delete_sessions_of(conn: &PgExecutor, subject_id: &str) -> Result<usize> {
        let cmd = raw::sql(
            "DELETE FROM rbac_sessions WHERE subject_id = $1",
            vec![Value::Text(subject_id.to_string())],
        );
        let deleted = raw::affected(&conn.execute(&cmd).await?);
        Ok(usize::try_from(deleted).unwrap_or(usize::MAX))
    }
}

/// The `INSERT` used by [`DbSessionStore::save_session`], alone so a test can
/// check its shape without a database.
///
/// One column list, one placeholder per column: `$5` is the row's `version`
/// and `$7` its `created_at`. The row's own timestamps are authoritative - a
/// `NOW()` in the `created_at` slot would silently re-date a session that was
/// restored from elsewhere - and `updated_at` is the only column left to the
/// database.
fn save_session_sql() -> String {
    "INSERT INTO rbac_sessions (id, subject_id, active_roles, context, version, expires_at, \
     created_at) VALUES ($1, $2, $3::jsonb, $4::jsonb, $5, $6, $7)"
        .to_string()
}

#[async_trait]
impl PersistentSessionStore for DbSessionStore {
    async fn save_session(&self, row: &SessionRow) -> Result<()> {
        let roles_json = serde_json::to_string(&row.active_roles)?;
        let context_str = row
            .context
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let cmd = raw::sql(
            save_session_sql(),
            vec![
                Value::Uuid(row.id.to_string()),
                Value::Text(row.subject_id.clone()),
                Value::Text(roles_json),
                context_str.map_or(Value::Null, Value::Text),
                Value::I64(i64::try_from(row.version).unwrap_or(i64::MAX)),
                Value::Timestamp(row.expires_at.to_rfc3339()),
                Value::Timestamp(row.created_at.to_rfc3339()),
            ],
        );
        self.conn.execute(&cmd).await?;

        Ok(())
    }

    /// Loads a session row by id. Reads `version` back from the row rather
    /// than assuming 0: the version is what makes a session stale after a
    /// privilege change, so a reloaded session that reports a made-up 0 would
    /// silently defeat every [`bump_version`](Self::bump_version) that happened
    /// while it was unloaded.
    async fn load_session(&self, id: Uuid) -> Result<Option<SessionRow>> {
        let cmd = raw::sql(
            "SELECT id, subject_id, active_roles, context, version, expires_at, created_at FROM rbac_sessions WHERE id = $1",
            vec![Value::Uuid(id.to_string())],
        );
        if let Some((columns, row)) = raw::first_row(&self.conn.execute(&cmd).await?) {
            let active_roles: Vec<String> = {
                let raw_json = raw::as_text(raw::cell(columns, row, "active_roles")?)?;
                serde_json::from_str(&raw_json).map_err(|e| {
                    anyhow::anyhow!("corrupted active_roles JSON for session {}: {e}", id)
                })?
            };
            let context: Option<serde_json::Value> =
                match raw::as_opt_text(raw::cell(columns, row, "context")?) {
                    Ok(Some(s)) => Some(serde_json::from_str(&s).map_err(|e| {
                        anyhow::anyhow!("corrupted context JSON for session {}: {e}", id)
                    })?),
                    Ok(None) => None,
                    Err(e) => {
                        tracing::warn!(target: "kirino::database::pg_session",
                        "failed to read context for session {}: {e}", id);
                        None
                    }
                };
            let expires_at_str = raw::as_text(raw::cell(columns, row, "expires_at")?)?;
            let expires_at =
                chrono::DateTime::parse_from_rfc3339(&expires_at_str)?.with_timezone(&chrono::Utc);
            let created_at_str = raw::as_text(raw::cell(columns, row, "created_at")?)?;
            let created_at =
                chrono::DateTime::parse_from_rfc3339(&created_at_str)?.with_timezone(&chrono::Utc);
            let subject_id = raw::as_text(raw::cell(columns, row, "subject_id")?)?;
            let version = raw::as_i64(raw::cell(columns, row, "version")?)?;
            Ok(Some(SessionRow {
                id,
                subject_id,
                active_roles,
                context,
                version: u64::try_from(version).map_err(|_| {
                    anyhow::anyhow!("negative session version {version} for session {id}")
                })?,
                expires_at,
                created_at,
            }))
        } else {
            Ok(None)
        }
    }

    async fn delete_session(&self, id: Uuid) -> Result<()> {
        let cmd = raw::sql(
            "DELETE FROM rbac_sessions WHERE id = $1",
            vec![Value::Uuid(id.to_string())],
        );
        self.conn.execute(&cmd).await?;

        Ok(())
    }

    async fn update_roles(&self, id: Uuid, active_roles: &[String]) -> Result<()> {
        let roles_json = serde_json::to_string(active_roles)?;
        let cmd = raw::sql(
            "UPDATE rbac_sessions SET active_roles = $1::jsonb, updated_at = NOW() WHERE id = $2",
            vec![Value::Text(roles_json), Value::Uuid(id.to_string())],
        );
        if raw::affected(&self.conn.execute(&cmd).await?) == 0 {
            return Err(anyhow::anyhow!("session {} not found", id));
        }
        Ok(())
    }

    async fn cleanup_expired(&self) -> Result<usize> {
        let cmd = raw::sql(
            "DELETE FROM rbac_sessions WHERE expires_at < NOW()",
            Vec::new(),
        );
        let n = raw::affected(&self.conn.execute(&cmd).await?);
        Ok(n as usize)
    }

    async fn load_session_metadata(&self, subject_id: &str) -> Result<Option<SessionRow>> {
        let cmd = raw::sql(
            "SELECT id, subject_id, active_roles, context, version, expires_at, created_at FROM rbac_sessions WHERE subject_id = $1 ORDER BY created_at DESC LIMIT 1",
            vec![Value::Text(subject_id.to_string())],
        );
        if let Some((columns, row)) = raw::first_row(&self.conn.execute(&cmd).await?) {
            let version: i64 = raw::as_i64(raw::cell(columns, row, "version")?)?;
            Ok(Some(SessionRow {
                id: raw::as_uuid(raw::cell(columns, row, "id")?)?,
                subject_id: raw::as_text(raw::cell(columns, row, "subject_id")?)?,
                active_roles: serde_json::from_str(&raw::as_text(raw::cell(
                    columns,
                    row,
                    "active_roles",
                )?)?)?,
                context: raw::as_opt_text(raw::cell(columns, row, "context")?)?
                    .map(|s| serde_json::from_str(&s))
                    .transpose()?,
                version: version as u64,
                expires_at: chrono::DateTime::parse_from_rfc3339(&raw::as_text(raw::cell(
                    columns,
                    row,
                    "expires_at",
                )?)?)?
                .with_timezone(&chrono::Utc),
                created_at: chrono::DateTime::parse_from_rfc3339(&raw::as_text(raw::cell(
                    columns,
                    row,
                    "created_at",
                )?)?)?
                .with_timezone(&chrono::Utc),
            }))
        } else {
            Ok(None)
        }
    }

    async fn bump_version(&self, subject_id: &str, version: u64) -> Result<()> {
        let cmd = raw::sql(
            "UPDATE rbac_sessions SET version = $1 WHERE subject_id = $2",
            vec![
                Value::I64(version as i64),
                Value::Text(subject_id.to_string()),
            ],
        );
        self.conn.execute(&cmd).await?;
        Ok(())
    }

    /// Deletes every row of the subject in one statement, so two replicas
    /// revoking at once cannot race between a read of the ids and a delete of
    /// them.
    async fn end_sessions_for_subject(&self, subject_id: &str) -> Result<usize> {
        Self::delete_sessions_of(&self.conn, subject_id).await
    }

    /// Both halves of a revocation in one transaction: the subject's rows go
    /// and the version lands, or neither happens.
    ///
    /// The atomicity is the point. A client holding a session reloads it by id,
    /// so only the delete alone would look sufficient - but a replica that had
    /// already loaded the row keeps honouring it until it compares versions, and
    /// an uncommitted-or-half-applied pair leaves exactly that gap open. One
    /// commit closes both.
    async fn end_sessions_and_bump_version(&self, subject_id: &str, version: u64) -> Result<usize> {
        let mut txn = self.conn.begin().await?;
        let delete = raw::sql(
            "DELETE FROM rbac_sessions WHERE subject_id = $1",
            vec![Value::Text(subject_id.to_string())],
        );
        let ended =
            usize::try_from(raw::affected(&txn.execute(&delete).await?)).unwrap_or(usize::MAX);
        let bump = raw::sql(
            "UPDATE rbac_sessions SET version = $1 WHERE subject_id = $2",
            vec![
                Value::I64(version as i64),
                Value::Text(subject_id.to_string()),
            ],
        );
        txn.execute(&bump).await?;
        txn.commit().await?;
        Ok(ended)
    }
}

#[cfg(test)]
mod tests {
    //! PostgreSQL integration tests for [`DbSessionStore`].
    //!
    //! These require a live PostgreSQL instance. They are `#[ignore]`'d so the
    //! normal `cargo test` run does not need a database - same convention as
    //! the `DbTotpReplayGuard` integration tests. Run them explicitly, with a
    //! `DATABASE_URL` for a throwaway database:
    //!
    //! ```text
    //! docker compose up -d
    //! export DATABASE_URL=postgres://kirino:kirino@localhost:5432/kirino_test
    //! cargo test --lib --features rbac-db-session -- --include-ignored pg_session
    //! ```
    //!
    //! `--include-ignored` (not `--ignored`) so the connecting tests and the
    //! offline ones that share the `pg_session` prefix run in one pass; the
    //! offline ones alone are what an ordinary `cargo test` covers.
    //!
    //! No CI job provisions the database: `checks.yml` has only the offline
    //! jobs, so this suite runs when an operator points it at a database.

    use uuid::Uuid;

    use super::{save_session_sql, DbSessionStore};
    use crate::{
        database::pg_test_support::{connect, pg_guard, setup_schema, to_stored_precision},
        rbac::store::persistence::{PersistentSessionStore, SessionRow},
    };

    fn sample_row(id: Uuid) -> SessionRow {
        SessionRow {
            id,
            subject_id: "subject-1".to_string(),
            active_roles: vec!["admin".to_string(), "viewer".to_string()],
            context: Some(serde_json::json!({"ip": "192.0.2.10"})),
            version: 0,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            created_at: chrono::Utc::now(),
        }
    }

    /// (e) The one test here that needs no database: `save_session`'s
    /// statement must bind exactly the columns it names. The regression this
    /// guards was a VALUES list one item longer than the column list, which
    /// PostgreSQL rejects outright - and which the normal `cargo test` run
    /// never noticed because every other test in this module is `#[ignore]`'d.
    #[test]
    fn pg_session_save_session_sql_binds_every_named_column_once() {
        let sql = save_session_sql();
        let open = sql.find('(').expect("column list");
        let close = open
            + sql[open..]
                .find(')')
                .expect("closing paren of the column list");
        let columns: Vec<&str> = sql[open + 1..close]
            .split(',')
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .collect();
        assert!(
            columns.contains(&"version"),
            "the INSERT must persist `version`, else a reloaded session always reads 0: {sql}"
        );

        let values_at = sql.find("VALUES").expect("VALUES clause");
        let values = &sql[values_at + "VALUES".len()..];
        let placeholders: Vec<&str> = values
            .split(['(', ')'])
            .flat_map(|group| group.split(','))
            .map(str::trim)
            .map(|item| item.trim_end_matches("::jsonb").trim())
            .filter(|item| item.starts_with('$'))
            .collect();
        assert_eq!(
            columns.len(),
            placeholders.len(),
            "column list and VALUES must have the same arity: {columns:?} vs {placeholders:?}"
        );

        let mut expected: Vec<String> = (1..=columns.len()).map(|n| format!("${n}")).collect();
        expected.sort();
        let mut seen: Vec<String> = placeholders.iter().map(|p| (*p).to_string()).collect();
        seen.sort();
        assert_eq!(
            seen, expected,
            "each column must bind its own placeholder exactly once: {sql}"
        );
        assert!(
            !values.to_ascii_uppercase().contains("NOW()"),
            "no column may be overridden by a database-side default: {sql}"
        );
    }

    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_save_and_load_session_roundtrip() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;

        let store = DbSessionStore::new(conn);
        let id = Uuid::now_v7();
        let mut row = sample_row(id);
        row.version = 7;

        store.save_session(&row).await.expect("save_session");

        let loaded = store
            .load_session(id)
            .await
            .expect("load_session")
            .expect("session should exist");
        assert_eq!(loaded.id, row.id);
        assert_eq!(loaded.subject_id, row.subject_id);
        assert_eq!(loaded.active_roles, row.active_roles);
        assert_eq!(loaded.context, row.context);
        assert_eq!(
            loaded.expires_at,
            to_stored_precision(row.expires_at),
            "expires_at must round-trip"
        );
        assert_eq!(
            loaded.created_at,
            to_stored_precision(row.created_at),
            "created_at must round-trip"
        );
        assert_eq!(
            loaded.version, 7,
            "a reloaded session must carry the persisted version, not a hard-coded 0"
        );
        assert_eq!(loaded.version, row.version);
    }

    /// (b) A bump written while the session is not loaded must be visible on
    /// the next load: that is what makes version-based revocation reach a
    /// session that has already been handed to a caller.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_bump_version_is_read_back_by_load_session() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;

        let store = DbSessionStore::new(conn);
        let id = Uuid::now_v7();
        store
            .save_session(&sample_row(id))
            .await
            .expect("save_session");
        assert_eq!(
            store.load_session(id).await.unwrap().unwrap().version,
            0,
            "a freshly saved session starts at version 0"
        );

        store
            .bump_version("subject-1", 3)
            .await
            .expect("bump_version");

        let loaded = store.load_session(id).await.unwrap().unwrap();
        assert_eq!(
            loaded.version, 3,
            "load_session must read the bumped version back"
        );
    }

    /// (c) The stored `created_at` is the session's own timestamp, not the
    /// moment of the insert: a session restored from another backend must keep
    /// the instant it was created at.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_created_at_is_persisted_not_overwritten() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;

        let store = DbSessionStore::new(conn);
        let id = Uuid::now_v7();
        let mut row = sample_row(id);
        row.created_at = chrono::Utc::now() - chrono::Duration::days(2);

        store.save_session(&row).await.expect("save_session");

        let loaded = store.load_session(id).await.unwrap().unwrap();
        assert_eq!(
            loaded.created_at,
            to_stored_precision(row.created_at),
            "created_at must be the row's value, not NOW()"
        );
        assert!(
            loaded.created_at < chrono::Utc::now() - chrono::Duration::hours(24),
            "a two-day-old created_at must stay two days old"
        );
    }

    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_load_missing_session_returns_none() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;

        let store = DbSessionStore::new(conn);
        let loaded = store
            .load_session(Uuid::now_v7())
            .await
            .expect("load_session");
        assert!(loaded.is_none(), "missing session must resolve to None");
    }

    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_delete_session_removes_it() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;

        let store = DbSessionStore::new(conn);
        let id = Uuid::now_v7();
        store
            .save_session(&sample_row(id))
            .await
            .expect("save_session");
        assert!(store.load_session(id).await.unwrap().is_some());

        store.delete_session(id).await.expect("delete_session");
        assert!(
            store.load_session(id).await.unwrap().is_none(),
            "session must be gone after delete"
        );
    }

    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_update_roles_persists_change() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;

        let store = DbSessionStore::new(conn);
        let id = Uuid::now_v7();
        store
            .save_session(&sample_row(id))
            .await
            .expect("save_session");

        let new_roles = vec!["operator".to_string()];
        store
            .update_roles(id, &new_roles)
            .await
            .expect("update_roles");

        let loaded = store.load_session(id).await.unwrap().unwrap();
        assert_eq!(loaded.active_roles, new_roles);
    }

    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_update_roles_missing_session_errors() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;

        let store = DbSessionStore::new(conn);
        let result = store.update_roles(Uuid::now_v7(), &["x".to_string()]).await;
        assert!(
            result.is_err(),
            "updating roles on a missing session must error (fail-closed)"
        );
    }

    /// `delete_sessions_of` is the SQL behind
    /// `DbSessionManager::revoke_all_for_subject`: it must take that subject's
    /// rows and nothing else.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_end_subject_sessions_deletes_only_that_subject() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;

        let store = DbSessionStore::new(conn);
        let first = sample_row(Uuid::now_v7());
        let second = sample_row(Uuid::now_v7());
        let other = SessionRow {
            subject_id: "subject-2".to_string(),
            ..sample_row(Uuid::now_v7())
        };
        for row in [&first, &second, &other] {
            store.save_session(row).await.expect("save_session");
        }

        let ended = DbSessionStore::delete_sessions_of(&store.conn, "subject-1")
            .await
            .expect("delete_sessions_of");
        assert_eq!(ended, 2, "both sessions of the subject must be deleted");
        assert!(store.load_session(first.id).await.unwrap().is_none());
        assert!(store.load_session(second.id).await.unwrap().is_none());
        assert!(
            store.load_session(other.id).await.unwrap().is_some(),
            "another subject's session must survive"
        );
        assert_eq!(
            DbSessionStore::delete_sessions_of(&store.conn, "subject-1")
                .await
                .expect("second end is a no-op"),
            0,
            "ending a subject with no sessions succeeds and deletes nothing"
        );
    }

    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_cleanup_expired_removes_only_expired() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;

        let store = DbSessionStore::new(conn);
        let now = chrono::Utc::now();

        // expired
        let expired = SessionRow {
            id: Uuid::now_v7(),
            subject_id: "expired".to_string(),
            active_roles: vec![],
            context: None,
            version: 0,
            expires_at: now - chrono::Duration::minutes(5),
            created_at: now - chrono::Duration::hours(1),
        };
        // still valid
        let valid = SessionRow {
            id: Uuid::now_v7(),
            subject_id: "valid".to_string(),
            active_roles: vec![],
            context: None,
            version: 0,
            expires_at: now + chrono::Duration::hours(1),
            created_at: now,
        };
        store.save_session(&expired).await.unwrap();
        store.save_session(&valid).await.unwrap();

        let removed = store.cleanup_expired().await.expect("cleanup_expired");
        assert_eq!(removed, 1, "exactly one expired session should be removed");
        assert!(store.load_session(valid.id).await.unwrap().is_some());
        assert!(store.load_session(expired.id).await.unwrap().is_none());
    }
}
