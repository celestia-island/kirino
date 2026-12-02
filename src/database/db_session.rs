use anyhow::Result;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use uuid::Uuid;

use async_trait::async_trait;
use lacrymira::Value;
use lacrymira_pg::PgExecutor;

use crate::{
    database::raw,
    rbac::store::persistence::{PersistentSessionStore, SessionRow},
};

/// Subject-version anchor table (schema contract).
///
/// ```sql
/// CREATE TABLE IF NOT EXISTS kirino_subject_versions (
///     subject_id TEXT PRIMARY KEY,
///     version    BIGINT NOT NULL,
///     updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
/// );
/// ```
///
/// This is where a subject's *current* version lives. It used to be inferred
/// from the subject's session rows, which cannot work: the kill switch deletes
/// every one of those rows, so the counter it had just written was deleted with
/// them, `current_version` fell back to 0, and a session the caller already
/// held (`version == 0`) still compared as not-stale. A separate anchor row
/// survives the delete, and the row-count-independent bump below is what makes
/// revocation reach a session that is no longer in the table.
pub const SUBJECT_VERSIONS_TABLE: &str = "kirino_subject_versions";

/// Transaction-scoped advisory lock key serialising the schema warm-up across
/// replicas booting together (spelled `kirino` + `sv` in ASCII; arbitrary, it
/// only has to be stable and not collide with another advisory-lock user in
/// the same database).
///
/// Mirrors `db_consumable` / `db_totp_replay`: `CREATE TABLE IF NOT EXISTS` is
/// not safe against concurrent creators, and replicas booting together is
/// exactly the deployment this store exists for.
const SCHEMA_WARMUP_LOCK_KEY: i64 = 0x6b69_7269_6e6f_5f73;

#[derive(Debug, Clone)]
pub struct DbSessionStore {
    conn: PgExecutor,
    /// Whether [`ensure_schema`](DbSessionStore::ensure_schema) has run on this
    /// instance. Read by [`require_anchor`](DbSessionStore::require_anchor) to
    /// choose the error a missing table gets: "you never initialized" versus
    /// "the deployment's role cannot see the table". It is a process-local
    /// latch, not a durability boundary - a fresh instance starts uninitialized
    /// even though the table exists.
    schema_ready: Arc<AtomicBool>,
    /// Test-only: when set, [`end_sessions_and_bump_version`] fails *after* the
    /// `DELETE` has run inside the transaction and before the anchor is
    /// written.
    ///
    /// This is the only way to observe the property the method exists for -
    /// that a revocation is all-or-nothing. There is no honest way to fail a
    /// real PostgreSQL statement between two statements of the same transaction
    /// from the outside, and a second connection cannot force it either: the
    /// rows are locked by the open transaction, so an outside writer blocks
    /// rather than errors. Injecting the failure at the exact point keeps the
    /// production path identical (the flag is `false` there and compiled out of
    /// release shapes) while letting a test see the rollback.
    #[cfg(test)]
    fault: crate::database::pg_test_support::AnchorFault,
}

impl DbSessionStore {
    /// Arms the test-only fault injection. Only exists under `cfg(test)`.
    #[cfg(test)]
    pub(crate) fn fail_anchor_write_for_tests(&self) {
        self.schema_ready_fault().trigger();
    }

    #[cfg(test)]
    fn schema_ready_fault(&self) -> &crate::database::pg_test_support::AnchorFault {
        &self.fault
    }

    /// Whether the test-only fault is armed; always `false` outside tests.
    fn anchor_write_fails(&self) -> bool {
        #[cfg(test)]
        {
            self.fault.is_armed()
        }
        #[cfg(not(test))]
        {
            false
        }
    }
}

impl DbSessionStore {
    pub fn new(conn: PgExecutor) -> Self {
        Self {
            conn,
            schema_ready: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            fault: crate::database::pg_test_support::AnchorFault::default(),
        }
    }

    /// Creates the anchor table if it is absent. Idempotent and safe to call
    /// from several replicas at once: the DDL runs inside a transaction that
    /// first takes a transaction-scoped advisory lock, so the replicas
    /// serialise and the losers find the table already there.
    ///
    /// The advisory lock is selected as `::text`. Without the cast PostgreSQL
    /// hands back a `VOID` column, which the driver cannot decode - the defect
    /// that kept `db_totp_replay`'s warm-up from running at all.
    ///
    /// # Deployment
    ///
    /// **Call this from the host's initialization path, once, at boot.** It is
    /// the only place that issues DDL. The store deliberately does *not* run it
    /// from [`bump_version`](PersistentSessionStore::bump_version) or
    /// [`end_sessions_and_bump_version`](PersistentSessionStore::end_sessions_and_bump_version):
    /// a production application role usually holds `SELECT, INSERT, UPDATE,
    /// DELETE` on the tables and nothing more, so `CREATE TABLE` would fail
    /// with `permission denied for schema public` - in the middle of a request,
    /// on every replica, only in an environment that granted no DDL. Keeping DDL
    /// on an explicit call means the privilege is needed exactly where a
    /// deployment can grant it, and a missing table fails with an error that
    /// says which call to run.
    ///
    /// A deployment that would rather not grant DDL at all can create
    /// [`SUBJECT_VERSIONS_TABLE`] from its own migration instead, using the DDL
    /// documented on that constant; the store never insists on creating it.
    ///
    /// # Errors
    ///
    /// The database error when the DDL fails - including `permission denied`,
    /// which is the error a role without `CREATE` will see here and the reason
    /// this is not on the hot path.
    pub async fn ensure_schema(&self) -> Result<()> {
        if self.schema_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut txn = self.conn.begin().await?;
        txn.execute(&raw::sql(
            "SELECT pg_advisory_xact_lock($1)::text AS locked",
            vec![Value::I64(SCHEMA_WARMUP_LOCK_KEY)],
        ))
        .await?;
        txn.execute(&raw::sql(
            format!(
                "CREATE TABLE IF NOT EXISTS {SUBJECT_VERSIONS_TABLE} ( \
                    subject_id TEXT PRIMARY KEY, \
                    version BIGINT NOT NULL, \
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW() \
                )"
            ),
            Vec::new(),
        ))
        .await?;
        txn.commit().await?;
        self.schema_ready.store(true, Ordering::Release);
        Ok(())
    }

    /// Confirms the anchor table is usable, mapping "no such table" to an
    /// error that names the fix.
    ///
    /// This runs on the write paths (`bump_version`,
    /// `end_sessions_and_bump_version`) and issues **no DDL**: it only checks
    /// whether the relation exists. Anything other than "missing" - notably a
    /// `permission denied` - is returned untouched, because that is a different
    /// deployment problem and must not be reported as "call
    /// [`ensure_schema`](Self::ensure_schema)".
    ///
    /// Security semantics: a missing anchor is fail-closed. Continuing without
    /// it would write a bump nowhere, which is precisely the silent no-op this
    /// table exists to prevent.
    async fn require_anchor(&self) -> Result<()> {
        let cmd = raw::sql(
            "SELECT to_regclass($1) IS NOT NULL AS present",
            vec![Value::Text(SUBJECT_VERSIONS_TABLE.to_string())],
        );
        let present = match self.conn.execute(&cmd).await {
            Ok(reply) => raw::first_row(&reply)
                .and_then(|(columns, row)| raw::cell(columns, row, "present").ok())
                .and_then(|value| match value {
                    Value::Bool(present) => Some(*present),
                    _ => None,
                })
                .unwrap_or(false),
            // A failed probe is not evidence that the table is fine; it is also
            // not necessarily "missing", so report it with its own cause.
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "cannot verify the {SUBJECT_VERSIONS_TABLE} table: {error}"
                ))
            }
        };
        if present {
            return Ok(());
        }
        if self.schema_ready.load(Ordering::Acquire) {
            Err(anyhow::anyhow!(
                "{SUBJECT_VERSIONS_TABLE} disappeared after initialization; recreate it                  (see DbSessionStore::ensure_schema) before revoking"
            ))
        } else {
            Err(anyhow::anyhow!(
                "{SUBJECT_VERSIONS_TABLE} does not exist. Call DbSessionStore::ensure_schema \
                 once from the host's initialization path (or create the table from your \
                 migration); this store issues DDL only from that call, never on a request path"
            ))
        }
    }

    /// Reads the subject's anchored version; `Ok(None)` means no bump has ever
    /// been recorded for that subject.
    ///
    /// This is the only authority for [`bump_version`](PersistentSessionStore::bump_version);
    /// it does not depend on the subject having any session rows.
    ///
    /// Security semantics: two outcomes are deliberately not conflated. "This
    /// subject has no anchor row" is `Ok(None)` - a subject that was never
    /// bumped - while "the anchor table cannot be read" (missing, no privilege,
    /// connection failure) is an **error**. Falling back to `None` on a read
    /// failure would read as "never bumped" and resurrect every session of
    /// every subject the moment the table became unreachable.
    async fn read_anchor(&self, subject_id: &str) -> Result<Option<u64>> {
        let cmd = raw::sql(
            format!("SELECT version FROM {SUBJECT_VERSIONS_TABLE} WHERE subject_id = $1"),
            vec![Value::Text(subject_id.to_string())],
        );
        match raw::first_row(&self.conn.execute(&cmd).await?) {
            Some((columns, row)) => {
                let version = raw::as_i64(raw::cell(columns, row, "version")?)?;
                Ok(Some(u64::try_from(version).map_err(|_| {
                    anyhow::anyhow!(
                        "negative anchored version {version} for subject {subject_id:?}"
                    )
                })?))
            }
            None => Ok(None),
        }
    }
}

/// The columns `save_session` writes, in binding order.
///
/// Kept next to the statement (and checked by an offline test) because the
/// defect this replaces was exactly a mismatch between this list and the value
/// list: six columns named, seven expressions supplied.
const SAVE_SESSION_COLUMNS: [&str; 7] = [
    "id",
    "subject_id",
    "active_roles",
    "context",
    "version",
    "expires_at",
    "created_at",
];

/// What the values of [`save_session_sql`] must be, position by position.
///
/// `$n` means "bind the n-th bound parameter", and the entries are ordered so
/// that column *i* and value *i* pair up: `version` gets `$5` and `created_at`
/// gets `$7`. A statement that binds the same parameters in a different order
/// (say `$7, $6, $5`) is still arity-correct and still uses each placeholder
/// once, so only an **ordered** comparison catches it - which is what this
/// list makes possible. `NOW()` is a deliberate marker: a database-side default
/// in this statement would re-date a restored session.
#[cfg(test)]
const SAVE_SESSION_VALUES: [&str; 7] = ["$1", "$2", "$3", "$4", "$5", "$6", "$7"];

/// The `INSERT` used by [`DbSessionStore::save_session`].
///
/// One column list, one placeholder per column, in the same order as
/// [`SAVE_SESSION_COLUMNS`] / [`SAVE_SESSION_VALUES`]. The row's own timestamps
/// are authoritative - a `NOW()` in the `created_at` slot would silently re-date
/// a session that was restored from elsewhere - and `updated_at` is the only
/// column left to the database.
fn save_session_sql() -> String {
    format!(
        "INSERT INTO rbac_sessions ({}) VALUES ($1, $2, $3::jsonb, $4::jsonb, $5, $6, $7)",
        SAVE_SESSION_COLUMNS.join(", ")
    )
}

/// Checks a `save_session`-shaped `INSERT` against the expected sequences and
/// returns the reason it is wrong, or `Ok(())`.
///
/// Split out from the test so the test's own coverage can be checked: a checker
/// that accepts everything is worse than no checker, so a meta-test feeds it
/// broken statements and requires a complaint. Every comparison is **ordered**:
/// equal counts with swapped placeholders is the failure mode an unordered set
/// comparison walks straight past.
#[cfg(test)]
fn check_save_session_sql(
    sql: &str,
    expected_columns: &[&str],
    expected_values: &[&str],
) -> std::result::Result<(), String> {
    let open = sql
        .find('(')
        .ok_or_else(|| format!("no column list in {sql}"))?;
    let close = open
        + sql[open..]
            .find(')')
            .ok_or_else(|| format!("unterminated column list in {sql}"))?;
    let columns: Vec<&str> = sql[open + 1..close]
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .collect();
    if columns != expected_columns {
        return Err(format!(
            "columns must be exactly {expected_columns:?} in that order, got {columns:?}: {sql}"
        ));
    }

    let values_at = sql
        .find("VALUES")
        .ok_or_else(|| format!("no VALUES clause in {sql}"))?;
    let values = &sql[values_at + "VALUES".len()..];
    if values.to_ascii_uppercase().contains("NOW()") {
        return Err(format!(
            "no column may be overridden by a database-side default: {sql}"
        ));
    }
    let placeholders: Vec<String> = values
        .split(['(', ')'])
        .flat_map(|group| group.split(','))
        .map(|item| item.trim().trim_end_matches("::jsonb").trim())
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect();

    if placeholders.len() != expected_values.len() {
        return Err(format!(
            "column list and VALUES must have the same arity: {columns:?} vs {placeholders:?}"
        ));
    }
    for (index, (column, (got, want))) in columns
        .iter()
        .zip(placeholders.iter().zip(expected_values.iter()))
        .enumerate()
    {
        if got != want {
            return Err(format!(
                "column {column:?} (position {}) must bind {want}, got {got:?}: {sql}",
                index + 1
            ));
        }
    }
    Ok(())
}

/// The anchor `UPSERT`: writes `version` for `subject_id`, never moving it
/// backwards.
///
/// `GREATEST(existing, excluded)` is what keeps two concurrent bumps from
/// undoing each other: both compute `current + 1` from the same read, and the
/// loser must not write the lower value over the winner's.
fn anchor_upsert_sql(subject_id: &str, version: u64) -> lacrymira::Command {
    raw::sql(
        format!(
            "INSERT INTO {SUBJECT_VERSIONS_TABLE} (subject_id, version) VALUES ($1, $2) \
             ON CONFLICT (subject_id) DO UPDATE SET \
                version = GREATEST({SUBJECT_VERSIONS_TABLE}.version, EXCLUDED.version), \
                updated_at = NOW()"
        ),
        vec![
            Value::Text(subject_id.to_string()),
            Value::I64(i64::try_from(version).unwrap_or(i64::MAX)),
        ],
    )
}

/// `DELETE` every session row of `subject_id`; the reply reports how many.
fn delete_sessions_sql(subject_id: &str) -> lacrymira::Command {
    raw::sql(
        "DELETE FROM rbac_sessions WHERE subject_id = $1",
        vec![Value::Text(subject_id.to_string())],
    )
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

    /// Reads the subject's *current* version from the anchor table and reports
    /// it as a metadata row.
    ///
    /// The subject's latest session row is still returned (callers use it for
    /// the id and roles), but its `version` field is overwritten with the
    /// anchored value. The anchor, not the session row, is the authority: the
    /// row's own version is what the session was minted with, which is
    /// deliberately different from - and older than - the current version
    /// after a bump.
    ///
    /// `Ok(None)` means the subject has never been bumped *and* has no session
    /// row; a subject with rows but no anchor reports those rows with version
    /// 0, which is the same "no invalidation yet" reading - but only when the
    /// row itself says 0. A row that carries a positive version while its
    /// anchor is missing means the anchor was lost after a bump, and that is an
    /// **error**, not a fallback: falling back would re-admit every session
    /// this subject's revocations had invalidated.
    ///
    /// Security semantics: an unreadable anchor also propagates as an error -
    /// `Ok(None)` must only ever mean "this subject was never bumped".
    async fn load_session_metadata(&self, subject_id: &str) -> Result<Option<SessionRow>> {
        let anchored = self.read_anchor(subject_id).await?;
        let cmd = raw::sql(
            "SELECT id, subject_id, active_roles, context, version, expires_at, created_at FROM rbac_sessions WHERE subject_id = $1 ORDER BY created_at DESC LIMIT 1",
            vec![Value::Text(subject_id.to_string())],
        );
        if let Some((columns, row)) = raw::first_row(&self.conn.execute(&cmd).await?) {
            let row_version: i64 = raw::as_i64(raw::cell(columns, row, "version")?)?;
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
                version: match anchored {
                    // A subject that has never been bumped has nothing to
                    // resurrect, so its row's mint version *is* the current one.
                    Some(version) => version,
                    None => {
                        let row_version = u64::try_from(row_version).map_err(|_| {
                            anyhow::anyhow!(
                                "negative session version {row_version} for subject {subject_id:?}"
                            )
                        })?;
                        if row_version > 0 {
                            // A positive version on the row means a bump happened
                            // once, and its anchor is gone. Reading the row's
                            // version as current would honour every session of
                            // this subject again - the exact resurrection this
                            // table exists to prevent - so refuse instead.
                            return Err(anyhow::anyhow!(
                                "{SUBJECT_VERSIONS_TABLE} has no row for subject {subject_id:?} \
                                 but its session row carries version {row_version}: the version \
                                 anchor was lost. Refusing to report a current version that \
                                 would re-admit sessions revoked since it was recorded"
                            ));
                        }
                        // Version 0 and no anchor: this subject has never been
                        // bumped, so 0 is the honest answer.
                        0
                    }
                },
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
            // No session row: the anchor alone is the answer. Without one the
            // subject has never been bumped, which reads as version 0.
            Ok(anchored.map(|version| SessionRow {
                id: Uuid::nil(),
                subject_id: subject_id.to_string(),
                active_roles: Vec::new(),
                context: None,
                version,
                expires_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
                created_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
            }))
        }
    }

    /// Writes the subject's anchor. Never moves it backwards, and does not
    /// touch session rows.
    async fn bump_version(&self, subject_id: &str, version: u64) -> Result<()> {
        self.require_anchor().await?;
        self.conn
            .execute(&anchor_upsert_sql(subject_id, version))
            .await?;
        Ok(())
    }

    /// Deletes every row of the subject in one statement, so two replicas
    /// revoking at once cannot race between a read of the ids and a delete of
    /// them.
    async fn end_sessions_for_subject(&self, subject_id: &str) -> Result<usize> {
        let deleted = raw::affected(&self.conn.execute(&delete_sessions_sql(subject_id)).await?);
        Ok(usize::try_from(deleted).unwrap_or(usize::MAX))
    }

    /// Both halves of a revocation in one transaction: the subject's session
    /// rows go and the subject's anchor advances, or neither happens.
    ///
    /// The two statements are not interchangeable and neither is redundant.
    /// The `DELETE` is what makes the session unreachable by id on every
    /// replica. The anchor `UPSERT` is what makes a session that a caller (or
    /// another replica) already holds - and that therefore never re-reads the
    /// row - compare as stale, which is the case the delete alone cannot
    /// reach. Writing the anchor *before* the delete would be fine for the
    /// same reason; what would not be fine is writing it onto the rows being
    /// deleted, which is the defect this replaces: `UPDATE ... WHERE
    /// subject_id` after `DELETE ... WHERE subject_id` matches nothing.
    async fn end_sessions_and_bump_version(&self, subject_id: &str, version: u64) -> Result<usize> {
        self.require_anchor().await?;
        let mut txn = self.conn.begin().await?;
        let ended = raw::affected(&txn.execute(&delete_sessions_sql(subject_id)).await?);
        if self.anchor_write_fails() {
            // Dropping `txn` without committing rolls the DELETE back. The error
            // is the point: a caller must never see `Ok` for a revocation whose
            // anchor did not land.
            return Err(anyhow::anyhow!(
                "injected failure before writing the version anchor for {subject_id:?}"
            ));
        }
        txn.execute(&anchor_upsert_sql(subject_id, version)).await?;
        txn.commit().await?;
        Ok(usize::try_from(ended).unwrap_or(usize::MAX))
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

    use lacrymira::Value;
    use lacrymira_pg::PgExecutor;

    use super::{
        check_save_session_sql, save_session_sql, DbSessionStore, SAVE_SESSION_COLUMNS,
        SAVE_SESSION_VALUES,
    };
    use crate::{
        database::{
            pg_test_support::{connect, pg_guard, setup_schema, to_stored_precision},
            raw,
        },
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
    /// statement must bind every named column exactly once **in order**. The
    /// regression this guards was a VALUES list one item longer than the column
    /// list, which PostgreSQL rejects outright - and which the normal
    /// `cargo test` run never noticed because every other test in this module is
    /// `#[ignore]`'d.
    #[test]
    fn pg_session_save_session_sql_binds_every_named_column_once() {
        check_save_session_sql(
            &save_session_sql(),
            &SAVE_SESSION_COLUMNS,
            &SAVE_SESSION_VALUES,
        )
        .expect("save_session's INSERT must match the column/value contract");
    }

    /// A checker that passes everything is not a check, so the canary above is
    /// itself tested: each of these statements is wrong in a way that a
    /// count-only or set-only comparison would wave through, and the checker
    /// must name it.
    #[test]
    fn pg_session_canary_rejects_misaligned_or_incomplete_inserts() {
        let good = save_session_sql();
        check_save_session_sql(&good, &SAVE_SESSION_COLUMNS, &SAVE_SESSION_VALUES)
            .expect("the shipped statement is the positive control");

        let cases: [(&str, &str); 4] = [
            // The original defect: six columns, seven expressions.
            (
                "INSERT INTO rbac_sessions (id, subject_id, active_roles, context, expires_at, \
                 created_at) VALUES ($1, $2, $3::jsonb, $4::jsonb, $5, $6, NOW())",
                "columns",
            ),
            // Arity is fine and every placeholder appears once, but `version`
            // is bound to the created_at parameter: only an ordered comparison
            // sees it.
            (
                "INSERT INTO rbac_sessions (id, subject_id, active_roles, context, version, \
                 expires_at, created_at) VALUES ($1, $2, $3::jsonb, $4::jsonb, $7, $6, $5)",
                "must bind",
            ),
            // Placeholders are in order but `version` is not persisted at all.
            (
                "INSERT INTO rbac_sessions (id, subject_id, active_roles, context, expires_at, \
                 created_at) VALUES ($1, $2, $3::jsonb, $4::jsonb, $5, $6)",
                "columns",
            ),
            // A database-side default sneaks the timestamp past the list.
            (
                "INSERT INTO rbac_sessions (id, subject_id, active_roles, context, version, \
                 expires_at, created_at) VALUES ($1, $2, $3::jsonb, $4::jsonb, $5, $6, NOW())",
                "database-side default",
            ),
        ];
        for (sql, reason) in cases {
            let error = check_save_session_sql(sql, &SAVE_SESSION_COLUMNS, &SAVE_SESSION_VALUES)
                .expect_err(&format!("this statement must be rejected: {sql}"));
            assert!(
                error.contains(reason),
                "the complaint must mention {reason:?}, got: {error}"
            );
        }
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
    async fn pg_session_bump_version_advances_the_subject_anchor() {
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
        // With a row but no anchor yet, the metadata reports the row's mint
        // version (0): "nothing has been bumped", not "no such subject".
        assert_eq!(
            store
                .load_session_metadata("subject-1")
                .await
                .unwrap()
                .expect("the row is still metadata")
                .version,
            0,
            "nothing has been bumped yet"
        );

        store
            .bump_version("subject-1", 3)
            .await
            .expect("bump_version");

        // The bump lands on the subject anchor, not on the row: the row records
        // the version the session was *minted* with (0), the anchor records the
        // subject's *current* one (3). Conflating them is what made a bump
        // invisible to a session that had already been handed out.
        let anchored = store
            .load_session_metadata("subject-1")
            .await
            .expect("load_session_metadata")
            .expect("the bump must record an anchor");
        assert_eq!(
            anchored.version, 3,
            "load_session_metadata must read the bumped current version back"
        );
        assert_eq!(
            store.load_session(id).await.unwrap().unwrap().version,
            0,
            "the row keeps the version the session was minted with"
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

    /// The bulk delete is the SQL behind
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

        let ended = store
            .end_sessions_for_subject("subject-1")
            .await
            .expect("end_sessions_for_subject");
        assert_eq!(ended, 2, "both sessions of the subject must be deleted");
        assert!(store.load_session(first.id).await.unwrap().is_none());
        assert!(store.load_session(second.id).await.unwrap().is_none());
        assert!(
            store.load_session(other.id).await.unwrap().is_some(),
            "another subject's session must survive"
        );
        assert_eq!(
            store
                .end_sessions_for_subject("subject-1")
                .await
                .expect("second end is a no-op"),
            0,
            "ending a subject with no sessions succeeds and deletes nothing"
        );
    }

    /// A deployment whose application role holds DML only - no `CREATE` - must
    /// work once the schema is initialized, and must say what to do when it is
    /// not. The warm-up issues DDL and therefore needs a privilege the runtime
    /// role does not have; the write paths must never call it.
    ///
    /// This runs as a real restricted role (`LOGIN`, `SELECT/INSERT/UPDATE/DELETE`
    /// on both tables, no ownership, no `CREATE`), because the developer role the
    /// other tests use is a superuser and would hide exactly this failure.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_works_for_a_role_that_has_dml_but_no_create() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;
        // Initialize as the owner, the way a deployment does before traffic.
        DbSessionStore::new(conn.clone())
            .ensure_schema()
            .await
            .expect("owner can create the anchor table");

        let role = format!("kirino_dml_{}", Uuid::now_v7().simple());
        for statement in [
            format!("DROP ROLE IF EXISTS {role}"),
            format!("CREATE ROLE {role} LOGIN"),
            format!("GRANT SELECT, INSERT, UPDATE, DELETE ON rbac_sessions TO {role}"),
            format!("GRANT SELECT, INSERT, UPDATE, DELETE ON kirino_subject_versions TO {role}"),
        ] {
            conn.execute(&raw::sql(statement, Vec::new()))
                .await
                .expect("prepare the restricted role");
        }

        let as_role = |url: &str| format!("{url}?options=-c%20role%3D{role}");
        let url = crate::database::pg_test_support::database_url();
        let restricted = DbSessionStore::new(
            PgExecutor::connect(&as_role(&url))
                .await
                .expect("connect as the restricted role"),
        );

        // Initialized: the whole session lifecycle works with DML only.
        let row = sample_row(Uuid::now_v7());
        restricted
            .save_session(&row)
            .await
            .expect("save_session as a DML-only role");
        restricted
            .bump_version("subject-1", 3)
            .await
            .expect("the bump writes the anchor and needs no DDL");
        assert_eq!(
            restricted
                .load_session_metadata("subject-1")
                .await
                .unwrap()
                .expect("metadata")
                .version,
            3
        );

        // The warm-up is the one thing the role cannot do, and its error is the
        // database's: a deployment grants this privilege where it creates the
        // schema, not to the request path.
        let warmup = DbSessionStore::new(
            PgExecutor::connect(&as_role(&url))
                .await
                .expect("connect as the restricted role"),
        )
        .ensure_schema()
        .await;
        assert!(
            warmup.is_err(),
            "the warm-up must fail without CREATE; if this passes the test proves nothing"
        );

        for statement in [
            format!("REVOKE ALL ON rbac_sessions FROM {role}"),
            format!("REVOKE ALL ON kirino_subject_versions FROM {role}"),
            format!("DROP ROLE IF EXISTS {role}"),
        ] {
            conn.execute(&raw::sql(statement, Vec::new()))
                .await
                .expect("clean up the restricted role");
        }
    }

    /// An anchor that cannot be read is an error, never "this subject was never
    /// bumped". Falling back to 0 there would re-admit every session the
    /// subject's revocations had invalidated, which is the whole defect this
    /// table exists to prevent.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_unreadable_anchor_errors_instead_of_falling_back() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;
        let role = format!("kirino_noanchor_{}", Uuid::now_v7().simple());
        for statement in [
            format!("DROP ROLE IF EXISTS {role}"),
            format!("CREATE ROLE {role} LOGIN"),
            // Session DML, but no privilege at all on the anchor table.
            format!("GRANT SELECT, INSERT, UPDATE, DELETE ON rbac_sessions TO {role}"),
        ] {
            conn.execute(&raw::sql(statement, Vec::new()))
                .await
                .expect("prepare the restricted role");
        }

        let url = crate::database::pg_test_support::database_url();
        let as_role = format!("{url}?options=-c%20role%3D{role}");
        let store = DbSessionStore::new(
            PgExecutor::connect(&as_role)
                .await
                .expect("connect as the restricted role"),
        );

        let error = store
            .load_session_metadata("subject-1")
            .await
            .expect_err("an unreadable anchor must not read as 'never bumped'");
        assert!(
            error.to_string().to_lowercase().contains("permission")
                || error.to_string().to_lowercase().contains("anchor"),
            "the error must name the cause: {error}"
        );

        // The bump cannot silently do nothing either.
        assert!(
            store.bump_version("subject-1", 1).await.is_err(),
            "a bump that cannot record the anchor must fail"
        );

        for statement in [
            format!("REVOKE ALL ON rbac_sessions FROM {role}"),
            format!("DROP ROLE IF EXISTS {role}"),
        ] {
            conn.execute(&raw::sql(statement, Vec::new()))
                .await
                .expect("clean up the restricted role");
        }
    }

    /// A subject whose session row carries a positive version while its anchor
    /// row is gone means the anchor was lost; reporting the row's version as
    /// current would resurrect every session that was revoked since.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_lost_anchor_with_a_versioned_row_is_an_error() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;
        let store = DbSessionStore::new(conn.clone());

        let mut row = sample_row(Uuid::now_v7());
        row.version = 3;
        store.save_session(&row).await.expect("save_session");
        // No anchor row exists for this subject: it was created out of band, or
        // the anchor was truncated. The row's version says a bump happened once.
        conn.execute(&raw::sql(
            "DELETE FROM kirino_subject_versions WHERE subject_id = $1",
            vec![Value::Text("subject-1".to_string())],
        ))
        .await
        .expect("clear the anchor");

        let error = store
            .load_session_metadata("subject-1")
            .await
            .expect_err("a lost anchor must not be replaced by the row's version");
        assert!(
            error.to_string().contains("anchor was lost"),
            "the error must name the cause: {error}"
        );
    }

    /// The anchor is where a subject's version lives precisely so that it
    /// `DELETE` has already run inside the transaction, the delete must be
    /// rolled back too - the method returns `Err` **and** the subject's rows
    /// are still there.
    ///
    /// Without this the failure mode is silent: rows deleted, anchor unmoved,
    /// `Ok` returned, and every session the caller still holds keeps working.
    /// The failure is injected (see `DbSessionStore::fail_anchor_write_for_tests`)
    /// because a real PostgreSQL statement cannot be made to fail between two
    /// statements of one open transaction from outside it - the rows are locked
    /// by that transaction, so an outside writer blocks instead of erroring.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_failed_anchor_write_rolls_the_delete_back() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;
        let store = DbSessionStore::new(conn.clone());
        store.ensure_schema().await.expect("ensure_schema");

        let first = sample_row(Uuid::now_v7());
        let second = sample_row(Uuid::now_v7());
        for row in [&first, &second] {
            store.save_session(row).await.expect("save_session");
        }

        store.fail_anchor_write_for_tests();
        let result = store.end_sessions_and_bump_version("subject-1", 1).await;
        assert!(
            result.is_err(),
            "a revocation whose anchor did not land must not report success: {result:?}"
        );

        // Read through a fresh store so the assertion cannot be served by any
        // in-process state.
        let checker = DbSessionStore::new(conn);
        assert!(
            checker.load_session(first.id).await.unwrap().is_some(),
            "the DELETE must have been rolled back when the anchor write failed"
        );
        assert!(
            checker.load_session(second.id).await.unwrap().is_some(),
            "no row of the subject may be deleted by a revocation that failed"
        );
        assert!(
            checker
                .load_session_metadata("subject-1")
                .await
                .unwrap()
                .expect("the surviving rows are still metadata")
                .version
                == 0,
            "the anchor must not have advanced either"
        );
    }

    /// The anchor is where a subject's version lives precisely so that it
    /// survives the deletion of every session row - and so that a *different*
    /// store instance reads the same value.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_subject_version_survives_having_no_session_rows() {
        let _guard = pg_guard().await;
        let url = crate::database::pg_test_support::database_url();
        let conn = connect().await;
        setup_schema(&conn).await;
        let store = DbSessionStore::new(conn.clone());

        assert!(
            store
                .load_session_metadata("user1")
                .await
                .unwrap()
                .is_none(),
            "a subject that was never bumped has no anchor"
        );

        store.bump_version("user1", 4).await.expect("bump_version");

        // No `rbac_sessions` row for this subject exists at any point here: the
        // anchor alone must answer, and must answer the same way through a
        // fresh store (a different `ensure_schema` latch, a different process in
        // production).
        let meta = store
            .load_session_metadata("user1")
            .await
            .unwrap()
            .expect("the anchor must be readable without any session row");
        assert_eq!(meta.version, 4);
        assert_eq!(meta.subject_id, "user1");

        let fresh =
            DbSessionStore::new(PgExecutor::connect(&url).await.expect("second connection"));
        assert_eq!(
            fresh
                .load_session_metadata("user1")
                .await
                .unwrap()
                .expect("a second store instance must see the same anchor")
                .version,
            4
        );
    }

    /// Two bumps must not undo each other: the anchor only moves forward.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_bump_version_never_moves_the_anchor_backwards() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;
        let store = DbSessionStore::new(conn);
        store.bump_version("user1", 5).await.expect("bump up");
        store.bump_version("user1", 2).await.expect("bump down");

        assert_eq!(
            store
                .load_session_metadata("user1")
                .await
                .unwrap()
                .unwrap()
                .version,
            5,
            "the loser of two concurrent bumps must not lower the anchor"
        );
    }

    /// `ensure_schema` runs on every fresh store, so it has to be a no-op the
    /// second time and safe when several replicas boot at once - the
    /// `CREATE TABLE IF NOT EXISTS` failure mode it guards against.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see module docs)"]
    async fn pg_session_ensure_schema_is_idempotent_and_concurrent_safe() {
        let _guard = pg_guard().await;
        let url = crate::database::pg_test_support::database_url();
        let conn = connect().await;
        // Deliberately drop the table rather than create it: the warm-up must
        // work on a database that has never seen it (an upgraded host that ran
        // no migration).
        conn.execute(&raw::sql(
            "DROP TABLE IF EXISTS kirino_subject_versions",
            Vec::new(),
        ))
        .await
        .expect("drop anchor table");

        let mut handles = Vec::new();
        for _ in 0..8 {
            let url = url.clone();
            handles.push(tokio::spawn(async move {
                let store = DbSessionStore::new(PgExecutor::connect(&url).await?);
                store.ensure_schema().await
            }));
        }
        for handle in handles {
            handle
                .await
                .expect("join")
                .expect("concurrent ensure_schema must not fail");
        }

        // And a second warm-up on an existing table is still a no-op.
        let store = DbSessionStore::new(connect().await);
        store.ensure_schema().await.expect("second ensure_schema");
        store
            .bump_version("user1", 1)
            .await
            .expect("the anchor table is usable after the warm-up");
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
