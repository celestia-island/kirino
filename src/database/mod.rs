pub mod memory;

#[cfg(feature = "rbac-db-session")]
pub mod db_session;

/// Shared fixtures for the PostgreSQL integration tests (`#[cfg(test)]` only):
/// one connection policy, one `rbac_sessions` DDL, one serialising lock, shared
/// by every suite that talks to the database.
#[cfg(all(test, feature = "rbac-db-session"))]
pub(crate) mod pg_test_support;

/// The same fixtures, compiled for the two features on their own: a suite
/// that only needs the connection policy and the database guard (`db_lockout`)
/// must not pull in the session DDL to get them.
#[cfg(all(test, not(feature = "rbac-db-session"), feature = "login-lockout-db"))]
pub(crate) mod pg_test_support;

/// The same fixtures for the audit store's suite: it only needs the connection
/// policy and the database guard, not the session DDL.
#[cfg(all(
    test,
    not(feature = "rbac-db-session"),
    not(feature = "login-lockout-db"),
    feature = "audit-db"
))]
pub(crate) mod pg_test_support;

/// Audit kirino-R1-SESS-4: DB-backed revocation backend (feature
/// `rbac-db-session`).
#[cfg(feature = "rbac-db-session")]
pub mod db_revocation;

/// Audit perfsec PS-TOTP: DB-backed TOTP replay guard over the shared
/// `mfa_factors` table (feature `rbac-db-session`).
#[cfg(feature = "rbac-db-session")]
pub mod db_totp_replay;

/// DB-backed single-use credential store (feature `store-db`): the atomic
/// claim is one `DELETE … RETURNING`.
#[cfg(feature = "store-db")]
pub mod db_consumable;

/// PostgreSQL backends for the login pipeline's two stateful ports (feature
/// `login-lockout-db`): the lockout counter, counted inside one transaction
/// that locks the key before reading its row, and the password state as one
/// row per account.
#[cfg(feature = "login-lockout-db")]
pub mod db_lockout;

/// PostgreSQL-backed audit log (feature `audit-db`): durable, append-only,
/// hash-chained audit records, the retention path that prunes them, and the
/// `PersistentAuditSink` adapter that plugs the store into `AuditSink`.
#[cfg(feature = "audit-db")]
pub mod db_audit;

/// Shared glue for the raw-SQL stores (features `rbac-db-session` /
/// `store-db` / `login-lockout-db`): builds lacrymira `Command::Sql` values
/// and reads typed cells back out of `Reply::Rows` without any ORM entity
/// machinery.
#[cfg(any(
    feature = "rbac-db-session",
    feature = "store-db",
    feature = "login-lockout-db",
    feature = "audit-db"
))]
pub(crate) mod raw {
    use anyhow::Result;
    use lacrymira::{Command, Dialect, Reply, Value};

    /// Build a raw PostgreSQL SQL command with bound parameters.
    pub(crate) fn sql(text: impl Into<String>, params: Vec<Value>) -> Command {
        Command::Sql {
            dialect: Dialect::Postgres,
            text: text.into(),
            params,
        }
    }

    /// Affected-row count of a reply (`0` for row-producing replies).
    pub(crate) fn affected(reply: &Reply) -> u64 {
        match reply {
            Reply::Affected(n) => *n,
            _ => 0,
        }
    }

    /// The first row of a row-producing reply, with its column names.
    ///
    /// `None` covers both a count-only reply and a statement that produced
    /// no rows (lacrymira reports a zero-row raw SELECT as `Affected(0)`).
    pub(crate) fn first_row(reply: &Reply) -> Option<(&[String], &[Value])> {
        match reply {
            Reply::Rows { columns, rows } => {
                rows.first().map(|row| (columns.as_slice(), row.as_slice()))
            }
            _ => None,
        }
    }

    /// Column value by name.
    pub(crate) fn cell<'a>(columns: &[String], row: &'a [Value], name: &str) -> Result<&'a Value> {
        let idx = columns
            .iter()
            .position(|c| c == name)
            .ok_or_else(|| anyhow::anyhow!("column {name:?} missing from the reply"))?;
        row.get(idx)
            .ok_or_else(|| anyhow::anyhow!("column {name:?} missing from the row"))
    }

    /// Any string-backed value (text, json, uuid, timestamp) as `String`.
    pub(crate) fn as_text(v: &Value) -> Result<String> {
        match v {
            Value::Text(s) | Value::Json(s) | Value::Uuid(s) | Value::Timestamp(s) => Ok(s.clone()),
            other => Err(anyhow::anyhow!("expected a text-like value, got {other:?}")),
        }
    }

    // Used by the rbac stores only; `store-db` alone must not need them, and
    // neither does `login-lockout-db` (`db_lockout` reads its own NULL arm
    // straight off `Value::Null`).
    #[cfg(feature = "rbac-db-session")]
    /// [`as_text`] with SQL NULL mapped to `None`.
    pub(crate) fn as_opt_text(v: &Value) -> Result<Option<String>> {
        match v {
            Value::Null => Ok(None),
            other => as_text(other).map(Some),
        }
    }

    /// Integer value as `i64`.
    pub(crate) fn as_i64(v: &Value) -> Result<i64> {
        match v {
            Value::I64(n) => Ok(*n),
            Value::I32(n) => Ok(i64::from(*n)),
            other => Err(anyhow::anyhow!("expected an integer value, got {other:?}")),
        }
    }

    // Used by the rbac stores only; `store-db` alone must not need them.
    #[cfg(feature = "rbac-db-session")]
    /// [`as_i64`] with SQL NULL mapped to `None`.
    pub(crate) fn as_opt_i64(v: &Value) -> Result<Option<i64>> {
        match v {
            Value::Null => Ok(None),
            other => as_i64(other).map(Some),
        }
    }

    // Used by the rbac stores only; `store-db` alone must not need them.
    #[cfg(feature = "rbac-db-session")]
    /// UUID value parsed back into [`uuid::Uuid`] (accepts text form too).
    pub(crate) fn as_uuid(v: &Value) -> Result<uuid::Uuid> {
        match v {
            Value::Uuid(s) | Value::Text(s) => s
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid UUID {s:?}: {e}")),
            other => Err(anyhow::anyhow!("expected a UUID value, got {other:?}")),
        }
    }

    /// Validate a host-chosen SQL identifier (table or column name).
    ///
    /// Identifiers cannot be bound as parameters, so callers interpolate them
    /// into the statement. Only a plain PostgreSQL identifier is therefore
    /// accepted — ASCII letters, digits and `_`, not starting with a digit,
    /// at most [`MAX_IDENT_LEN`] bytes — and anything else is rejected rather
    /// than quoted into the SQL.
    #[cfg(feature = "store-db")]
    pub(crate) fn ident(what: &str, raw_value: &str) -> Result<String> {
        /// Longest identifier PostgreSQL accepts.
        const MAX_IDENT_LEN: usize = 63;
        let trimmed = raw_value.trim();
        let ok = !trimmed.is_empty()
            && trimmed.len() <= MAX_IDENT_LEN
            && !trimmed.starts_with(|c: char| c.is_ascii_digit())
            && trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !ok {
            return Err(crate::error::KirinoError::Validation(format!(
                "{what} {raw_value:?} is not a plain PostgreSQL identifier"
            ))
            .into());
        }
        Ok(trimmed.to_string())
    }
}

#[cfg(all(test, feature = "store-db"))]
mod ident_tests {
    //! The identifier guard is the only defence on the one input that is
    //! interpolated into SQL, so it gets both directions: what it accepts and
    //! what it refuses. The sibling `db_totp_replay` module carries the same
    //! class of test for its own copy of the predicate.

    use super::raw;

    #[test]
    fn plain_identifiers_are_accepted() {
        for good in [
            "kirino_consumables",
            "_private",
            "a1_b2",
            "T",
            "x".repeat(63).as_str(),
        ] {
            assert_eq!(raw::ident("table", good).expect("accepted"), good.trim());
        }
        // Surrounding whitespace is trimmed rather than rejected: a config
        // value with a trailing newline is a YAML habit, not an attack.
        assert_eq!(raw::ident("table", "  t  ").expect("trimmed"), "t");
    }

    #[test]
    fn everything_that_could_break_out_of_the_identifier_is_refused() {
        for bad in [
            "",               // empty
            "1table",         // leading digit
            "a b",            // embedded space
            "t;DROP TABLE x", // statement break
            "t\"",            // quote
            "-t",             // punctuation
            "t-1",            // dash is not an identifier char here
            "sch.tbl",        // qualification is the caller's job
            "$1",             // placeholder syntax
            "t\n--",          // comment start
            "таблица",        // non-ASCII
            "\0",             // NUL
        ] {
            // MUT:ident-guard — dropping any clause of the predicate lets one
            // of these through and the statement is no longer a plain name.
            let err = raw::ident("table", bad)
                .err()
                .unwrap_or_else(|| panic!("{bad:?} must be refused"));
            assert!(
                err.to_string()
                    .contains("not a plain PostgreSQL identifier"),
                "{bad:?}: {err}"
            );
        }
        // The 63-byte ceiling stops PostgreSQL's silent truncation, which
        // would otherwise let two distinct names collide at runtime.
        assert!(raw::ident("table", "x".repeat(64).as_str()).is_err());
    }
}
