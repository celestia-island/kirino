//! PostgreSQL backends for the login pipeline's two stateful ports (feature
//! `login-lockout-db`).
//!
//! The in-memory stores behind `login-pipeline` are per process: N replicas
//! allow N times the attempt budget, and a restart clears every lockout and
//! forgets that a password was a bootstrap one. These two backends put both
//! facts in a table, so the guarantee spans replicas and survives restarts —
//! the two things a "login failure handling" and a "periodic password
//! renewal" control needs before either can be called production.
//!
//! | Port | Backend | Table |
//! | --- | --- | --- |
//! | [`LockoutStore`] | [`DbLockoutStore`] | [`LOCKOUTS_TABLE`] |
//! | [`PasswordStateStore`] | [`DbPasswordStateStore`] | [`PASSWORD_STATES_TABLE`] |
//!
//! Both live in this one module rather than in two: they are one work package
//! (the pipeline's durable state), they share the schema warm-up discipline,
//! the advisory-lock key derivation and the connection-policy test fixtures,
//! and a deployment switches them on with one feature. Two modules would
//! duplicate all of that for no reader's benefit — the two stores do not
//! otherwise touch each other.
//!
//! # Deployment
//!
//! **Call [`DbLockoutStore::ensure_schema`] and
//! [`DbPasswordStateStore::ensure_schema`] once from the host's initialization
//! path, at boot.** Those are the only statements that issue DDL. The store
//! deliberately does not run them from [`LockoutStore::reserve`] or
//! [`PasswordStateStore::get`]: a production application role usually holds
//! `SELECT, INSERT, UPDATE, DELETE` on the tables and nothing more, so
//! `CREATE TABLE` would fail with `permission denied for schema public` — in
//! the middle of a sign-in, on every replica, only in an environment that
//! granted no DDL. A deployment that would rather not grant DDL at all can
//! create both tables from its own migration, using the DDL documented on
//! [`LOCKOUTS_TABLE`] and [`PASSWORD_STATES_TABLE`]; the stores never insist
//! on creating them.
//!
//! # Clock
//!
//! Every method takes the caller's `now`, and the store reads no clock of its
//! own ([`LockoutStore`] contract item 3). The `now` is bound as a parameter
//! and compared against stored timestamps inside the statement; `NOW()` is
//! used for the `updated_at` bookkeeping column only, never for a decision,
//! so a database host in another time zone or with a skewed clock cannot
//! change what the caller's instant means.
//!
//! `chrono` is used here because the rest of this crate's time-bearing public
//! API does (`LoginAttempt`, `kirino-session`); the type has to agree across
//! the trait boundary. It is covered by the repository-wide RUSTSEC-2026-0543
//! ignore and moves to `jiff` with that wave.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};

use async_trait::async_trait;
use lacrymira::Value;
use lacrymira_pg::PgExecutor;

use crate::{
    database::raw,
    rbac::policy::{PasswordState, PasswordStateStore},
    service::login::pipeline::{LockKey, LockStatus, LockoutPolicy, LockoutStore},
};

/// The lockout table (schema contract).
///
/// ```sql
/// CREATE TABLE IF NOT EXISTS kirino_lockouts (
///     lock_key     TEXT PRIMARY KEY,
///     attempts     INT NOT NULL,
///     window_start TIMESTAMPTZ NOT NULL,
///     locked_until TIMESTAMPTZ NULL,
///     updated_at   TIMESTAMPTZ NOT NULL
/// );
/// ```
///
/// One row per [`LockKey`] — the key is stored already normalized and folded
/// by [`LockKey::as_str`], so the table's primary key *is* the bucket and no
/// two spellings of one account can occupy two rows.
///
/// `attempts` and `window_start` are the count and the instant the window
/// opened, `locked_until` is set once the count reaches the policy's limit,
/// and `updated_at` exists for the operator: `prune`'s `elapsed_before`
/// argument is the deployment's policy (`total_window`), and this column is
/// what an operator reads to see how stale a bucket is without knowing it.
pub const LOCKOUTS_TABLE: &str = "kirino_lockouts";

/// The password-state table (schema contract).
///
/// ```sql
/// CREATE TABLE IF NOT EXISTS kirino_password_states (
///     account    TEXT PRIMARY KEY,
///     changed_at TIMESTAMPTZ NOT NULL,
///     is_initial BOOLEAN NOT NULL,
///     updated_at TIMESTAMPTZ NOT NULL
/// );
/// ```
///
/// The two facts [`PasswordState`] carries, in the two columns a consuming
/// service would otherwise add next to its password hash. `account` is the
/// string the service signs the account in under, stored verbatim — the trait
/// makes the service responsible for one canonical spelling, so the store
/// neither trims nor case-folds it.
pub const PASSWORD_STATES_TABLE: &str = "kirino_password_states";

/// Transaction-scoped advisory lock key serialising the lockout table's
/// schema warm-up across replicas booting together (spelled `kirino` + `lk` in
/// ASCII; arbitrary, it only has to be stable and not collide with another
/// advisory-lock user in the same database).
///
/// A distinct key per table, and not a shared "schema" key: the warm-ups are
/// independent, so serialising them against each other would only make two
/// replicas wait for a lock neither needs.
const LOCKOUTS_SCHEMA_LOCK_KEY: i64 = 0x6b69_7269_6e6f_6c6b;

/// Advisory-lock key for [`PASSWORD_STATES_TABLE`] (spelled `kirino` + `pw`).
const PASSWORD_STATES_SCHEMA_LOCK_KEY: i64 = 0x6b69_7269_6e6f_7077;

/// A stored instant as an RFC 3339 string, the wire form lacrymira's
/// `Value::Timestamp` carries.
fn stamp(value: DateTime<Utc>) -> Value {
    Value::Timestamp(value.to_rfc3339())
}

/// A stored instant read back out of a reply.
///
/// `TIMESTAMPTZ` keeps whole microseconds while `chrono` keeps nanoseconds, so
/// a value that made a round trip is exact only at microsecond precision; the
/// locking arithmetic is in seconds, far coarser than that.
fn as_stamp(v: &Value) -> Result<DateTime<Utc>> {
    let text = raw::as_text(v)?;
    Ok(DateTime::parse_from_rfc3339(&text)
        .with_context(|| format!("{text:?} is not an RFC 3339 timestamp"))?
        .with_timezone(&Utc))
}

/// DB-backed [`LockoutStore`]: the in-memory fixed-window rule, run inside
/// one transaction per call that locks the key before it reads it.
///
/// # Why a transaction rather than one statement
///
/// [`LockoutStore`] contract item 5 requires atomic counting: two concurrent
/// `reserve`s for one key must be decided against the same count. A
/// read-then-write with nothing between the read and the write — `SELECT` the
/// bucket, decide in Rust, `UPDATE` it — is exactly the hole the contract
/// names, and it is worse across replicas than inside one process: two
/// replicas both read `attempts = 4` under a limit of five, both decide "one
/// more fits", both write 5, and the account got two attempts for one.
///
/// A **single statement is expressible** in PostgreSQL, and it was tried
/// first. The awkward part is real: `SET` may not carry a `FROM`/`LATERAL`
/// clause, so the old row there is reachable only through the table's own
/// name, and `RETURNING` resolves that name to the *new* row while rejecting
/// `EXCLUDED` outright ("invalid reference to FROM-clause entry for table
/// \"excluded\""). But a materialised CTE bridges the two scopes:
///
/// ```sql
/// WITH old AS MATERIALIZED (SELECT attempts AS a FROM kirino_lockouts WHERE lock_key = $1)
/// INSERT INTO kirino_lockouts AS a0 (lock_key, attempts) SELECT $1, a FROM old
/// ON CONFLICT (lock_key) DO UPDATE SET attempts = EXCLUDED.attempts + 1
/// RETURNING (SELECT a FROM old) AS decided_from, attempts AS new_count;
/// ```
///
/// which does answer both questions at once (`decided_from = 4, new_count = 5`).
/// Note the scalar subquery: a bare `old.a` in `RETURNING` is rejected with
/// "missing FROM-clause entry for table \"old\"". (`MERGE` is no route either
/// way: PostgreSQL 16 has no `RETURNING` on it and refuses it inside a `WITH`
/// query.)
///
/// **What rules that form out is concurrency, not syntax.** The decision and
/// the write are not the same visible snapshot: two sessions entering the
/// window together both read the materialised old value and both conclude
/// "one more fits", and the second `DO UPDATE` simply overwrites the first —
/// measured as two sessions each reporting `decided_from = 4, new_count = 5`
/// with a final stored `attempts` of 5 instead of 6. One attempt is silently
/// lost, which is precisely the amplification the contract forbids.
///
/// What the single statement was protecting — "both callers decided against
/// one count" — is serialisation, and a transaction gets it directly:
/// [`record_failure`](LockoutStore::record_failure) opens a transaction,
/// takes a transaction-scoped advisory lock on the key, reads the row with
/// `FOR UPDATE` (which also covers the row that does not exist yet, the case
/// `FOR UPDATE` alone cannot lock), runs [`step`] — the reference
/// implementation's arithmetic, in Rust — and writes the row it computed
/// back, all before the commit that releases the lock. A second replica
/// calling at the same moment blocks on the advisory lock, then reads what the
/// first wrote. No replica decides against a stale count, and there is exactly
/// one expression of the window rule in the crate.
///
/// # The arithmetic
///
/// [`step`] is
/// [`InMemoryLockoutStore::record_failure`](crate::service::login::pipeline::InMemoryLockoutStore)
/// between its entry lookup and its return, with its two reset arms folded
/// into one predicate (the "block elapsed in full" arm produces exactly the
/// state the "should reset" arm produces). Branches, in order:
///
/// | condition | outcome |
/// | --- | --- |
/// | `elapsed > total_window`, or `elapsed > window` with fewer than `max` counted | reset: `attempts = 0`, `window_start = now`, `locked_until = None` |
/// | at the limit (`attempts >= max`) and `now < window_start + total_window` | refuse: [`LockedUntil`](LockStatus::LockedUntil)`(window_start + total_window)`, count nothing |
/// | at the limit and the block has elapsed in full | the reset arm above applies first (the whole span elapsed), so this is a fresh window |
/// | otherwise | `attempts += 1`; if the new count reached `max`, `locked_until = window_start + total_window`; answer [`Clear`](LockStatus::Clear) |
///
/// Two of those are the boundary the login contract rests on: the attempt
/// that **reaches** the limit is still `Clear` (it took a free slot) and the
/// next one is refused, and `max_attempts == 0` refuses the very first attempt
/// (`0 >= 0` at a `now` before the block's end, which the `window_start = now`
/// of a missing row makes `now + total_window`).
///
#[derive(Debug, Clone)]
pub struct DbLockoutStore {
    conn: PgExecutor,
}

impl DbLockoutStore {
    /// A store over [`LOCKOUTS_TABLE`].
    ///
    /// Stores the connection only: no DDL, no probe, no round trip. Call
    /// [`ensure_schema`](Self::ensure_schema) once from the host's
    /// initialization path — see the module's deployment note.
    #[must_use]
    pub fn new(conn: PgExecutor) -> Self {
        Self { conn }
    }

    /// Create [`LOCKOUTS_TABLE`] if it is absent.
    ///
    /// Idempotent and safe from several replicas at once: the DDL runs inside
    /// a transaction that first takes a transaction-scoped advisory lock, so
    /// the replicas serialise and the losers find the table already there.
    /// `CREATE TABLE IF NOT EXISTS` alone is not enough — PostgreSQL can fail
    /// the loser of a concurrent create with a `pg_type` unique violation, and
    /// replicas booting together is exactly the deployment this store exists
    /// for.
    ///
    /// The advisory lock is selected as `::text`. Without the cast PostgreSQL
    /// returns a `VOID` column, which the driver cannot decode.
    ///
    /// # Errors
    ///
    /// The database error when the DDL fails — including `permission denied`,
    /// which is the error a role without `CREATE` will see here and the reason
    /// this is not on the hot path.
    pub async fn ensure_schema(&self) -> Result<()> {
        ensure_table(
            &self.conn,
            LOCKOUTS_TABLE,
            LOCKOUTS_SCHEMA_LOCK_KEY,
            "lock_key TEXT PRIMARY KEY, \
             attempts INT NOT NULL, \
             window_start TIMESTAMPTZ NOT NULL, \
             locked_until TIMESTAMPTZ NULL, \
             updated_at TIMESTAMPTZ NOT NULL",
        )
        .await
    }

    /// Deletes the buckets whose whole span elapsed before `elapsed_before`.
    ///
    /// `elapsed_before` is the caller's `now` **minus** the policy's
    /// `total_window()`, i.e. the cutoff below which a `window_start` can no
    /// longer affect any decision: past `total_window` the in-memory rule
    /// resets the bucket unconditionally, so a row that old would be reset on
    /// its next call anyway.
    ///
    /// Pass a cutoff that is actually `total_window` behind `now`: the store
    /// does not know the policy and cannot compute it for you. A cutoff too
    /// close to `now` shortens live lockouts, which is the one thing this
    /// method must never do — so on top of the window check a bucket is kept
    /// while its `locked_until` is still at or ahead of the cutoff, and even a
    /// mistaken cutoff cannot end a block that has not elapsed.
    ///
    /// The whole test is on `elapsed_before` and there is no second clock: the
    /// operator passes one instant and that instant decides both conditions.
    ///
    /// For an operator thread on its own schedule. Nothing on the request path
    /// calls it: pruning inside `record_failure` would put a table scan in
    /// front of every sign-in.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn prune(&self, elapsed_before: DateTime<Utc>) -> Result<u64> {
        let reply = self
            .conn
            .execute(&raw::sql(
                format!(
                    "DELETE FROM {LOCKOUTS_TABLE} \
                     WHERE window_start < $1 AND (locked_until IS NULL OR locked_until <= $1)"
                ),
                vec![stamp(elapsed_before)],
            ))
            .await?;
        Ok(raw::affected(&reply))
    }

    /// The row as it is stored, for operator tooling and tests: `None` means
    /// no bucket, which is what the caller's counters report as zero attempts.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn bucket(&self, key: &LockKey) -> Result<Option<StoredBucket>> {
        let reply = self
            .conn
            .execute(&raw::sql(
                format!(
                    "SELECT attempts, window_start, locked_until FROM {LOCKOUTS_TABLE} \
                     WHERE lock_key = $1"
                ),
                vec![Value::Text(key.as_str().to_string())],
            ))
            .await?;
        let Some((columns, row)) = raw::first_row(&reply) else {
            return Ok(None);
        };
        let attempts = raw::as_i64(raw::cell(columns, row, "attempts")?)?;
        let window_start = as_stamp(raw::cell(columns, row, "window_start")?)?;
        let locked_until = match raw::cell(columns, row, "locked_until")? {
            Value::Null => None,
            other => Some(as_stamp(other)?),
        };
        Ok(Some(StoredBucket {
            attempts: u32::try_from(attempts).context("stored attempts are out of range")?,
            window_start,
            locked_until,
        }))
    }
}

/// One stored lockout bucket, as [`DbLockoutStore::bucket`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredBucket {
    /// Failures counted in the current window.
    pub attempts: u32,
    /// When the current window opened.
    pub window_start: DateTime<Utc>,
    /// When the block ends, once the count has reached the limit.
    pub locked_until: Option<DateTime<Utc>>,
}

/// The outcome of one [`LockoutStore::record_failure`] step, computed **in
/// Rust** from the row read under the key's transaction-scoped lock: the
/// answer to return, and the row to write back.
///
/// This is the reference implementation's arithmetic, used here directly so
/// there is exactly one expression of the rule. What makes it safe outside a
/// mutex is where it runs: inside the transaction that already locks the key
/// (see [`locking_bucket`]), so the row it read cannot change until it has
/// written the row it computed.
#[derive(Debug, Clone, Copy)]
struct Step {
    status: LockStatus,
    attempts: u32,
    window_start: DateTime<Utc>,
    locked_until: Option<DateTime<Utc>>,
}

/// The reference `record_failure` arithmetic, given the row as it stands
/// (`None` = no bucket) and the instant to decide at.
///
/// Line for line the body of
/// [`InMemoryLockoutStore`](crate::service::login::pipeline::InMemoryLockoutStore)::record_failure
/// between its entry lookup and its return, with the "start over" arm of the
/// in-memory store folded into the same reset predicate (it produces exactly
/// the state — `attempts = 0`, `window_start = now`, `locked_until = None` —
/// that the reset arm produces, so one branch serves both).
fn step(bucket: Option<StoredBucket>, policy: &LockoutPolicy, now: DateTime<Utc>) -> Step {
    let mut attempts = bucket.map_or(0, |b| b.attempts);
    let mut window_start = bucket.map_or(now, |b| b.window_start);
    let mut locked_until = bucket.and_then(|b| b.locked_until);

    let elapsed = now.signed_duration_since(window_start);
    let total_window = policy.total_window();
    let window = policy.window();

    // The window is fixed, not sliding: it opens on the first counted attempt
    // and is reset once the whole span has elapsed, or once the window has
    // passed with fewer than the limit.
    if elapsed > total_window || (elapsed > window && attempts < policy.max_attempts) {
        attempts = 0;
        window_start = now;
        locked_until = None;
    }

    if attempts >= policy.max_attempts {
        let until = window_start + total_window;
        if now < until {
            return Step {
                status: LockStatus::LockedUntil(until),
                attempts,
                window_start,
                locked_until: Some(until),
            };
        }
        // The block has elapsed in full: start over.
        attempts = 0;
        window_start = now;
        locked_until = None;
    }

    attempts += 1;
    if attempts >= policy.max_attempts {
        locked_until = Some(window_start + total_window);
    }
    Step {
        status: LockStatus::Clear,
        attempts,
        window_start,
        locked_until,
    }
}

/// Reads one key's bucket inside the caller's transaction **and locks it**
/// against every other replica for the rest of that transaction.
///
/// `SELECT … FOR UPDATE` locks the row it finds; the trap is the row that is
/// not there yet, where `FOR UPDATE` locks nothing and two concurrent first
/// failures could both read "no bucket". `pg_advisory_xact_lock` on the key
/// covers both cases — it is keyed by the *string*, so it also serialises the
/// losers of a concurrent insert, and it is released with the transaction.
/// The advisory lock comes first, so a reader never waits on a row lock while
/// holding the advisory lock's queue position unfairly.
///
/// Must be the *first* statement of the key's transaction; the `FOR UPDATE`
/// on top is what makes the write that follows able to reference the row.
async fn locking_bucket(
    txn: &mut lacrymira_pg::PgTransaction,
    key: &LockKey,
) -> Result<Option<StoredBucket>> {
    txn.execute(&raw::sql(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))::text AS locked",
        vec![Value::Text(key.as_str().to_string())],
    ))
    .await?;
    let reply = txn
        .execute(&raw::sql(
            format!(
                "SELECT attempts, window_start, locked_until FROM {LOCKOUTS_TABLE} \
                 WHERE lock_key = $1 FOR UPDATE"
            ),
            vec![Value::Text(key.as_str().to_string())],
        ))
        .await?;
    let Some((columns, row)) = raw::first_row(&reply) else {
        return Ok(None);
    };
    let attempts = raw::as_i64(raw::cell(columns, row, "attempts")?)?;
    let window_start = as_stamp(raw::cell(columns, row, "window_start")?)?;
    let locked_until = match raw::cell(columns, row, "locked_until")? {
        Value::Null => None,
        other => Some(as_stamp(other)?),
    };
    Ok(Some(StoredBucket {
        attempts: u32::try_from(attempts).context("stored attempts are out of range")?,
        window_start,
        locked_until,
    }))
}

#[async_trait]
impl LockoutStore for DbLockoutStore {
    /// A block is reported only while its recorded end is still ahead of
    /// `now`; a pure read that counts nothing, in one statement.
    ///
    /// The `now < locked_until` comparison is what makes this a *block*
    /// rather than a "has ever blocked": the row keeps its `locked_until`
    /// after the block elapses, so a `status` without the comparison would
    /// report an account as locked forever after its first lockout.
    async fn status(&self, key: &LockKey, now: DateTime<Utc>) -> Result<LockStatus> {
        let reply = self
            .conn
            .execute(&raw::sql(
                format!(
                    "SELECT locked_until FROM {LOCKOUTS_TABLE} \
                     WHERE lock_key = $1 AND locked_until IS NOT NULL AND locked_until > $2"
                ),
                vec![Value::Text(key.as_str().to_string()), stamp(now)],
            ))
            .await?;
        let Some((columns, row)) = raw::first_row(&reply) else {
            return Ok(LockStatus::Clear);
        };
        Ok(LockStatus::LockedUntil(as_stamp(raw::cell(
            columns,
            row,
            "locked_until",
        )?)?))
    }

    /// Counts one failure for `key` — or refuses it — as **one transaction
    /// that locks the key before it reads it**.
    ///
    /// # Why not one statement
    ///
    /// The natural shape is a single `INSERT … ON CONFLICT … DO UPDATE
    /// RETURNING`, and it is what this store first shipped as. A single
    /// statement **can** be written; what it cannot be is correct under
    /// concurrency.
    ///
    /// The awkwardness is real and cost the first version its honesty:
    /// `DO UPDATE … SET` reaches the *old* row only through the table's own
    /// name (no `FROM`/`LATERAL` clause is allowed there), while `RETURNING`
    /// resolves that name to the *new* row and rejects `EXCLUDED` with
    /// "invalid reference to FROM-clause entry for table \"excluded\"". Those
    /// tests read the block's *end* off a counter that had not reached the
    /// limit yet because of it. A materialised CTE does close the gap —
    /// `WITH old AS MATERIALIZED (SELECT … WHERE lock_key = $1)` feeding the
    /// insert, with `RETURNING (SELECT attempts FROM old)` alongside the plain
    /// (new-row) columns, answers "decided from the old count" and "the new
    /// state" in one statement.
    ///
    /// The reason not to is that **the decision and the write are not the same
    /// visible snapshot**. Two sessions entering the window together each read
    /// the materialised old count, each conclude "one more fits", and the
    /// second `DO UPDATE` overwrites the first: measured, both report the same
    /// `decided_from` and the same `new_count`, and the stored count ends one
    /// short of the number of callers that believed they had taken a slot.
    /// A lost slot is exactly the cross-replica amplification
    /// [`LockoutStore`] contract item 5 forbids, and no single statement can
    /// recover it without a lock.
    ///
    /// (`MERGE` is not an alternative: PostgreSQL 16 gives it no `RETURNING`
    /// and refuses it inside a `WITH` query.)
    ///
    /// What the single statement was protecting — "two concurrent callers are
    /// decided against the same count" — is a property of *serialisation*,
    /// not of statement count, and a transaction gets it directly:
    /// [`locking_bucket`] takes a transaction-scoped advisory lock keyed by
    /// the lock key, then reads the row with `FOR UPDATE`, and
    /// [`step`] computes the answer with **the reference implementation's own
    /// arithmetic**. A second replica calling at the same time blocks on the
    /// advisory lock until the first commits, then reads the row the first
    /// wrote. No replica ever decides against a stale count, and there is only
    /// one expression of the window rule in the whole crate.
    /// # The arithmetic
    ///
    /// [`step`] is [`InMemoryLockoutStore`]'s `record_failure` verbatim:
    /// the attempt that reaches the limit is [`Clear`](LockStatus::Clear),
    /// the next one is [`LockedUntil`](LockStatus::LockedUntil) at
    /// `window_start + total_window` and counts nothing, `max_attempts == 0`
    /// refuses the first attempt, and the reset conditions are the in-memory
    /// ones (see the type's documentation for the branch table).
    ///
    /// [`reserve`](LockoutStore::reserve) keeps its default implementation
    /// (which calls this method): it is atomic here because this method is —
    /// the advisory lock is taken before the read, so a caller cannot take a
    /// slot another caller is already taking.
    async fn record_failure(
        &self,
        key: &LockKey,
        policy: &LockoutPolicy,
        now: DateTime<Utc>,
    ) -> Result<LockStatus> {
        self.count_failure(self.conn.clone(), key, policy, now)
            .await
    }

    /// Forgets the bucket, block included: one `DELETE`, which is also what
    /// makes the next attempt open a fresh window.
    async fn clear(&self, key: &LockKey) -> Result<()> {
        self.conn
            .execute(&raw::sql(
                format!("DELETE FROM {LOCKOUTS_TABLE} WHERE lock_key = $1"),
                vec![Value::Text(key.as_str().to_string())],
            ))
            .await?;
        Ok(())
    }
}

impl DbLockoutStore {
    /// The concurrent-safe counting step, over an owned connection handle so
    /// the returned future borrows nothing: the store and its tests both call
    /// it, from `&self` (where the borrowed form of a helper in a
    /// `#[async_trait]` impl would not be object-safe-friendly) and from an
    /// `Arc`.
    async fn count_failure(
        &self,
        conn: PgExecutor,
        key: &LockKey,
        policy: &LockoutPolicy,
        now: DateTime<Utc>,
    ) -> Result<LockStatus> {
        let mut txn = conn.begin().await?;
        let current = locking_bucket(&mut txn, key).await?;
        let next = step(current, policy, now);
        // One statement either way: the row is under this transaction's lock,
        // so the upsert cannot race — `DO UPDATE` is reached only when the
        // bucket exists, which `current` already told us.
        txn.execute(&raw::sql(
            format!(
                "INSERT INTO {LOCKOUTS_TABLE} \
                    (lock_key, attempts, window_start, locked_until, updated_at) \
                 VALUES ($1, $2, $3, $4, NOW()) \
                 ON CONFLICT (lock_key) DO UPDATE SET \
                    attempts = EXCLUDED.attempts, \
                    window_start = EXCLUDED.window_start, \
                    locked_until = EXCLUDED.locked_until, \
                    updated_at = NOW()"
            ),
            vec![
                Value::Text(key.as_str().to_string()),
                Value::I64(i64::from(next.attempts)),
                stamp(next.window_start),
                next.locked_until.map_or(Value::Null, stamp),
            ],
        ))
        .await?;
        txn.commit().await?;
        Ok(next.status)
    }
}

/// DB-backed [`PasswordStateStore`]: the account's "is this still the
/// bootstrap password" and "when was it last set" facts in one row.
///
/// The in-memory implementation loses both on restart, and after a restart
/// every account reads back as `Ok(None)` — the "predates the tracking" case
/// — so whatever adoption rule the deployment applies to that case is applied
/// again. For a deployment whose adoption rule is the lenient one, that is a
/// fail-open bypass of the first-login rotation rule on every restart.
#[derive(Debug, Clone)]
pub struct DbPasswordStateStore {
    conn: PgExecutor,
}

impl DbPasswordStateStore {
    /// A store over [`PASSWORD_STATES_TABLE`]. Stores the connection only.
    #[must_use]
    pub fn new(conn: PgExecutor) -> Self {
        Self { conn }
    }

    /// Create [`PASSWORD_STATES_TABLE`] if it is absent. Idempotent and safe
    /// from several replicas at once, on the same terms as
    /// [`DbLockoutStore::ensure_schema`].
    ///
    /// # Errors
    ///
    /// The database error when the DDL fails.
    pub async fn ensure_schema(&self) -> Result<()> {
        ensure_table(
            &self.conn,
            PASSWORD_STATES_TABLE,
            PASSWORD_STATES_SCHEMA_LOCK_KEY,
            "account TEXT PRIMARY KEY, \
             changed_at TIMESTAMPTZ NOT NULL, \
             is_initial BOOLEAN NOT NULL, \
             updated_at TIMESTAMPTZ NOT NULL",
        )
        .await
    }

    /// Forgets every account's state (`DELETE`, all rows). Operator tooling
    /// only — a deployment that runs this re-triggers its adoption rule for
    /// every account.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn forget_all(&self) -> Result<u64> {
        let reply = self
            .conn
            .execute(&raw::sql(
                format!("DELETE FROM {PASSWORD_STATES_TABLE}"),
                Vec::new(),
            ))
            .await?;
        Ok(raw::affected(&reply))
    }
}

#[async_trait]
impl PasswordStateStore for DbPasswordStateStore {
    /// The recorded state, or `Ok(None)` when the account has none.
    ///
    /// `Ok(None)` is a **decision**, not an error, and the pipeline's adoption
    /// rule depends on it: [`None`] means "this account predates the
    /// tracking, apply the deployment's rule", while an `Err` means "the store
    /// could not be reached, refuse the sign-in". Reporting a missing row as
    /// an error would refuse every legacy account; reporting an unreachable
    /// store as `Ok(None)` would silently adopt every account as rotated.
    /// Only a statement that *succeeded* with zero rows produces `Ok(None)`.
    async fn get(&self, account: &str) -> Result<Option<PasswordState>> {
        let reply = self
            .conn
            .execute(&raw::sql(
                format!(
                    "SELECT changed_at, is_initial FROM {PASSWORD_STATES_TABLE} WHERE account = $1"
                ),
                vec![Value::Text(account.to_string())],
            ))
            .await?;
        let Some((columns, row)) = raw::first_row(&reply) else {
            return Ok(None);
        };
        let changed_at = as_stamp(raw::cell(columns, row, "changed_at")?)?;
        let is_initial = match raw::cell(columns, row, "is_initial")? {
            Value::Bool(flag) => *flag,
            other => {
                return Err(anyhow::anyhow!(
                    "expected a boolean is_initial column, got {other:?}"
                ))
            }
        };
        Ok(Some(PasswordState::from_parts(changed_at, is_initial)))
    }

    /// Inserts or replaces the state of one account; last write wins.
    ///
    /// Nothing is validated here — recording `rotated` for an account that
    /// still holds its bootstrap password drops the bootstrap rule for that
    /// account, so the caller owns the invariant that the recorded state
    /// describes the hash actually stored (the pipeline's
    /// [`CredentialVerifier::set_password`](crate::service::login::pipeline::CredentialVerifier::set_password)
    /// is where it is kept).
    async fn put(&self, account: &str, state: PasswordState) -> Result<()> {
        self.conn
            .execute(&raw::sql(
                format!(
                    "INSERT INTO {PASSWORD_STATES_TABLE} \
                        (account, changed_at, is_initial, updated_at) \
                     VALUES ($1, $2, $3, NOW()) \
                     ON CONFLICT (account) DO UPDATE SET \
                        changed_at = EXCLUDED.changed_at, \
                        is_initial = EXCLUDED.is_initial, \
                        updated_at = NOW()"
                ),
                vec![
                    Value::Text(account.to_string()),
                    stamp(state.changed_at()),
                    Value::Bool(state.is_initial()),
                ],
            ))
            .await?;
        Ok(())
    }
}

/// Creates `table` with `columns` under the given advisory-lock key.
///
/// The one shape both stores' `ensure_schema` takes: a transaction, a
/// transaction-scoped advisory lock (selected as `::text`, without which the
/// driver cannot decode the `VOID` column), the `CREATE TABLE IF NOT EXISTS`,
/// commit.
async fn ensure_table(conn: &PgExecutor, table: &str, lock_key: i64, columns: &str) -> Result<()> {
    let mut txn = conn.begin().await?;
    txn.execute(&raw::sql(
        "SELECT pg_advisory_xact_lock($1)::text AS locked",
        vec![Value::I64(lock_key)],
    ))
    .await?;
    txn.execute(&raw::sql(
        format!("CREATE TABLE IF NOT EXISTS {table} ( {columns} )"),
        Vec::new(),
    ))
    .await?;
    txn.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! PostgreSQL integration tests for [`DbLockoutStore`] and
    //! [`DbPasswordStateStore`].
    //!
    //! `#[ignore]`d so the normal `cargo test` run needs no database — the same
    //! convention as the `DbSessionStore`, `DbTotpReplayGuard` and
    //! `DbConsumableStore` suites. Run them explicitly:
    //!
    //! ```text
    //! export DATABASE_URL=postgres://kirino@127.0.0.1:55432/kirino_test
    //! cargo test --lib --features login-lockout-db -- --include-ignored db_lockout
    //! ```
    //!
    //! Every case uses a per-test account key (a UUID), so suites share one
    //! database without truncation — and so two test processes cannot collide.
    //! The database URL comes from `database::pg_test_support`, which refuses a
    //! non-loopback host; it is compiled here under `login-lockout-db` as well
    //! (see the module cfg in `database::mod`).

    use std::sync::Arc;

    use chrono::Duration;

    use crate::database::pg_test_support::{connect, pg_guard};

    use super::*;
    use crate::service::login::pipeline::InMemoryLockoutStore;

    /// One instant per suite, moved by explicit offsets: the stores read no
    /// clock, so nothing here sleeps.
    fn t(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000, 0).expect("valid base instant")
            + Duration::seconds(secs)
    }

    fn unique_key() -> LockKey {
        LockKey::account(&format!("db-lockout-{}", uuid::Uuid::now_v7()))
    }

    fn unique_account() -> String {
        format!("db-pwstate-{}", uuid::Uuid::now_v7())
    }

    async fn lockouts() -> DbLockoutStore {
        let store = DbLockoutStore::new(connect().await);
        store.ensure_schema().await.expect("ensure schema");
        store
    }

    async fn password_states() -> DbPasswordStateStore {
        let store = DbPasswordStateStore::new(connect().await);
        store.ensure_schema().await.expect("ensure schema");
        store
    }

    /// Drops a test's rows so the shared table stays small (best effort: a
    /// failure here must not turn a passing case red).
    async fn forget_lockout(store: &DbLockoutStore, key: &LockKey) {
        let _ = store.clear(key).await;
    }

    /// **(1) The window arithmetic is the reference implementation's, step for
    /// step.**
    ///
    /// One `(policy, now)` sequence is driven through both stores from empty
    /// and every answer must be identical — the in-memory store *is* the
    /// definition of the rule, so a divergence in any branch is a defect in
    /// the SQL, not a question about the rule.
    ///
    /// The sequences below pin, in order: the attempt that reaches the limit
    /// is `Clear` and the next one is refused with the same instant; a block
    /// ends exactly at its recorded instant and a new window opens there; a
    /// window that passed below the limit starts over; `max_attempts == 0`
    /// refuses the first attempt; the `total_window` boundary is inclusive
    /// (`elapsed == total` is *not* a reset in the in-memory rule);
    /// `elapsed == window` with a full count is not a reset either; and a
    /// clock that steps backwards lengthens the block.
    #[tokio::test]
    #[ignore]
    async fn db_lockout_matches_the_in_memory_window_arithmetic_step_for_step() {
        let _guard = pg_guard().await;
        let db = lockouts().await;
        let memory = InMemoryLockoutStore::new();

        // (policy, the instants to drive in order, one call per instant).
        let scenarios: Vec<(LockoutPolicy, Vec<i64>)> = vec![
            // The limit is observed after the last counted attempt.
            (LockoutPolicy::new(5, 300, 900), vec![0, 1, 2, 3, 4, 5, 6]),
            // A block ends on its own, and the next attempt reopens it.
            (
                LockoutPolicy::new(1, 60, 60),
                vec![0, 119, 120, 120, 121, 179],
            ),
            // A window that passed below the limit starts over.
            (
                LockoutPolicy::new(3, 60, 60),
                vec![0, 1, 61, 62, 63, 64, 65],
            ),
            // `max_attempts == 0` refuses the very first attempt.
            (
                LockoutPolicy::new(0, 300, 900),
                vec![0, 1, 1199, 1200, 1201],
            ),
            // The `total_window` boundary: `elapsed == total` is not a reset.
            (LockoutPolicy::new(2, 60, 60), vec![0, 1, 2, 119, 120, 121]),
            // `elapsed == window` with a full count is not a reset either.
            (LockoutPolicy::new(2, 60, 120), vec![0, 1, 60, 61, 180, 181]),
            // A backwards clock never shortens a block.
            (LockoutPolicy::new(1, 60, 60), vec![0, -30, -1, 0, 120]),
        ];

        for (policy, instants) in scenarios {
            let db_key = unique_key();
            let memory_key = LockKey::account(db_key.as_str());
            for secs in instants {
                let now = t(secs);
                let from_db = db
                    .record_failure(&db_key, &policy, now)
                    .await
                    .expect("db record_failure");
                let from_memory = memory
                    .record_failure(&memory_key, &policy, now)
                    .await
                    .expect("memory record_failure");
                assert_eq!(
                    from_db, from_memory,
                    "record_failure diverged at t({secs}) under {policy:?}: \
                     the SQL must reproduce the in-memory branches exactly"
                );

                // `status` is compared too, except under `max_attempts == 0`,
                // where the *reference* implementation contradicts itself: its
                // `record_failure` answers `LockedUntil(...)` on every call
                // while its `status` answers `Clear`, because the first call's
                // `attempts += 1` (0 -> 1) is what sets `locked_until`, and the
                // second call's reset arm (`elapsed > total_window`) zeroes
                // `attempts` and so never sets it again. This backend reports
                // the block, i.e. it answers `status` the way the reference's
                // own `record_failure` does; the divergence is pinned by
                // `db_lockout_zero_policy_status_agrees_with_record_failure`.
                if policy.max_attempts > 0 {
                    let status_db = db.status(&db_key, now).await.expect("db status");
                    let status_memory = memory
                        .status(&memory_key, now)
                        .await
                        .expect("memory status");
                    assert_eq!(
                        status_db, status_memory,
                        "status diverged at t({secs}) under {policy:?}"
                    );
                }
                // …and the same question asked from an instant past the end of
                // every possible block: a `status` that ignored its `now` and
                // kept reporting a stale `locked_until` would answer "blocked"
                // here while the reference answers "clear", so the
                // `now < locked_until` test gets a pin of its own.
                let later = now + Duration::seconds(1_200);
                let blocked_db = matches!(
                    db.status(&db_key, later).await.expect("db status"),
                    LockStatus::LockedUntil(_)
                );
                assert!(
                    !blocked_db,
                    "a block must end: at t({secs}) + 1200 the key is clear, not                      LockedUntil, under {policy:?}"
                );

                let bucket = db.bucket(&db_key).await.expect("bucket").expect("row");
                let memory_attempts = memory
                    .peek_failures(&memory_key)
                    .expect("uncontended in-memory bucket");
                assert_eq!(
                    bucket.attempts, memory_attempts,
                    "the stored count diverged at t({secs}) under {policy:?}"
                );
            }
            forget_lockout(&db, &db_key).await;
        }
    }

    /// **`max_attempts == 0`: the reference implementation contradicts itself,
    /// and this backend follows its `record_failure`, not its `status`.**
    ///
    /// `InMemoryLockoutStore::record_failure` answers `LockedUntil(t(0) +
    /// total_window)` on every call under a zero policy, but its `status`
    /// answers `Clear` — the first call's `attempts += 1` (0 -> 1) is what
    /// arms `locked_until`, and the second call's reset arm
    /// (`elapsed > total_window`) zeroes `attempts`, so it is never armed
    /// again. Pinned here so the divergence is a recorded fact rather than a
    /// surprise: a pipeline that checks `status` on the reserve path and
    /// `reserve`'s own answer on the verify path would let a zero policy
    /// through on the first call. The block is what an operator configured, so
    /// this store reports it.
    #[tokio::test]
    #[ignore]
    async fn db_lockout_zero_policy_status_agrees_with_record_failure() {
        let _guard = pg_guard().await;
        let db = lockouts().await;
        let key = unique_key();
        let policy = LockoutPolicy::new(0, 300, 900);
        let until = LockStatus::LockedUntil(t(0) + Duration::seconds(1200));
        assert_eq!(
            db.record_failure(&key, &policy, t(0)).await.expect("count"),
            until
        );
        assert_eq!(
            db.status(&key, t(0)).await.expect("status"),
            until,
            "the block record_failure reported is the block status reports"
        );
        assert_eq!(
            db.record_failure(&key, &policy, t(1)).await.expect("count"),
            until,
            "and every later call is refused too"
        );
        assert_eq!(db.status(&key, t(1)).await.expect("status"), until);
        // It ends like any other block.
        assert_eq!(
            db.status(&key, t(1200)).await.expect("status"),
            LockStatus::Clear
        );
        forget_lockout(&db, &key).await;
    }

    /// The reserve arm — `reserve` keeps its default implementation, which is
    /// `record_failure`, and that is safe here precisely because the statement
    /// is atomic. Pinned so a later override that reintroduced a read-then-
    /// write would have to change this test's answer too.
    #[tokio::test]
    #[ignore]
    async fn db_lockout_reserve_hands_out_the_last_slot_then_refuses() {
        let _guard = pg_guard().await;
        let db = lockouts().await;
        let key = unique_key();
        let policy = LockoutPolicy::new(2, 300, 900);
        assert_eq!(
            db.reserve(&key, &policy, t(0)).await.expect("reserve"),
            LockStatus::Clear
        );
        assert_eq!(
            db.reserve(&key, &policy, t(1)).await.expect("reserve"),
            LockStatus::Clear,
            "the attempt that reaches the limit gets its slot"
        );
        let until = t(0) + Duration::seconds(1200);
        assert_eq!(
            db.status(&key, t(1)).await.expect("status"),
            LockStatus::LockedUntil(until)
        );
        assert_eq!(
            db.reserve(&key, &policy, t(2)).await.expect("reserve"),
            LockStatus::LockedUntil(until),
            "the next attempt is refused and counted nowhere"
        );
        assert_eq!(
            db.bucket(&key)
                .await
                .expect("bucket")
                .expect("row")
                .attempts,
            2,
            "a refused attempt does not count"
        );
        forget_lockout(&db, &key).await;
    }

    /// **(2) Two independent stores over one database are two replicas:**
    /// attempts interleaved between them reach the limit together, and the
    /// call after the limit is refused wherever it lands.
    #[tokio::test]
    #[ignore]
    async fn db_lockout_two_replicas_count_the_same_budget() {
        let _guard = pg_guard().await;
        let replica_a = lockouts().await;
        let replica_b = lockouts().await;
        let key = unique_key();
        let policy = LockoutPolicy::new(5, 300, 900);
        let until = t(0) + Duration::seconds(1200);

        for round in 0..5 {
            let now = t(round);
            let (first, second) = if round % 2 == 0 {
                (&replica_a, &replica_b)
            } else {
                (&replica_b, &replica_a)
            };
            // The interleaving matters: each replica sees a count the other
            // wrote.
            assert_eq!(
                first.record_failure(&key, &policy, now).await.expect("a"),
                LockStatus::Clear,
                "attempt {} on the first replica of the round",
                round + 1
            );
            // The 5th attempt opens the block as it lands (it is the attempt
            // that reaches the limit), so it is checked differently: the block
            // is already visible, from either replica.
            let expected = if round == 4 {
                LockStatus::LockedUntil(until)
            } else {
                LockStatus::Clear
            };
            assert_eq!(
                second.status(&key, now).await.expect("status"),
                expected,
                "replica B's view after attempt {}",
                round + 1
            );
        }

        // The 6th attempt, on the other replica than the 5th, is refused.
        assert_eq!(
            replica_b
                .record_failure(&key, &policy, t(5))
                .await
                .expect("b"),
            LockStatus::LockedUntil(until),
            "the replica that did not count the last attempt must refuse too"
        );
        assert_eq!(
            replica_a.status(&key, t(5)).await.expect("status"),
            LockStatus::LockedUntil(until)
        );
        let bucket = replica_a.bucket(&key).await.expect("bucket").expect("row");
        assert_eq!(
            bucket.attempts, 5,
            "exactly the budget is counted, across both replicas"
        );
        forget_lockout(&replica_a, &key).await;
    }

    /// **(3) Concurrency:** `M` simultaneous `record_failure` calls on one key
    /// under one connection pool. Exactly `limit` of them take a slot — a
    /// read-then-write backend hands out more (each caller reads a count
    /// before the others' writes land), which is the hole
    /// [`LockoutStore`] contract item 5 names.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn db_lockout_concurrent_failures_count_exactly_the_limit() {
        let _guard = pg_guard().await;
        let store = Arc::new(lockouts().await);
        let key = unique_key();
        let policy = LockoutPolicy::new(5, 300, 900);
        const M: usize = 32;

        let mut handles = Vec::new();
        for _ in 0..M {
            let store = Arc::clone(&store);
            let key = key.clone();
            handles.push(tokio::spawn(async move {
                store.reserve(&key, &policy, t(0)).await
            }));
        }
        let mut slots = 0usize;
        let mut refused = 0usize;
        for handle in handles {
            match handle.await.expect("task").expect("reserve") {
                LockStatus::Clear => slots += 1,
                LockStatus::LockedUntil(_) => refused += 1,
            }
        }
        assert_eq!(slots, 5, "exactly the budget gets a slot");
        assert_eq!(
            refused,
            M - 5,
            "every other attempt is refused by the same statement"
        );
        assert_eq!(
            store
                .bucket(&key)
                .await
                .expect("bucket")
                .expect("row")
                .attempts,
            5,
            "the stored count is exactly the budget, not the number of callers"
        );
        forget_lockout(&store, &key).await;
    }

    /// **(4) `ensure_schema` is idempotent and safe from many replicas at
    /// once** — the deployment it exists for is several replicas booting
    /// together, where `CREATE TABLE IF NOT EXISTS` alone can fail the loser
    /// with a `pg_type` unique violation.
    #[tokio::test]
    #[ignore]
    async fn db_lockout_ensure_schema_is_idempotent_and_concurrent_safe() {
        let _guard = pg_guard().await;
        // Once sequentially (the second call must be a no-op), then eight at
        // once on fresh connections.
        let store = lockouts().await;
        store.ensure_schema().await.expect("second ensure_schema");
        let password_store = password_states().await;
        password_store
            .ensure_schema()
            .await
            .expect("second password ensure_schema");

        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(tokio::spawn(async move {
                let lockouts = DbLockoutStore::new(connect().await);
                lockouts.ensure_schema().await?;
                let states = DbPasswordStateStore::new(connect().await);
                states.ensure_schema().await
            }));
        }
        for handle in handles {
            handle
                .await
                .expect("task")
                .expect("concurrent ensure_schema must not fail");
        }
    }

    /// **(5) The password state: a miss is `Ok(None)`, a write round-trips, a
    /// second write replaces, and another instance sees it.**
    ///
    /// The `Ok(None)` leg is the one the pipeline's adoption rule rests on:
    /// reporting a missing row as an `Err` would refuse every account that
    /// predates the tracking.
    #[tokio::test]
    #[ignore]
    async fn db_password_state_miss_is_none_and_writes_round_trip_across_instances() {
        let _guard = pg_guard().await;
        let writer = password_states().await;
        let reader = DbPasswordStateStore::new(connect().await);
        let account = unique_account();

        assert_eq!(
            writer.get(&account).await.expect("get"),
            None,
            "no record is Ok(None), never an error"
        );

        let minted = PasswordState::initial(t(0));
        writer.put(&account, minted).await.expect("put");
        assert_eq!(
            reader
                .get(&account)
                .await
                .expect("get from another instance"),
            Some(minted),
            "the state is visible to a second instance (a second replica)"
        );
        assert!(reader
            .get(&account)
            .await
            .expect("get")
            .expect("row")
            .is_initial());

        let chosen = PasswordState::rotated(t(1000));
        writer.put(&account, chosen).await.expect("overwrite");
        let read_back = reader.get(&account).await.expect("get").expect("row");
        assert_eq!(read_back, chosen, "the second put replaces the first");
        assert!(!read_back.is_initial());
        assert_eq!(
            read_back.changed_at(),
            t(1000),
            "changed_at round-trips at the seconds the tests use"
        );
    }

    /// **(6) `prune` deletes only buckets whose whole span elapsed, and never
    /// a live block.** On its own rows only: the cutoff is the caller's, and
    /// a sibling suite's rows are not this case's to judge.
    #[tokio::test]
    #[ignore]
    async fn db_lockout_prune_removes_only_elapsed_buckets() {
        let _guard = pg_guard().await;
        let store = lockouts().await;
        let policy = LockoutPolicy::new(5, 300, 900);

        // (a) A bucket whose whole span elapsed and which never blocked:
        //     written at t(0), pruned with a cutoff of t(1).
        let stale = unique_key();
        store
            .record_failure(&stale, &policy, t(0))
            .await
            .expect("seed");
        // (b) A live block: written at t(0) with max 1, so `locked_until` is
        //     t(1200); the cutoff t(1) is long past its window start, and the
        //     row must survive because the block is still ahead.
        let blocked = unique_key();
        store
            .record_failure(&blocked, &LockoutPolicy::new(1, 300, 900), t(0))
            .await
            .expect("seed");
        assert_eq!(
            store.status(&blocked, t(1)).await.expect("status"),
            LockStatus::LockedUntil(t(1200)),
            "the block is live before the prune"
        );

        let removed = store.prune(t(1)).await.expect("prune");
        assert!(
            removed >= 1,
            "the elapsed bucket is deleted (the count includes other suites' rows, \
             which is why this is `>=` and the row checks below are exact)"
        );
        assert_eq!(
            store.bucket(&stale).await.expect("bucket"),
            None,
            "a bucket whose whole span is behind the cutoff is gone"
        );
        assert_eq!(
            store.status(&blocked, t(1)).await.expect("status"),
            LockStatus::LockedUntil(t(1200)),
            "prune must not end a live block"
        );

        // (c) Once the block itself is behind the cutoff it is swept as well.
        store.prune(t(1201)).await.expect("prune");
        assert_eq!(
            store.bucket(&blocked).await.expect("bucket"),
            None,
            "an elapsed block is swept once its end is behind the cutoff"
        );
    }

    /// `clear` forgets the bucket, block included; the next attempt opens a
    /// window at that instant, which is what "the identity was proven, start
    /// over" means in a table.
    #[tokio::test]
    #[ignore]
    async fn db_lockout_clear_forgets_the_bucket() {
        let _guard = pg_guard().await;
        let store = lockouts().await;
        let key = unique_key();
        let policy = LockoutPolicy::new(1, 300, 900);
        store
            .record_failure(&key, &policy, t(0))
            .await
            .expect("seed");
        assert_eq!(
            store.status(&key, t(1)).await.expect("status"),
            LockStatus::LockedUntil(t(1200))
        );
        store.clear(&key).await.expect("clear");
        assert_eq!(
            store.status(&key, t(1)).await.expect("status"),
            LockStatus::Clear
        );
        assert_eq!(store.bucket(&key).await.expect("bucket"), None);
        assert_eq!(
            store
                .record_failure(&key, &policy, t(2))
                .await
                .expect("count"),
            LockStatus::Clear
        );
        assert_eq!(
            store.status(&key, t(3)).await.expect("status"),
            LockStatus::LockedUntil(t(1202)),
            "the window reopened at the clear's instant"
        );
        forget_lockout(&store, &key).await;
    }
}
