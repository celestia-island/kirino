# Durable Login State (PostgreSQL)

The login pipeline's lockout counter and password-state record default to
in-memory stores. That is enough for one process: a lockout is counted, a
bootstrap password is forced to change. It is not enough for a deployment, for
two reasons the in-memory implementations document themselves:

- **N replicas allow N times the attempt budget.** Each process counts its own
  failures, so "five wrong passwords lock the account" is really "five per
  replica".
- **A restart clears everything.** Lockouts disappear, and every account reads
  back as having no recorded password state — the "predates the tracking" case
  — so whatever adoption rule the deployment applies to that case is applied
  again. With the lenient (default) rule, that is a fail-open bypass of the
  first-login rotation rule on every restart.

The `login-lockout-db` feature adds two PostgreSQL backends that close both:

| Port | Backend | Table |
| --- | --- | --- |
| `LockoutStore` | `DbLockoutStore` | `kirino_lockouts` |
| `PasswordStateStore` | `DbPasswordStateStore` | `kirino_password_states` |

## Enable it

```toml
[dependencies]
kirino = { version = "0.12", features = ["login-lockout-db"] }
```

`login-lockout-db` turns on `login-pipeline` and brings `lacrymira` /
`lacrymira-pg` (the data layer and its PostgreSQL executor). It is **not** part
of `store-db`: that feature is the single-use credential store, and a
deployment that needs one does not necessarily need the other.

## Create the tables first

`ensure_schema` is the only statement that issues DDL, and it belongs in your
initialization path — once, at boot:

```rust,no_run
use kirino::database::db_lockout::{DbLockoutStore, DbPasswordStateStore};

# async fn boot(conn: lacrymira_pg::PgExecutor) -> anyhow::Result<()> {
DbLockoutStore::new(conn.clone()).ensure_schema().await?;
DbPasswordStateStore::new(conn.clone()).ensure_schema().await?;
# Ok(())
# }
```

Both calls are idempotent and safe from several replicas booting at once (the
DDL runs under a transaction-scoped advisory lock). They are **not** on the
request path on purpose: a production application role usually holds
`SELECT, INSERT, UPDATE, DELETE` and nothing more, so `CREATE TABLE` would fail
with `permission denied for schema public` in the middle of a sign-in.

A deployment that would rather not grant DDL at all creates both tables from
its own migration instead; the stores take the schema as it is:

```sql
CREATE TABLE IF NOT EXISTS kirino_lockouts (
    lock_key     TEXT PRIMARY KEY,
    attempts     INT NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    locked_until TIMESTAMPTZ NULL,
    updated_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS kirino_password_states (
    account    TEXT PRIMARY KEY,
    changed_at TIMESTAMPTZ NOT NULL,
    is_initial BOOLEAN NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
```

## Wire them into the pipeline

Both implement the pipeline's traits directly, so they are passed in as they
are — no adapter:

```rust,no_run
use std::sync::Arc;

use kirino::{
    database::db_lockout::{DbLockoutStore, DbPasswordStateStore},
    service::login::pipeline::{LoginPipeline, LockoutPolicy},
};

# fn wire(conn: lacrymira_pg::PgExecutor, credentials: Arc<dyn kirino::service::login::pipeline::CredentialVerifier>) -> LoginPipeline {
let pipeline = LoginPipeline::builder(credentials)
    // 5 failures per 300 s, then a 900 s block — the historical default.
    .lockout(Arc::new(DbLockoutStore::new(conn.clone())), LockoutPolicy::new(5, 300, 900))
    .password_states(Arc::new(DbPasswordStateStore::new(conn.clone())))
    .build();
# pipeline
# }
```

A complete, runnable version is `examples/login_pipeline_pg.rs`:

```bash
docker run -d --name kirino-pg -e POSTGRES_HOST_AUTH_METHOD=trust \
  -e POSTGRES_USER=kirino -e POSTGRES_DB=kirino_test -p 127.0.0.1:55432:5432 \
  postgres:16-alpine
export DATABASE_URL=postgres://kirino@127.0.0.1:55432/kirino_test
cargo run --example login_pipeline_pg --features login-lockout-db
```

It drives five wrong passwords, shows the sixth refused even with the right
one, and shows a second pipeline over the same tables refusing the same
instant.

## How the lockout stays correct across replicas

`record_failure` is one transaction per call: it takes a transaction-scoped
advisory lock keyed by the lock key, reads that key's row with `FOR UPDATE`,
computes the fixed-window answer with the *same* arithmetic the in-memory store
uses, writes the row back, and commits — releasing the lock. A second replica
calling at the same moment waits on the advisory lock and then reads what the
first wrote, so no replica ever decides against a stale count. The advisory
lock is what covers a key with no row yet, which `FOR UPDATE` alone cannot.

A single `INSERT … ON CONFLICT … DO UPDATE RETURNING` is not used even though
one can be written: the decision and the write would not share a visible
snapshot, so two sessions entering the window together both conclude "one more
fits" and the second overwrites the first — a lost slot, which is exactly the
amplification this backend exists to prevent.

The rule itself is unchanged, including the boundary the login flow depends
on: the attempt that *reaches* the limit still gets its slot
(`LockStatus::Clear`), and the next one is refused with the instant the block
ends. `max_attempts == 0` refuses the very first attempt.

## Housekeeping

Nothing is pruned automatically — a table scan in front of every sign-in is not
a trade worth making. Run `prune` from an operator job on your own schedule,
passing a cutoff one `total_window` behind the current instant:

```rust,no_run
# async fn sweep(store: &kirino::database::db_lockout::DbLockoutStore) -> anyhow::Result<()> {
let window = chrono::Duration::seconds(300 + 900);
let removed = store.prune(chrono::Utc::now() - window).await?;
# let _ = removed;
# Ok(())
# }
```

A bucket is removed only when its window opened before the cutoff *and* its
block has ended, so a mistaken cutoff cannot end a live block. Rows are also
small (one per account that has recently failed), so a daily sweep is plenty.

`clear` deletes one key's bucket (an operator reset, or a host flow that has
proven the identity by another route). `DbPasswordStateStore` has
`forget_all` for the equivalent operator reset of the password-state table.
