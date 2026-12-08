# Durable, Tamper-Evident Audit Records (PostgreSQL)

The audit trail defaults to an in-memory ring buffer. It is enough to see what a
process did a minute ago, and it is not evidence: it drops the oldest entries on
overflow, it is gone on restart, and it cannot answer "what did this subject do
three months ago". The `audit-db` feature adds a PostgreSQL-backed store that
does — durable, append-only, and sealed into a hash chain so that an edit or a
deletion is visible after the fact.

| Piece | Type | Table |
| --- | --- | --- |
| storage | `DbAuditStore` | `kirino_audit_log` |
| `AuditSink` adapter | `PersistentAuditSink` | the same |

## Why the in-memory sink is not enough

Two reasons, both of which the sink documents about itself:

- **It is bounded and lossy.** `InMemoryAuditSink` keeps the newest 10 000
  entries and drops the oldest without a trace. A busy service recycles that
  window in minutes; the record of an incident that started last week is already
  gone when the investigation starts.
- **It does not survive the process it records.** A restart, a deploy, a crash
  — and the evidence of what happened right before it is exactly what is lost.

Add the requirement an audit control actually states — records must be
*protected* and *not deleted or modified unexpectedly* for a defined retention
period — and an unsealed, per-process `VecDeque` cannot meet it however large it
is. What it does give you is a stated bound and no pretence: an unsealed record
says "never chained", not "verified".

## Enable it

```toml
[dependencies]
kirino = { version = "0.14", features = ["audit-db"] }
```

`audit-db` turns on `audit-chain` (the chain itself, pure logic over `sha2`) and
brings `lacrymira` / `lacrymira-pg`. It does **not** turn on `rbac-dynamic`, so
a deployment that records decisions through its own code does not pay for the
risk engine; a deployment that uses
`AuthorizationArbiter` adds `rbac-dynamic` as well.

## Create the table first

`ensure_schema` is the only statement that issues DDL, and it belongs in your
initialization path — once, at boot:

```rust,no_run
use kirino::database::db_audit::DbAuditStore;

# async fn boot(conn: lacrymira_pg::PgExecutor) -> anyhow::Result<()> {
DbAuditStore::new(conn).ensure_schema().await?;
# Ok(())
# }
```

It is idempotent and safe from several replicas booting at once (the DDL runs
under a transaction-scoped advisory lock). It is **not** on the request path on
purpose: a production application role usually holds `SELECT, INSERT` and
nothing more, so `CREATE TABLE` would fail with `permission denied for schema
public` in the middle of a decision.

A deployment that would rather not grant DDL at all creates the table from its
own migration instead:

```sql
CREATE TABLE IF NOT EXISTS kirino_audit_log (
    id             BIGSERIAL PRIMARY KEY,
    subject_id     TEXT NOT NULL,
    subject_type   TEXT NOT NULL,
    permission     TEXT NOT NULL,
    endpoint       TEXT NOT NULL,
    granted        BOOLEAN NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL,
    risk_score     DOUBLE PRECISION NULL,
    autonomy_level TEXT NULL,
    verdict        JSONB NULL,
    prev_hash      BYTEA NOT NULL,
    entry_hash     BYTEA NOT NULL
);
CREATE INDEX IF NOT EXISTS kirino_audit_log_created_at_idx
    ON kirino_audit_log (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS kirino_audit_log_subject_idx
    ON kirino_audit_log (subject_id, created_at DESC);
```

## Wire it in

```rust,no_run
use std::sync::Arc;

use kirino::{
    database::db_audit::{DbAuditStore, PersistentAuditSink},
    rbac::audit::{AuditFilter, AuditLogger, AuditSink},
};

# async fn wire(conn: lacrymira_pg::PgExecutor) -> anyhow::Result<()> {
let store = Arc::new(DbAuditStore::new(conn));
store.ensure_schema().await?;

let sink: Arc<dyn AuditSink> = Arc::new(PersistentAuditSink::new(store.clone()));
let logger = AuditLogger::new_shared(sink);
# Ok(())
# }
```

The logger is what `AuthorizationArbiter::with_audit` takes, so the same object
records the arbiter's verdicts and serves the operators' queries.

## The hash chain

Every record carries two SHA-256 digests:

```
entry_hash = SHA-256( prev_hash ‖ canonical(record) )
first record:  prev_hash = 00…00 (32 bytes)
```

`canonical(record)` is a tag + length + little-endian encoding of the decision's
content — subject, permission, endpoint, decision, time and the full verdict.
It is **not** JSON: JSON key order, float formatting and `-0.0` polarity are
serializer-dependent, so two implementations would disagree on the digest. The
exact byte layout is a table in the `rbac::audit::chain` module docs, and
`canonical_bytes` hands you the bytes so an external verifier can be checked
against them. The `id` is deliberately not covered: it is assigned by the
database, and a digest that included it could not survive a re-import.

An append takes a transaction-scoped advisory lock, reads the head, and inserts,
so concurrent appends serialise instead of both linking to the same predecessor.
Without that lock two writers fork the chain: every row is self-consistent, the
ids are still in order, and nothing downstream notices — which is why the lock
is there and why the concurrency test asserts both "fifty rows" and "no two rows
share a predecessor".

`AuditLogger::verify_chain` (or `DbAuditStore::verify_chain`) recomputes the
digests from the stored rows — it does not compare stored hashes with each
other — and reports either `Intact` or `Broken { at_id, reason }`. `reason`
distinguishes a modified record (`DigestMismatch`), a removed one
(`MissingLink`), a restarted chain (`UnexpectedGenesis`), a cleared seal
(`MissingSeal`) and a range that starts mid-chain (`UnanchoredRun`).

Two details of that recomputation are easy to get wrong:

- The verdict is stored as JSON because the digest covers it. `risk_score` and
  `autonomy_level` duplicate two of its fields so filters can select on them;
  they are **not** covered by the digest, so editing only them is not detected.
  An investigator reads `verdict`.
- `created_at` is truncated to the microsecond before hashing. `TIMESTAMPTZ`
  stores microseconds and `chrono` keeps nanoseconds; hashing the raw value
  would make almost every record unverifiable.

`UnanchoredRun` is a deliberate verdict, not a gap. From a filtered range alone
a `since`/`subject_id` filter and a deleted prefix look identical, so a run that
does not start at the genesis anchor is reported rather than called intact.
Verifying the whole table is what gives an unqualified `Intact`.

## What the chain does not prove

Read this before describing the feature as tamper-proof.

The chain detects after-the-fact edits, insertions and deletions **of individual
records** by anyone who does not also recompute the links. It cannot stop an
actor who holds the database's write credentials and rewrites a record *and*
recomputes every digest after it: with no key and no external anchor, a
recomputed chain is indistinguishable from an honest one. Deleting the newest
records is likewise invisible to a verifier that starts from what is left — the
`Intact` verdict reports `scope_end_is_head: false` in that case rather than
implying completeness.

Immutability is a deployment property. Three layers make it real:

1. **`REVOKE UPDATE, DELETE`** from the application's role, so the application
   cannot rewrite its own history even if it is compromised. The pruning path
   needs a separate role that holds `DELETE` on this one table and nothing else.
2. **Append-only storage for the archive.** Export on a schedule into a WORM
   object store or an append-only bucket: a rewrite of the live table is then
   contradicted by a copy the rewriter cannot reach.
3. **A verification schedule whose result goes somewhere an operator watches.**
   A break nobody reads is not detection.

## Retention, and why pruning breaks the chain

Retention is a value, not a task: `RetentionPolicy { keep_days }` computes a
cutoff, and `DbAuditStore::prune_with(policy)` applies it. Nothing schedules
itself — no timer, no background task, no call at boot. The operator's
scheduler decides when to export and when to prune, because only the deployment
knows what its export target is and whether the export succeeded.

`RetentionPolicy` has no `Default`. Cyber-security law in the PRC
(《中华人民共和国网络安全法》第二十一条) requires network logs to be kept for at least
six months, and the 等保 (MLPS) level-3 audit control adds that audit records
must be protected, backed up periodically, and not deleted or modified
unexpectedly. A 180-day window buried inside the library would be right for that
regulation and wrong for every other jurisdiction, and invisible at the call
site; `RetentionPolicy::mlps_level3()` names the floor so a deployment can state
it deliberately.

**Pruning leaves a visible hole, on purpose.** After
`prune_before(cutoff)`, the oldest surviving record still points at a
predecessor that no longer exists, and verification reports `Broken` at that
record — `MissingLink` when the survivor can be compared against its
predecessor, `UnanchoredRun` when the whole prefix up to the anchor is gone. The
store never rewrites a `prev_hash` to hide it, and never reports `Intact` for a
run that lost its beginning: a retention hole is a fact about the trail, and a
verifier that covered it up would be lying about deleted evidence.

So the order is always:

1. **export** the range about to be pruned (to the WORM archive);
2. **verify** the archive copy independently;
3. **prune**, recording the returned count;
4. **verify** the live table and record where the break is (`at_id`).

That last step is not a failure report — it is the record that an authorized
retention job cut the trail at a known point, which is exactly what an auditor
needs in order to distinguish an authorized cut from an attack.

## Recommended wiring

```text
# host-internal, not a sample of your scheduler:
#   03:10 daily  export  kirino_audit_log where created_at < now() - 180d  -> archive
#   03:20 daily  verify  the archive copy  (must be Intact)
#   03:30 daily  prune_with(RetentionPolicy::mlps_level3())
#   03:40 daily  verify_chain() on the live table, record at_id of the break
#   every 5 min  alerts on PersistentAuditSink::failures() > 0
```

The last line is the one that turns "best-effort" into detection: `append` on
the sink cannot fail the decision it records (the `AuditSink` contract), so a
store outage is counted rather than propagated, and the counter is how you find
out. **A deployment that needs a hard guarantee — the decision is not taken
unless it is recorded — must not use the adapter for that guarantee.** Call
`PersistentAuditStore::append_entry_with_id` from the enforcement point and act
on its error, or write a synchronous sink of your own.

## Running the database tests

```text
docker run -d --name kirino-pg -e POSTGRES_HOST_AUTH_METHOD=trust \
  -e POSTGRES_USER=kirino -e POSTGRES_DB=kirino_test -p 127.0.0.1:55432:5432 \
  postgres:16-alpine
export DATABASE_URL=postgres://kirino@127.0.0.1:55432/kirino_test
cargo test --lib --features audit-db -- --include-ignored db_audit
cargo run --example audit_chain_pg --features audit-db
```

The suite is `#[ignore]`d so an ordinary `cargo test` needs no database. It runs
single-threaded by convention: the chain is global to the table, so two test
processes on one database would interleave into each other's chains.
