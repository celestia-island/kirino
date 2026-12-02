//! Wiring the login pipeline to PostgreSQL: one lockout counter and one
//! password-state row that hold across replicas and restarts.
//!
//! Run against a throwaway database:
//!
//! ```text
//! docker run -d --name kirino-pg -e POSTGRES_HOST_AUTH_METHOD=trust \
//!   -e POSTGRES_USER=kirino -e POSTGRES_DB=kirino_test -p 127.0.0.1:55432:5432 \
//!   postgres:16-alpine
//! export DATABASE_URL=postgres://kirino@127.0.0.1:55432/kirino_test
//! cargo run --example login_pipeline_pg --features login-lockout-db
//! ```
//!
//! The rule this demonstrates is the one the two in-memory defaults cannot
//! keep: five wrong passwords lock the account on the **next** attempt, and
//! that count is the same whether the sixth attempt lands on this process or
//! on a second replica.
//!
//! **The two `ensure_schema` calls below are mandatory and belong in the
//! deployment's initialization path, not in a request handler.** They are the
//! only statements that issue DDL; a production application role usually holds
//! `SELECT, INSERT, UPDATE, DELETE` on the tables and nothing more, so running
//! them per request would fail with `permission denied for schema public` on
//! every sign-in. A deployment that would rather not grant DDL at all can
//! create both tables from its own migration, using the DDL documented on
//! `kirino::database::db_lockout::{LOCKOUTS_TABLE, PASSWORD_STATES_TABLE}`.

use std::sync::Arc;

use anyhow::Result;
use chrono::Duration;
use kirino::{
    auth::{mfa::Factor, store::memory::MemoryConsumableStore},
    database::db_lockout::{DbLockoutStore, DbPasswordStateStore},
    rbac::policy::PasswordState,
    service::login::pipeline::{
        CredentialVerdict, CredentialVerifier, FactorSource, JourneyRecord, LockKey, LockoutPolicy,
        LockoutStore, LoginOutcome, LoginPipeline, MfaRequirement, Presented,
    },
};

/// The host's user table. A real one verifies the password against a stored
/// hash and, on a change, writes the hash and the state in one transaction;
/// this example only needs the "the password is right" leg.
struct DemoUsers;

#[async_trait::async_trait]
impl CredentialVerifier for DemoUsers {
    async fn verify_password(&self, account: &str, secret: &str) -> Result<CredentialVerdict> {
        Ok(if account == "alice" && secret == "<a-correct-password>" {
            CredentialVerdict::Verified
        } else if account == "alice" {
            CredentialVerdict::WrongSecret
        } else {
            CredentialVerdict::UnknownAccount
        })
    }

    async fn set_password(
        &self,
        _account: &str,
        _password_hash: &str,
        _state: &PasswordState,
    ) -> Result<()> {
        Ok(())
    }
}

/// No second factors enrolled: every sign-in is password-only.
struct NoFactors;

#[async_trait::async_trait]
impl FactorSource for NoFactors {
    async fn enabled_factors(&self, _account: &str) -> Result<Vec<Factor>> {
        Ok(Vec::new())
    }

    async fn verify_factor(
        &self,
        _account: &str,
        _factor: &Presented,
        _proof: &str,
    ) -> Result<bool> {
        Ok(false)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://kirino@127.0.0.1:55432/kirino_test".to_string());
    let conn = lacrymira_pg::PgExecutor::connect(&url).await?;

    // 1. Deployment-time schema. Once, at boot — see the module docs.
    let lockouts = DbLockoutStore::new(conn.clone());
    lockouts.ensure_schema().await?;
    let password_states = DbPasswordStateStore::new(conn.clone());
    password_states.ensure_schema().await?;

    // 2. The pipeline, with the two PostgreSQL stores in place of the
    //    in-memory defaults. Both implement the pipeline's traits directly, so
    //    they go in as they are — no adapter.
    let policy = LockoutPolicy::new(5, 300, 900);
    let pipeline = LoginPipeline::builder(Arc::new(DemoUsers))
        // `DbLockoutStore` is `Clone` (it holds a pool handle), so the same
        // store can also stay here as the operator's handle below.
        .lockout(Arc::new(lockouts.clone()), policy)
        .password_states(Arc::new(password_states))
        // The MFA gate still takes a factor source and a pending store even
        // when the requirement is off; only `Off` skips asking the source
        // anything (see the pipeline docs for the two other requirements).
        .mfa(
            MfaRequirement::Off,
            Arc::new(NoFactors),
            Arc::new(MemoryConsumableStore::<JourneyRecord>::new()),
            Duration::minutes(5),
        )
        .build();

    // 3. Five wrong passwords: the policy is five per five minutes, so all
    //    five get their slot and the sixth is the one refused.
    for attempt in 1..=5 {
        let outcome = pipeline
            .password_login("alice", "<a-wrong-password>", None)
            .await;
        println!("attempt {attempt}: {outcome:?}");
        assert!(!matches!(outcome, Ok(LoginOutcome::Granted { .. })));
    }
    let refused = pipeline
        .password_login("alice", "<a-correct-password>", None)
        .await;
    println!("the sixth attempt, even with the right password: {refused:?}");

    // 4. A second pipeline over the same tables — a second replica — sees the
    //    same block. This is the property the in-memory store cannot give.
    let replica = LoginPipeline::builder(Arc::new(DemoUsers))
        .lockout(Arc::new(DbLockoutStore::new(conn.clone())), policy)
        .password_states(Arc::new(DbPasswordStateStore::new(conn.clone())))
        .build();
    println!(
        "the second replica sees: {:?}",
        replica
            .password_login("alice", "<a-correct-password>", None)
            .await
    );

    // 5. Once the identity is proven by whatever path the host trusts, forget
    //    the bucket. (An operator tool, or the host's own reset flow.)
    lockouts.clear(&LockKey::account("alice")).await?;

    Ok(())
}
