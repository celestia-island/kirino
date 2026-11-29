//! Token-revocation table: the SPI and its process-local default.
//!
//! Lives OUTSIDE `basic` (which is gated on `auth-jwt`) because the trait
//! mentions no JWT type at all — it is a plain `(key, not_before)` table —
//! and `database::db_revocation` (feature `rbac-db-session`) consumes the
//! trait with `auth-jwt` off. `basic` re-exports both names, so the
//! historical `basic::RevocationBackend` paths keep working.

use std::collections::HashMap;

/// Audit kirino-R1-SESS-4: the revocation-table abstraction. The default
/// backend ([`MemoryRevocationBackend`]) is PROCESS-LOCAL — multi-replica
/// deployments must supply a shared backend (see
/// [`crate::database::db_revocation::DbRevocationStore`], feature
/// `rbac-db-session`) or revocations will not propagate across replicas.
#[async_trait::async_trait]
pub trait RevocationBackend: Send + Sync {
    /// Record `not_before` for `key` (user id, jti, or `session:<id>`).
    async fn revoke(&self, key: &str, not_before: i64);
    /// The recorded `not_before` for `key`, if any.
    async fn get_not_before(&self, key: &str) -> Option<i64>;
    /// Drop entries whose `not_before` predates `cutoff` (maintenance —
    /// entries older than the longest token lifetime can never match).
    async fn cleanup_before(&self, cutoff: i64);
}

/// The default process-local backend (audit kirino-R1-SESS-4): single-
/// replica semantics only, with the documented 50k-entry cap and 7-day
/// auto-cleanup.
#[derive(Default)]
pub struct MemoryRevocationBackend {
    map: tokio::sync::RwLock<HashMap<String, i64>>,
}

#[async_trait::async_trait]
impl RevocationBackend for MemoryRevocationBackend {
    async fn revoke(&self, key: &str, not_before: i64) {
        let mut map = self.map.write().await;
        map.insert(key.to_string(), not_before);
        if map.len() > REVOCATION_MAX_ENTRIES {
            let cutoff = not_before - REVOCATION_AUTO_CLEANUP_WINDOW_SECS;
            map.retain(|_, &mut nb| nb >= cutoff);
        }
    }

    async fn get_not_before(&self, key: &str) -> Option<i64> {
        self.map.read().await.get(key).copied()
    }

    async fn cleanup_before(&self, cutoff: i64) {
        self.map.write().await.retain(|_, &mut nb| nb >= cutoff);
    }
}

const REVOCATION_MAX_ENTRIES: usize = 50_000;
/// Shared with `basic`'s JwtManager, which prunes by the same window.
pub(crate) const REVOCATION_AUTO_CLEANUP_WINDOW_SECS: i64 = 86400 * 7;
