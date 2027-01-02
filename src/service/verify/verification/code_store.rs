use anyhow::Result;
use rand::RngExt;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::RwLock;

use crate::utils::constant_time_eq;

/// Upper bound on simultaneously pending verification codes to bound memory
/// under unsolicited send floods (mirrors `PowChallenge` / `WebAuthnChallengeStore`).
const CODE_STORE_CAP: usize = 10_000;

struct PendingCode {
    code: String,
    expires_at: Instant,
    attempts: u32,
    max_attempts: u32,
}

pub(crate) struct VerificationCodeStore {
    codes: Arc<RwLock<HashMap<String, PendingCode>>>,
    cap: usize,
}

impl VerificationCodeStore {
    pub(crate) fn new() -> Self {
        Self::with_cap(CODE_STORE_CAP)
    }

    pub(crate) fn with_cap(cap: usize) -> Self {
        Self {
            codes: Arc::new(RwLock::new(HashMap::new())),
            cap,
        }
    }

    pub(crate) async fn store(&self, key: &str, code: &str, ttl: Duration) {
        self.store_with_attempts(key, code, ttl, 3).await;
    }

    pub(crate) async fn store_with_attempts(
        &self,
        key: &str,
        code: &str,
        ttl: Duration,
        max_attempts: u32,
    ) {
        let mut codes = self.codes.write().await;
        let now = Instant::now();
        codes.retain(|_, v| v.expires_at > now);
        let cap = self.cap;
        if cap > 0 && codes.len() >= cap && !codes.contains_key(key) {
            if let Some(oldest_key) = codes
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                codes.remove(&oldest_key);
            }
        }
        // checked_add avoids panicking on extreme caller-supplied TTLs.
        let expires_at = now.checked_add(ttl);
        let pending = match expires_at {
            Some(expires_at) => PendingCode {
                code: code.to_string(),
                expires_at,
                attempts: 0,
                max_attempts: max_attempts.max(1),
            },
            // Unrepresentable expiry: clamp to the furthest representable
            // duration (100 years) so the entry still works without panicking.
            None => PendingCode {
                code: code.to_string(),
                expires_at: now
                    .checked_add(Duration::from_secs(100 * 365 * 24 * 3600))
                    .unwrap_or(now),
                attempts: 0,
                max_attempts: max_attempts.max(1),
            },
        };
        if cap > 0 {
            codes.insert(key.to_string(), pending);
        }
    }

    pub(crate) async fn verify(&self, key: &str, code: &str) -> Result<bool> {
        let mut codes = self.codes.write().await;
        let Some(pending) = codes.get_mut(key) else {
            return Ok(false);
        };
        if Instant::now() >= pending.expires_at {
            codes.remove(key);
            return Ok(false);
        }
        // Saturating add prevents u32::MAX wrap-around back to 0.
        pending.attempts = pending.attempts.saturating_add(1);
        // Once the attempt budget is exhausted, invalidate the code so the
        // (max_attempts + 1)-th attempt cannot succeed even if it guesses right.
        if pending.attempts > pending.max_attempts {
            codes.remove(key);
            return Ok(false);
        }
        let result = constant_time_eq(pending.code.as_bytes(), code.as_bytes());
        if result {
            codes.remove(key);
        }
        Ok(result)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) async fn len(&self) -> usize {
        self.codes.read().await.len()
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) async fn is_expired_present(&self, key: &str) -> bool {
        self.codes.read().await.contains_key(key)
    }
}

pub(crate) fn generate_numeric_code(len: usize) -> String {
    let mut rng = rand::rng();
    (0..len)
        .map(|_| rng.random_range(b'0'..=b'9') as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MUT:code-store-max-attempts-lockout — after `max_attempts` wrong
    /// guesses the code is invalidated so a subsequent right guess fails.
    #[tokio::test]
    async fn max_attempts_locks_out_subsequent_correct_code() {
        let store = VerificationCodeStore::new();
        store
            .store_with_attempts("user@example.test", "123456", Duration::from_secs(60), 3)
            .await;

        // Three wrong attempts consume the budget.
        assert!(!store.verify("user@example.test", "000001").await.unwrap());
        assert!(!store.verify("user@example.test", "000002").await.unwrap());
        assert!(!store.verify("user@example.test", "000003").await.unwrap());

        // Fourth attempt with the REAL code must be rejected.
        assert!(
            !store.verify("user@example.test", "123456").await.unwrap(),
            "exhausted code must not accept a later correct guess"
        );
        assert_eq!(store.len().await, 0);
    }

    /// MUT:code-store-attempt-budget-exact — a correct guess on the final
    /// allowed attempt (attempt == max_attempts) still succeeds once.
    #[tokio::test]
    async fn correct_code_on_final_allowed_attempt_succeeds_once() {
        let store = VerificationCodeStore::new();
        store
            .store_with_attempts("user@example.test", "654321", Duration::from_secs(60), 3)
            .await;

        assert!(!store.verify("user@example.test", "111111").await.unwrap());
        assert!(!store.verify("user@example.test", "222222").await.unwrap());
        assert!(store.verify("user@example.test", "654321").await.unwrap());
        // Single-use: consumed after success.
        assert!(!store.verify("user@example.test", "654321").await.unwrap());
        assert_eq!(store.len().await, 0);
    }

    /// MUT:code-store-zero-max-attempts-clamped — max_attempts = 0 clamps to 1.
    #[tokio::test]
    async fn zero_max_attempts_clamps_to_one_attempt() {
        let store = VerificationCodeStore::new();
        store
            .store_with_attempts("k", "999999", Duration::from_secs(60), 0)
            .await;
        assert!(!store.verify("k", "000000").await.unwrap());
        assert!(!store.verify("k", "999999").await.unwrap());
    }

    /// MUT:code-store-max-attempts-no-overflow — u32::MAX attempts never wraps.
    #[tokio::test]
    async fn u32_max_attempts_does_not_wrap_around() {
        let store = VerificationCodeStore::new();
        store
            .store_with_attempts("k", "123456", Duration::from_secs(60), u32::MAX)
            .await;
        assert!(!store.verify("k", "000000").await.unwrap());
        assert!(store.verify("k", "123456").await.unwrap());
    }

    /// MUT:code-store-expired-evicted-on-verify — expired entry is removed on
    /// verify attempt rather than lingering until next store().
    #[tokio::test]
    async fn expired_entry_is_removed_on_verify() {
        let store = VerificationCodeStore::new();
        store.store("k", "123456", Duration::from_millis(1)).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(store.is_expired_present("k").await);
        assert!(!store.verify("k", "123456").await.unwrap());
        assert!(!store.is_expired_present("k").await);
        assert_eq!(store.len().await, 0);
    }

    /// MUT:code-store-ttl-overflow-no-panic — Duration::MAX must not panic.
    #[tokio::test]
    async fn store_handles_max_ttl_without_panic() {
        let store = VerificationCodeStore::new();
        store.store("k", "123456", Duration::MAX).await;
        assert!(store.verify("k", "123456").await.unwrap());
    }

    /// MUT:code-store-cap-evicts-soonest-expiring — flood of distinct keys
    /// stays bounded by cap and evicts soonest-expiring entry.
    #[tokio::test]
    async fn cap_bounds_pending_codes_and_evicts_soonest_expiring() {
        let store = VerificationCodeStore::with_cap(2);
        store.store("soon", "111111", Duration::from_secs(10)).await;
        store
            .store("long", "222222", Duration::from_secs(300))
            .await;
        store.store("mid", "333333", Duration::from_secs(120)).await;

        assert_eq!(store.len().await, 2);
        assert!(!store.verify("soon", "111111").await.unwrap());
        assert!(store.verify("long", "222222").await.unwrap());
        assert!(store.verify("mid", "333333").await.unwrap());
    }

    #[test]
    fn generate_numeric_code_handles_lengths_and_digits_only() {
        assert_eq!(generate_numeric_code(0), "");
        for len in [1, 6, 12] {
            let code = generate_numeric_code(len);
            assert_eq!(code.len(), len);
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
        }
    }
}
