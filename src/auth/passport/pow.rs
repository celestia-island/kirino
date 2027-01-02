//! Hashcash-style proof-of-work challenge facility.
//!
//! `GET /health`-style endpoints hand the client `{ seed, bits }`; the
//! client searches for a `counter` such that
//! `SHA-256(UTF-8(seed) || UTF-8(decimal counter))` has at least `bits`
//! leading zero bits, then submits `{ seed, counter }` back. The seed is
//! single-use (consumed on the first verification attempt, success or
//! failure) and short-lived, so a solved proof cannot be replayed.
//!
//! Wire contract (must match the client solver, e.g. plana-ui's
//! `solvePow`): seed is the lowercase hex digest string; counter is the
//! decimal string; both are concatenated as UTF-8 without separators.
//!
//! Default difficulty is 12 bits (~4k expected hashes, ~30-110 ms in
//! typical client solvers) — enough to blunt blind scripting without
//! affecting real users. Clamp to [4, 32].

use rand::RngExt;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::RwLock;

use sha2::{Digest, Sha256};
use thiserror::Error;

/// Default proof-of-work difficulty (leading zero bits). 12 ≈ ~4k expected
/// hashes — a snappy default that still blunts blind scripting.
pub const DEFAULT_POW_BITS: u8 = 12;

/// How long an issued seed remains solvable.
const SEED_TTL_SECS: u64 = 120;

/// Maximum seeds retained (safety valve against flooding).
const SEED_STORE_CAP: usize = 10_000;

/// Minimum and maximum accepted PoW difficulty (leading zero bits).
const MIN_POW_BITS: u8 = 4;
const MAX_POW_BITS: u8 = 32;

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PowError {
    #[error("challenge seed invalid or already used")]
    InvalidSeed,
    #[error("challenge expired")]
    Expired,
    #[error("insufficient proof of work")]
    InsufficientWork,
    #[error("difficulty out of range [4, 32]")]
    InvalidBits,
}

/// A freshly issued challenge handed to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowChallengeIssued {
    pub seed: String,
    pub bits: u8,
}

struct SeedEntry {
    issued_at: Instant,
}

/// Evict expired entries first, then oldest live entries if still at capacity,
/// so inserting one new seed leaves `store.len() < cap` (preserving the hard
/// ceiling `cap` instead of allowing `cap + 1`).
fn evict_for_cap(store: &mut HashMap<String, SeedEntry>, cap: usize, now: Instant, ttl: Duration) {
    if cap == 0 || store.len() < cap {
        return;
    }
    store.retain(|_, e| now.saturating_duration_since(e.issued_at) <= ttl);
    if store.len() < cap {
        return;
    }
    let mut entries: Vec<(String, Instant)> = store
        .iter()
        .map(|(k, e)| (k.clone(), e.issued_at))
        .collect();
    entries.sort_by_key(|(_, t)| *t);
    let drop_n = entries.len().saturating_sub(cap.saturating_sub(1));
    for (key, _) in entries.into_iter().take(drop_n) {
        store.remove(&key);
    }
}

/// Thread-safe, single-use hashcash challenge store.
pub struct PowChallenge {
    seeds: Arc<RwLock<HashMap<String, SeedEntry>>>,
    ttl: Duration,
    cap: usize,
}

impl Default for PowChallenge {
    fn default() -> Self {
        Self::new()
    }
}

impl PowChallenge {
    /// Create a store with the default TTL (120s) and capacity (10k).
    #[must_use]
    pub fn new() -> Self {
        Self {
            seeds: Arc::new(RwLock::new(HashMap::new())),
            ttl: Duration::from_secs(SEED_TTL_SECS),
            cap: SEED_STORE_CAP,
        }
    }

    /// Create a store with custom TTL / capacity (tests, tuned deployments).
    #[must_use]
    pub fn with_limits(ttl: Duration, cap: usize) -> Self {
        Self {
            seeds: Arc::new(RwLock::new(HashMap::new())),
            ttl,
            cap,
        }
    }

    /// Issue a fresh challenge seed for the given difficulty.
    pub async fn issue(&self, bits: u8) -> Result<PowChallengeIssued, PowError> {
        if !(MIN_POW_BITS..=MAX_POW_BITS).contains(&bits) {
            return Err(PowError::InvalidBits);
        }
        let now = Instant::now();
        let seed = {
            let mut rng = rand::rng();
            let raw: [u8; 32] = rng.random();
            hex::encode(Sha256::digest(raw))
        };
        let mut store = self.seeds.write().await;
        evict_for_cap(&mut store, self.cap, now, self.ttl);
        if self.cap > 0 {
            store.insert(seed.clone(), SeedEntry { issued_at: now });
        }
        Ok(PowChallengeIssued { seed, bits })
    }

    /// Verify a submitted solution. The seed is consumed on the first
    /// attempt (success or failure), so a proof cannot be replayed.
    pub async fn verify(&self, seed: &str, counter: u64, bits: u8) -> Result<(), PowError> {
        let entry = self
            .seeds
            .write()
            .await
            .remove(seed)
            .ok_or(PowError::InvalidSeed)?;

        if entry.issued_at.elapsed() > self.ttl {
            return Err(PowError::Expired);
        }

        let mut hasher = Sha256::new();
        hasher.update(seed.as_bytes());
        hasher.update(counter.to_string().as_bytes());
        let hash = hasher.finalize();

        if leading_zero_bits(&hash) < u32::from(bits) {
            return Err(PowError::InsufficientWork);
        }
        Ok(())
    }

    /// Number of live seeds (tests / metrics).
    pub async fn len(&self) -> usize {
        self.seeds.read().await.len()
    }

    /// Whether the store is empty (tests / metrics).
    pub async fn is_empty(&self) -> bool {
        self.seeds.read().await.is_empty()
    }
}

/// Number of leading zero bits of a SHA-256 digest.
pub fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut count = 0u32;
    for &byte in hash {
        if byte == 0 {
            count += 8;
        } else {
            count += byte.leading_zeros();
            break;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn issue_and_verify_roundtrip() {
        let challenge = PowChallenge::new();
        let issued = challenge.issue(DEFAULT_POW_BITS).await.unwrap();
        assert_eq!(issued.bits, DEFAULT_POW_BITS);
        assert!(!issued.seed.is_empty());

        // Find a valid counter for the issued seed.
        let mut counter: u64 = 0;
        let mut solution: Option<u64> = None;
        while counter < 100_000 {
            let mut hasher = Sha256::new();
            hasher.update(issued.seed.as_bytes());
            hasher.update(counter.to_string().as_bytes());
            let hash = hasher.finalize();
            if leading_zero_bits(&hash) >= u32::from(issued.bits) {
                solution = Some(counter);
                break;
            }
            counter += 1;
        }
        let counter = solution.expect("a valid counter within 100k attempts");
        assert!(challenge
            .verify(&issued.seed, counter, issued.bits)
            .await
            .is_ok());

        // Single-use: the same seed must fail on replay.
        assert_eq!(
            challenge.verify(&issued.seed, counter, issued.bits).await,
            Err(PowError::InvalidSeed)
        );
    }

    #[tokio::test]
    async fn insufficient_work_is_rejected_and_consumed() {
        let challenge = PowChallenge::new();
        let issued = challenge.issue(DEFAULT_POW_BITS).await.unwrap();
        let err = challenge
            .verify(&issued.seed, 0, issued.bits)
            .await
            .unwrap_err();
        assert_eq!(err, PowError::InsufficientWork);
        // Consumed even on failure.
        assert_eq!(
            challenge.verify(&issued.seed, 0, issued.bits).await,
            Err(PowError::InvalidSeed)
        );
    }

    #[tokio::test]
    async fn expired_seed_is_rejected() {
        let challenge = PowChallenge::with_limits(Duration::from_millis(1), 100);
        let issued = challenge.issue(8).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(
            challenge.verify(&issued.seed, 0, 8).await,
            Err(PowError::Expired)
        );
    }

    #[tokio::test]
    async fn bits_out_of_range_is_rejected() {
        let challenge = PowChallenge::new();
        assert_eq!(challenge.issue(0).await, Err(PowError::InvalidBits));
        assert_eq!(challenge.issue(2).await, Err(PowError::InvalidBits));
        assert_eq!(challenge.issue(3).await, Err(PowError::InvalidBits));
        assert_eq!(challenge.issue(33).await, Err(PowError::InvalidBits));
        assert_eq!(challenge.issue(40).await, Err(PowError::InvalidBits));
        assert!(challenge.issue(MIN_POW_BITS).await.is_ok());
        assert!(challenge.issue(MAX_POW_BITS).await.is_ok());
    }

    /// MUT:pow-cap-evicts-oldest — issuing past `cap` evicts the oldest seed
    /// and preserves `len() <= cap` (never overflowing to `cap + 1`).
    #[tokio::test]
    async fn cap_evicts_oldest_seed_and_never_exceeds_cap() {
        let challenge = PowChallenge::with_limits(Duration::from_secs(60), 2);
        let first = challenge.issue(4).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
        let second = challenge.issue(4).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
        let third = challenge.issue(4).await.unwrap();

        assert_eq!(
            challenge.len().await,
            2,
            "store must not grow past configured cap"
        );
        assert_eq!(
            challenge.verify(&first.seed, 0, 4).await,
            Err(PowError::InvalidSeed),
            "oldest seed must have been evicted"
        );
        let c2 = solve_pow(&second.seed, 4);
        let c3 = solve_pow(&third.seed, 4);
        assert_eq!(challenge.verify(&second.seed, c2, 4).await, Ok(()));
        assert_eq!(challenge.verify(&third.seed, c3, 4).await, Ok(()));
        assert!(challenge.is_empty().await);
    }

    /// MUT:pow-issue-prunes-expired-before-evicting — expired seeds are pruned
    /// before evicting live seeds at capacity.
    #[tokio::test]
    async fn issue_prunes_expired_entries_before_evicting_live_ones() {
        let challenge = PowChallenge::with_limits(Duration::from_millis(20), 2);
        let expired = challenge.issue(4).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let live = challenge.issue(4).await.unwrap();
        let third = challenge.issue(4).await.unwrap();

        assert_eq!(challenge.len().await, 2);
        assert_eq!(
            challenge.verify(&expired.seed, 0, 4).await,
            Err(PowError::InvalidSeed),
            "expired seed must be pruned"
        );
        // Live seed survives because expired entry freed a slot.
        let c_live = solve_pow(&live.seed, 4);
        let c_third = solve_pow(&third.seed, 4);
        assert_eq!(
            challenge.verify(&live.seed, c_live, 4).await,
            Ok(()),
            "live seed must not be evicted when an expired entry could be pruned"
        );
        assert_eq!(
            challenge.verify(&third.seed, c_third, 4).await,
            Ok(()),
            "newly issued seed must remain live"
        );
    }

    fn solve_pow(seed: &str, bits: u8) -> u64 {
        for counter in 0..100_000u64 {
            let mut hasher = Sha256::new();
            hasher.update(seed.as_bytes());
            hasher.update(counter.to_string().as_bytes());
            if leading_zero_bits(&hasher.finalize()) >= u32::from(bits) {
                return counter;
            }
        }
        panic!("expected PoW solution within 100k attempts");
    }

    #[tokio::test]
    async fn leading_zero_bits_counts_correctly() {
        assert_eq!(leading_zero_bits(&[]), 0);
        assert_eq!(leading_zero_bits(&[0x00, 0x00, 0x00]), 24);
        let mut h = [0u8; 32];
        assert_eq!(leading_zero_bits(&h), 256);
        h[0] = 0x80;
        assert_eq!(leading_zero_bits(&h), 0);
        h[0] = 0x01;
        assert_eq!(leading_zero_bits(&h), 7);
        h[0] = 0x00;
        h[1] = 0x00;
        h[2] = 0x10;
        assert_eq!(leading_zero_bits(&h), 16 + 3);
    }
}
