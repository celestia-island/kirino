//! The tamper-evidence seal an audit record can carry.
//!
//! [`AuditSeal`] is compiled **unconditionally**, because it is the type of a
//! field on [`AuditEntry`](super::AuditEntry) and `AuditEntry` exists in every
//! feature combination. Gating the type while the field is always present made
//! `cargo check --all-targets` fail under the default features, which is the
//! combination a host that has not opted into auditing compiles — a plain
//! `cargo check` would not build. Nothing here is expensive: two 32-byte arrays
//! and a `sha2` digest over bytes the caller already has.
//!
//! The *verifier* — [`verify_chain`](super::chain::verify_chain),
//! [`ChainStatus`](super::chain::ChainStatus) and the walk that produces them —
//! stays behind `audit-chain`, so a host that only records decisions and never
//! audits them does not compile it. It is also the only part large enough to be
//! worth gating.
//!
//! Read [`super::chain`] for the canonical byte form the digest covers and for
//! **the boundary of what the chain proves**.

use sha2::Digest as _;

use super::AuditEntry;

/// The digest length the chain uses, in bytes (SHA-256).
pub const CHAIN_HASH_LEN: usize = 32;

/// The `prev_hash` of the first entry in a chain: 32 zero bytes.
///
/// A fixed constant rather than `NULL` so every chained record has the same
/// shape, and so a reader can tell "the start of the log" from "the column was
/// never filled in".
pub const GENESIS_PREV_HASH: [u8; CHAIN_HASH_LEN] = [0u8; CHAIN_HASH_LEN];

/// The tamper-evidence seal one chained entry carries.
///
/// `prev_hash` is the predecessor's [`entry_hash`](Self::entry_hash);
/// `entry_hash` is `SHA-256(prev_hash ‖ canonical(entry))` (see the [chain
/// module](super::chain) for the canonical form). Both are raw 32-byte digests,
/// which is how the PostgreSQL store keeps them (`BYTEA NOT NULL`).
///
/// An entry with no seal (`AuditEntry::seal == None`) was never chained — it is
/// not "the first entry": the first entry carries `prev_hash ==
/// GENESIS_PREV_HASH` and a real `entry_hash`. Unsealed records are excluded from
/// verification.
///
/// The two digests are `serde(default)`ed **field-wise**: `serde` answers
/// `[u8; 32]` only for the first 32-array in a struct, and a seal that lost its
/// `entry_hash` on a round trip through a host's JSON export would read back as
/// 32 zero bytes — indistinguishable from "never written" and silently weaker
/// than what was stored. Defaulting each field to the genesis digest keeps the
/// decode total, and such a seal fails verification as a digest mismatch rather
/// than passing as a zero-valued one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct AuditSeal {
    /// The predecessor's `entry_hash`, or [`GENESIS_PREV_HASH`] for the first
    /// chained entry.
    #[serde(default = "genesis_bytes")]
    pub prev_hash: [u8; CHAIN_HASH_LEN],
    /// `SHA-256(prev_hash ‖ canonical(entry))`.
    #[serde(default = "genesis_bytes")]
    pub entry_hash: [u8; CHAIN_HASH_LEN],
}

const fn genesis_bytes() -> [u8; CHAIN_HASH_LEN] {
    GENESIS_PREV_HASH
}

impl AuditSeal {
    /// The seal of the first entry in a chain: `prev_hash` is the genesis
    /// digest, `entry_hash` is computed from `entry`'s content.
    #[must_use]
    pub fn genesis(entry: &AuditEntry) -> Self {
        Self::following(&GENESIS_PREV_HASH, entry)
    }

    /// The seal of an entry that follows `prev_hash`.
    #[must_use]
    pub fn following(prev_hash: &[u8; CHAIN_HASH_LEN], entry: &AuditEntry) -> Self {
        Self {
            prev_hash: *prev_hash,
            entry_hash: chain_hash(prev_hash, entry),
        }
    }

    /// Whether this claims to be the first entry of a chain (`prev_hash` is the
    /// genesis digest).
    ///
    /// Not a proof: a later record written with a genesis `prev_hash` is exactly
    /// one of the forgeries the verifier reports as an unexpected genesis.
    #[must_use]
    pub fn is_genesis(&self) -> bool {
        self.prev_hash == GENESIS_PREV_HASH
    }

    /// Whether this record's current content still hashes to `entry_hash`.
    ///
    /// Checks this record in isolation. `false` means the content no longer
    /// matches the digest stored with it; `true` says nothing about any other
    /// record.
    #[must_use]
    pub fn content_matches(&self, entry: &AuditEntry) -> bool {
        chain_hash(&self.prev_hash, entry) == self.entry_hash
    }
}

/// `SHA-256(prev_hash ‖ canonical(entry))` — the one digest function of the
/// chain.
///
/// [`AuditSeal::following`] and [`AuditSeal::content_matches`] both go through
/// it, so the writer and the verifier cannot drift.
///
/// # Why `prev_hash` is hashed in, not concatenated after
///
/// The digest must cover the *position* of the record as well as its content, or
/// deleting a record would leave a chain that still recomputes: every surviving
/// record would match its own digest, and only an explicit back-pointer
/// comparison could tell. Folding the predecessor's digest into this one makes
/// the position part of the value that is sealed, so a hole cannot be closed by
/// rewriting a single field.
///
/// The canonical bytes are appended **after** `prev_hash`, each in its own
/// `hasher.update` call. That is unambiguous because `prev_hash` is a fixed 32
/// bytes: the parser always knows where the content starts, so no length prefix
/// is needed between the two.
#[must_use]
pub fn chain_hash(prev_hash: &[u8; CHAIN_HASH_LEN], entry: &AuditEntry) -> [u8; CHAIN_HASH_LEN] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(prev_hash);
    hasher.update(canonical_bytes(entry));
    hasher.finalize().into()
}

/// `value` cut to the microsecond, the precision `TIMESTAMPTZ` stores.
///
/// The smallest unit a SQL column can undercut the canonical form by, and the
/// only reason a seal would not be reproducible from a stored row — see the
/// chain module's note on truncation. Rounding is *downwards* (truncation), so
/// the operation is idempotent and a value that already fits is returned
/// unchanged.
#[must_use]
pub fn truncate_to_stored_precision(
    value: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    let sub_micros = value.timestamp_subsec_nanos() % 1_000;
    if sub_micros == 0 {
        return value;
    }
    value - chrono::Duration::nanoseconds(i64::from(sub_micros))
}

// ── canonical encoding ──

const TAG_SUBJECT_ID: u8 = 0x01;
const TAG_SUBJECT_TYPE: u8 = 0x02;
const TAG_PERMISSION: u8 = 0x03;
const TAG_ENDPOINT: u8 = 0x04;
const TAG_GRANTED: u8 = 0x05;
const TAG_CREATED_AT: u8 = 0x06;
const TAG_VERDICT: u8 = 0x07;
const TAG_AUTONOMY_LEVEL: u8 = 0x11;
const TAG_RISK_SCORE: u8 = 0x12;
const TAG_DELEGATOR_WEIGHT: u8 = 0x13;
const TAG_TRUST_PENALTY: u8 = 0x14;
const TAG_SENSITIVITY: u8 = 0x15;
const TAG_DOMAIN_MISMATCH: u8 = 0x16;
const TAG_ANOMALY: u8 = 0x17;
const TAG_EVIDENCE: u8 = 0x18;
const TAG_MITIGATION: u8 = 0x19;
const FLAG_ABSENT: u8 = 0x00;
const FLAG_PRESENT: u8 = 0x01;

fn push_tagged_str(out: &mut Vec<u8>, tag: u8, value: &str) {
    out.push(tag);
    push_len_str(out, value);
}

fn push_len_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn push_tagged_f64(out: &mut Vec<u8>, tag: u8, value: f64) {
    out.push(tag);
    out.extend_from_slice(&value.to_bits().to_le_bytes());
}

/// The canonical byte string the digest is computed over.
///
/// Exposed so an operator, a test or an external verifier can reproduce the
/// digest without re-reading the encoder: the layout is the table in the
/// [`super::chain`] module documentation (`#the-canonical-form`). `id` and
/// `seal` are excluded, deliberately (same section).
#[must_use]
pub fn canonical_bytes(entry: &AuditEntry) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    push_tagged_str(&mut out, TAG_SUBJECT_ID, &entry.subject_id);
    push_tagged_str(&mut out, TAG_SUBJECT_TYPE, &entry.subject_type);
    push_tagged_str(&mut out, TAG_PERMISSION, &entry.permission);
    push_tagged_str(&mut out, TAG_ENDPOINT, &entry.endpoint);
    out.push(TAG_GRANTED);
    out.push(u8::from(entry.granted));
    out.push(TAG_CREATED_AT);
    out.extend_from_slice(&entry.created_at.timestamp().to_le_bytes());
    out.extend_from_slice(&entry.created_at.timestamp_subsec_nanos().to_le_bytes());

    out.push(TAG_VERDICT);
    match entry.verdict {
        None => out.push(FLAG_ABSENT),
        Some(ref verdict) => {
            out.push(FLAG_PRESENT);
            push_tagged_str(&mut out, TAG_AUTONOMY_LEVEL, &verdict.autonomy_level);
            push_tagged_f64(&mut out, TAG_RISK_SCORE, verdict.risk_score);
            let sub = &verdict.sub_scores;
            push_tagged_f64(&mut out, TAG_DELEGATOR_WEIGHT, sub.delegator_weight);
            push_tagged_f64(&mut out, TAG_TRUST_PENALTY, sub.trust_penalty);
            push_tagged_f64(&mut out, TAG_SENSITIVITY, sub.sensitivity);
            push_tagged_f64(&mut out, TAG_DOMAIN_MISMATCH, sub.domain_mismatch);
            push_tagged_f64(&mut out, TAG_ANOMALY, sub.anomaly);
            out.push(TAG_EVIDENCE);
            out.extend_from_slice(&(verdict.evidence.len() as u64).to_le_bytes());
            for line in &verdict.evidence {
                push_len_str(&mut out, line);
            }
            out.push(TAG_MITIGATION);
            match verdict.mitigation {
                None => out.push(FLAG_ABSENT),
                Some(ref mitigation) => {
                    out.push(FLAG_PRESENT);
                    push_len_str(&mut out, mitigation);
                }
            }
        }
    }

    out
}

/// A digest as lowercase hex — the form the verifier's copy of a dangling
/// back-pointer is logged in, and the form tests compare.
#[must_use]
pub fn hash_hex(hash: &[u8; CHAIN_HASH_LEN]) -> String {
    hex::encode(hash)
}

/// Rebuilds an [`AuditSeal`] from the two `BYTEA` columns.
///
/// Refuses a wrong length instead of zero-padding it: a 31- or 33-byte value
/// means the row was not written by this code, and padding it to 32 would make a
/// damaged seal look like a present one.
///
/// # Errors
///
/// When either slice is not exactly [`CHAIN_HASH_LEN`] bytes.
pub fn seal_from_bytes(prev_hash: &[u8], entry_hash: &[u8]) -> anyhow::Result<AuditSeal> {
    let prev = <[u8; CHAIN_HASH_LEN]>::try_from(prev_hash).map_err(|_| {
        anyhow::anyhow!(
            "prev_hash must be {CHAIN_HASH_LEN} bytes, got {}",
            prev_hash.len()
        )
    })?;
    let current = <[u8; CHAIN_HASH_LEN]>::try_from(entry_hash).map_err(|_| {
        anyhow::anyhow!(
            "entry_hash must be {CHAIN_HASH_LEN} bytes, got {}",
            entry_hash.len()
        )
    })?;
    Ok(AuditSeal {
        prev_hash: prev,
        entry_hash: current,
    })
}
