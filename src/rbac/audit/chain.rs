//! Hash-chaining: the tamper-evidence seal an audit record carries, and the
//! verification that reads it back.
//!
//! # What a chain is
//!
//! Every chained entry records two hashes. `entry_hash` is the digest of the
//! entry's own content plus the `prev_hash` of the entry recorded before it;
//! `prev_hash` is that predecessor's `entry_hash`. The first entry points at
//! [`GENESIS_PREV_HASH`], a fixed all-zero digest, so the chain has a defined
//! start.
//!
//! Editing one field of one record breaks that record's digest. Deleting a
//! record breaks the successor's back-pointer. Inserting a record in the middle
//! does the same. All three are what [`ChainStatus::Broken`] reports, with the
//! `id` of the first record where the break shows.
//!
//! # The hash function: SHA-256
//!
//! `H` in `entry_hash = H(prev_hash ‖ canonical(entry))` is SHA-256, from the
//! `sha2` crate this crate already depends on (no new dependency). It is what
//! the rest of the workspace already seals with, and a 32-byte digest fits the
//! `BYTEA` columns the PostgreSQL store keeps it in. It is **not HMAC**: the
//! chain has no key. Read "The boundary of this evidence" below before quoting
//! any conclusion from it.
//!
//! # The canonical form
//!
//! `canonical(entry)` is a byte string built field by field, in a fixed order,
//! with a **field tag** in front of every value and a length prefix (or a fixed
//! width) for every variable-length one. Integers are little-endian;
//! `created_at` is the `(i64 seconds, u32 nanoseconds)` pair since the Unix
//! epoch; floats are hashed by bit pattern (`f64::to_bits`).
//!
//! **A store whose column is coarser than a nanosecond must truncate before it
//! hashes, not after.** `TIMESTAMPTZ` keeps whole microseconds and `chrono` keeps
//! nanoseconds, so a digest computed over the caller's `Utc::now()` could never
//! be recomputed from the row — and, because three nanoseconds in four are
//! sub-microsecond, *every* stored record would verify as broken. A backend in
//! that position calls [`truncate_to_stored_precision`] on the entry before
//! sealing it, so the digest covers exactly the value the column can give back.
//! This crate's PostgreSQL store does exactly that.
//!
//! | tag | field | encoding |
//! | --- | --- | --- |
//! | `0x01` | `subject_id` | `u64` length, then UTF-8 |
//! | `0x02` | `subject_type` | `u64` length, then UTF-8 |
//! | `0x03` | `permission` | `u64` length, then UTF-8 |
//! | `0x04` | `endpoint` | `u64` length, then UTF-8 |
//! | `0x05` | `granted` | one byte, `0x00` or `0x01` |
//! | `0x06` | `created_at` | `i64` seconds, then `u32` nanoseconds |
//! | `0x07` | `verdict` | absent: the single byte `0x00`; present: `0x01`, then the verdict below |
//! | `0x11` | `autonomy_level` | `u64` length, then UTF-8 |
//! | `0x12` | `risk_score` | 8 bytes, `f64` bits |
//! | `0x13` | `delegator_weight` | 8 bytes, `f64` bits |
//! | `0x14` | `trust_penalty` | 8 bytes, `f64` bits |
//! | `0x15` | `sensitivity` | 8 bytes, `f64` bits |
//! | `0x16` | `domain_mismatch` | 8 bytes, `f64` bits |
//! | `0x17` | `anomaly` | 8 bytes, `f64` bits |
//! | `0x18` | `evidence` | `u64` count, then that many `u64` length + UTF-8 lines |
//! | `0x19` | `mitigation` | absent: `0x00`; present: `0x01`, `u64` length, then UTF-8 |
//!
//! Tags `0x11`-`0x19` appear only when `verdict` is present, and are written
//! flat after the `0x07` marker.
//!
//! Why this and not `serde_json`: JSON is not canonical. Object key order is
//! stable in this crate only while nobody adds a `serde` attribute, `f64`
//! formatting is not byte-identical across serialisers, `-0.0` and `0.0`
//! serialize differently, and a `HashMap` anywhere in the tree would reorder
//! freely — so a verifier reimplemented in another language would have to
//! reproduce one serializer's exact quirks to agree. Tag + length + fixed-width
//! integers are unambiguous by construction: every field is delimited, so
//! `("ab","c")` and `("a","bc")` cannot collide, and the table above is enough
//! for a verifier in any language. [`canonical_bytes`] exposes the result so a
//! test or an external tool can compare bytes rather than prose.
//!
//! `id` is **deliberately not hashed.** It is assigned by the store, not by the
//! decision; a chain that included it would bind the evidence to one database's
//! sequence numbering, and a re-imported log would then verify as broken
//! although its content is intact. The record's position is pinned by the
//! back-pointer instead, which is what the verifier checks. `seal` is excluded
//! too — it *is* the seal.
//!
//! # The boundary of this evidence
//!
//! The chain detects after-the-fact edits, insertions and deletions of
//! individual records by anyone who does not also recompute the links. It does
//! **not** stop, and cannot detect, an actor who holds the database's write
//! credentials and rewrites a record *and* recomputes every `entry_hash` after
//! it: with no key and no external anchor, a recomputed chain is
//! indistinguishable from an honest one. Deleting the newest records
//! (truncating the tail) is likewise invisible to a verifier that starts from
//! what is left — which is why [`ChainStatus::Intact`] reports
//! `scope_end_is_head` instead of quietly implying it.
//!
//! Real immutability is a deployment property, layered on top:
//!
//! - `REVOKE UPDATE, DELETE ON kirino_audit_log FROM <app role>`, so the
//!   application's own role cannot rewrite history even if it is compromised;
//!   grant the pruning path (see [`crate::database::db_audit`]'s
//!   `prune_before`) to a separate, narrower role that has nothing else;
//! - append-only or WORM storage for the exported archive, so a rewrite of the
//!   live table is contradicted by a copy the rewriter cannot reach;
//! - periodic export plus periodic verification whose result is itself
//!   recorded somewhere an operator watches. A silent break is worthless.
//!
//! Kirino produces the evidence and the verification tool. It cannot produce
//! the retention or the custody.
//!
//! # Clock
//!
//! `chrono` is used here because the type has to agree across the trait boundary
//! with the rest of this crate's time-bearing API ([`AuditEntry::created_at`]
//! mirrors `rbac::dynamic::verdict::AuthorizationVerdict::timestamp`). It is
//! covered by the repository-wide RUSTSEC-2026-0543 ignore (see `deny.toml`) and
//! moves to `jiff` with that wave; changing the type here alone would split the
//! crate's notion of an instant in two.

use anyhow::Result;
use chrono::{DateTime, TimeZone, Utc};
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
/// `entry_hash` is `SHA-256(prev_hash ‖ canonical(entry))` (see the
/// [module documentation](self) for the canonical form). Both are raw 32-byte
/// digests, which is how the store keeps them (`BYTEA NOT NULL`).
///
/// An entry with no seal (`AuditEntry::seal == None`) was never chained — it is
/// not "the first entry": the first entry carries `prev_hash ==
/// GENESIS_PREV_HASH` and a real `entry_hash`. Unsealed records are excluded
/// from verification.
/// The two digests are `serde(default)`ed **field-wise**: `serde` answers
/// `[u8; 32]` only for the first 32-array in a struct, and a seal that lost its
/// `entry_hash` on a round trip through a host's JSON export would read back as
/// 32 zero bytes — indistinguishable from "never written" and silently weaker
/// than what was stored. Defaulting each field to the genesis digest keeps the
/// decode total, and such a seal fails verification as a digest mismatch rather
/// than passing as a zero-value one.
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
    /// one of the forgeries [`verify_chain`] reports as an unexpected genesis.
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
#[must_use]
pub fn chain_hash(prev_hash: &[u8; CHAIN_HASH_LEN], entry: &AuditEntry) -> [u8; CHAIN_HASH_LEN] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(prev_hash);
    hasher.update(canonical_bytes(entry));
    hasher.finalize().into()
}

/// The outcome of verifying a record range against the chain.
///
/// Verdicts are local to the records that were checked. `Intact` over a filtered
/// subset says every record *in that subset* matches its own digest and its
/// neighbours; it does not say the log has no gaps outside the subset, and it
/// cannot say the tail was not truncated. `Broken` names the first record where
/// the chain stops adding up, which is what an investigator needs in order to
/// bound the affected range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainStatus {
    /// Every record checked matched its own digest and its predecessor's.
    ///
    /// The field carries its own scope, because each part of it limits what the
    /// verdict covers.
    Intact {
        /// Sealed records verified, links included.
        checked: u64,
        /// Records in the range that carry no seal, older than the first sealed
        /// record (unchained history from before chaining was enabled).
        unsealed_before: u64,
        /// Records in the range that carry no seal, newer than the last sealed
        /// one.
        unsealed_after: u64,
        /// Whether the oldest sealed record is the first *chained* record of the
        /// range (its `prev_hash` is the genesis digest).
        ///
        /// `false` is normal for a `since`-filtered verification: the range
        /// starts mid-chain, and nothing about the records before it was checked.
        scope_start_is_genesis: bool,
        /// Whether the newest sealed record is the newest sealed record in the
        /// whole log — i.e. the range was not truncated at its end.
        ///
        /// Always `true` for a verifier that cannot see what lies beyond the
        /// range it was handed; store implementations and
        /// [`crate::rbac::audit::AuditChainSink`] are responsible for answering
        /// it honestly, and an empty result is `true` with `checked == 0`.
        scope_end_is_head: bool,
    },
    /// The chain stops adding up at record `at_id`.
    Broken {
        /// Id of the record where the break was detected. When a record is
        /// missing, this is the successor that should have pointed at it.
        at_id: u64,
        /// What was found instead of a consistent link.
        reason: ChainBreak,
    },
}

/// Why [`ChainStatus::Broken`] was reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainBreak {
    /// A record's content no longer hashes to the digest stored with it: fields
    /// were edited after the record was sealed.
    DigestMismatch,
    /// A record does not point at its predecessor's digest: the predecessor was
    /// deleted (the successor's back-pointer now dangles), a record was inserted
    /// in front of it, or the back-pointer itself was rewritten.
    MissingLink {
        /// The `prev_hash` the record claims.
        expected: [u8; CHAIN_HASH_LEN],
        /// The predecessor's actual `entry_hash`.
        found: [u8; CHAIN_HASH_LEN],
    },
    /// A record that is not first carries the genesis back-pointer, i.e. it
    /// claims to start a chain although records precede it.
    ///
    /// The footprint of a chain restarted — or of history deleted in front of
    /// it.
    UnexpectedGenesis,
    /// The range's first sealed record does not carry the genesis back-pointer,
    /// so the run it starts has a predecessor outside the range.
    ///
    /// Either the caller filtered the range (`since`, `subject_id`) — in which
    /// case the run is whole but its beginning was not verified — or the records
    /// in front of it are gone. The two are indistinguishable from the range
    /// alone, and the second is how a deletion looks, so the verdict is the
    /// cautious one. An operator whose `since` filter produced this can say so;
    /// the verifier will not say it for them.
    UnanchoredRun,
    /// A record inside or after the sealed part of the range carries no seal at
    /// all.
    ///
    /// Either the seal columns were cleared, or records were appended by a path
    /// that does not chain. Both mean the trail stops at this record, and an
    /// `Intact` verdict over a range that ends this way would be false comfort:
    /// whoever can delete rows can also blank two columns instead.
    MissingSeal,
    /// `since` is later than `until`, so there is no coherent range to verify.
    ///
    /// Reported as a break rather than as an empty `Intact` so an inverted query
    /// cannot be quoted as a clean bill of health.
    InvertedRange,
}

/// Verifies the chain over `entries`, oldest first.
///
/// The caller passes the records in ascending storage order; this function does
/// not sort them, so a caller that passes an unsorted slice gets a verdict about
/// the slice it passed. Records with `seal == None` are counted as unsealed and
/// excluded from link checking — never treated as "intact by default".
///
/// Per sealed record `e`, with `p` the previous *sealed* record in the range:
///
/// 1. `SHA-256(e.prev_hash ‖ canonical(e)) == e.entry_hash`
///    ([`ChainBreak::DigestMismatch`]);
/// 2. if `p` exists, `e.prev_hash == p.entry_hash` ([`ChainBreak::MissingLink`])
///    and `e` must not carry the genesis digest
///    ([`ChainBreak::UnexpectedGenesis`]);
/// 3. a record with no seal may only appear *before* the first sealed one
///    ([`ChainBreak::MissingSeal`] otherwise): an unsealed run in the middle or
///    at the end is a chain that stops, and passing over it would report a
///    truncated history as intact.
///
/// [`ChainStatus::Intact::scope_end_is_head`] is reported as `true` here: this
/// function sees only the slice it was given. A store that can see the end of
/// its log overrides it; see [`ChainStatus::Intact`].
///
/// # What this cannot see
///
/// A fork (two records claiming the same predecessor, i.e. a concurrent writer
/// that broke the serialisation — which is why the PostgreSQL store serialises
/// appends with an advisory lock), a chain rewritten with every digest
/// recomputed, and a truncated tail. See the [module
/// documentation](self#the-boundary-of-this-evidence).
#[must_use]
pub fn verify_chain(entries: &[AuditEntry]) -> ChainStatus {
    let mut previous: Option<&AuditEntry> = None;
    let mut sealed: u64 = 0;
    let mut unsealed_before: u64 = 0;
    // Always 0 today: an unsealed record after the chain start is a break, not a
    // count. Kept in the status because it is part of the verdict's scope, and a
    // future chaining rule may legitimately produce it.
    #[allow(unused_mut, unused_assignments)]
    let mut unsealed_after: u64 = 0;
    let mut scope_start_is_genesis = false;

    for entry in entries {
        let Some(seal) = entry.seal else {
            // An unsealed record in front of the chain is old history (chaining
            // was switched on later). An unsealed record *after* it is a chain
            // that stops: the record was never sealed, or its seal columns were
            // cleared, and neither is a state this verifier may pass over.
            if sealed == 0 {
                unsealed_before += 1;
                continue;
            }
            return ChainStatus::Broken {
                at_id: entry.id,
                reason: ChainBreak::MissingSeal,
            };
        };

        if !seal.content_matches(entry) {
            return ChainStatus::Broken {
                at_id: entry.id,
                reason: ChainBreak::DigestMismatch,
            };
        }

        match previous.and_then(|p| p.seal.map(|seal| (p, seal))) {
            None => {
                scope_start_is_genesis = seal.is_genesis();
            }
            Some((_, previous_seal)) => {
                if seal.is_genesis() {
                    return ChainStatus::Broken {
                        at_id: entry.id,
                        reason: ChainBreak::UnexpectedGenesis,
                    };
                }
                if seal.prev_hash != previous_seal.entry_hash {
                    return ChainStatus::Broken {
                        at_id: entry.id,
                        reason: ChainBreak::MissingLink {
                            expected: seal.prev_hash,
                            found: previous_seal.entry_hash,
                        },
                    };
                }
            }
        }

        sealed += 1;
        previous = Some(entry);
    }

    // A run that starts mid-chain cannot be called intact. The first sealed
    // record points at a predecessor outside the range; when that predecessor is
    // simply outside a `since` filter the run is whole but unanchored, and when
    // it was deleted the run is not whole at all — and this function cannot tell
    // the two apart by design. `Ok` is what a verifier of a range says, so it
    // says it: `Intact` requires the run to reach the anchor, and everything else
    // is reported where it first fails.
    if sealed > 0 && !scope_start_is_genesis {
        return ChainStatus::Broken {
            at_id: entries
                .iter()
                .find(|e| e.seal.is_some())
                .map_or(0, |e| e.id),
            reason: ChainBreak::UnanchoredRun,
        };
    }

    ChainStatus::Intact {
        checked: sealed,
        unsealed_before,
        unsealed_after,
        scope_start_is_genesis,
        scope_end_is_head: true,
    }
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
/// [module documentation](self#the-canonical-form). `id` and `seal` are
/// excluded, deliberately (same section).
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

/// `value` cut to the microsecond, the precision `TIMESTAMPTZ` stores.
///
/// The smallest unit a SQL column can undercut the canonical form by, and the
/// only reason a seal would not be reproducible from a stored row — see the
/// [module](self#the-canonical-form) note on truncation. Rounding is
/// *downwards* (truncation), so the operation is idempotent and a value that
/// already fits is returned unchanged.
#[must_use]
pub fn truncate_to_stored_precision(value: DateTime<Utc>) -> DateTime<Utc> {
    let sub_micros = value.timestamp_subsec_nanos() % 1_000;
    if sub_micros == 0 {
        return value;
    }
    value - chrono::Duration::nanoseconds(i64::from(sub_micros))
}

/// A digest as lowercase hex — the form [`ChainBreak::MissingLink`] is logged
/// in and the form tests compare.
#[must_use]
pub fn hash_hex(hash: &[u8; CHAIN_HASH_LEN]) -> String {
    hex::encode(hash)
}

/// Rebuilds an [`AuditSeal`] from the two `BYTEA` columns.
///
/// Refuses a wrong length instead of zero-padding it: a 31- or 33-byte value
/// means the row was not written by this code, and padding it to 32 would make
/// a damaged seal look like a present one.
///
/// # Errors
///
/// When either slice is not exactly [`CHAIN_HASH_LEN`] bytes.
pub fn seal_from_bytes(prev_hash: &[u8], entry_hash: &[u8]) -> Result<AuditSeal> {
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

/// A `created_at` rebuilt from the seconds/nanoseconds pair PostgreSQL stores.
///
/// Used by [`crate::database::db_audit`] when it rebuilds a row's time from the
/// two columns it stores instead of the `TIMESTAMPTZ`, so the seal can be
/// recomputed over exactly the value it was computed from.
///
/// # Errors
///
/// When the pair is outside `chrono`'s representable range.
#[allow(dead_code)]
pub(crate) fn epoch_to_datetime(secs: i64, nanos: u32) -> Result<DateTime<Utc>> {
    Utc.timestamp_opt(secs, nanos)
        .single()
        .ok_or_else(|| anyhow::anyhow!("{secs}.{nanos:09} is not a representable instant"))
}

#[cfg(test)]
mod tests {
    //! Offline tests for the canonical form and the verifier. The database
    //! round trip is `database::db_audit`'s `#[ignore]`d suite; everything here
    //! runs in the normal `cargo test`.
    //!
    //! Note what the mutation evidence implies: `entry_hash` must depend on
    //! *both* `prev_hash` and the content. A digest over content alone still
    //! catches an edited field (the record's own digest stops matching), so the
    //! in-memory `DigestMismatch` test alone cannot tell the two apart — the
    //! relinking test below is the one that pins `prev_hash` into the digest.

    use super::*;
    use crate::rbac::audit::{AuditSubScores, AuditVerdict};

    fn verdict(risk: f64) -> AuditVerdict {
        AuditVerdict {
            autonomy_level: "L3Conditional".to_string(),
            risk_score: risk,
            sub_scores: AuditSubScores {
                delegator_weight: 0.1,
                trust_penalty: 0.2,
                sensitivity: 0.3,
                domain_mismatch: 0.4,
                anomaly: 0.5,
            },
            evidence: vec!["risk=0.31".to_string(), "level=L3".to_string()],
            mitigation: Some("throttle".to_string()),
        }
    }

    fn entry(id: u64, permission: &str, granted: bool) -> AuditEntry {
        AuditEntry {
            id,
            subject_id: "alice".to_string(),
            subject_type: "user".to_string(),
            permission: permission.to_string(),
            endpoint: "/api/v1/resource".to_string(),
            granted,
            created_at: DateTime::from_timestamp(1_700_000_000, 123_456_789)
                .expect("valid instant"),
            verdict: Some(verdict(0.31)),
            seal: None,
        }
    }

    /// A chain of `n` sealed entries, ids `1..=n`, each linked to its
    /// predecessor and the first anchored at the genesis digest.
    fn chain(n: u64) -> Vec<AuditEntry> {
        let mut out: Vec<AuditEntry> = Vec::new();
        let mut prev = GENESIS_PREV_HASH;
        for id in 1..=n {
            let mut e = entry(id, "read", true);
            e.seal = Some(AuditSeal::following(&prev, &e));
            prev = e.seal.expect("sealed").entry_hash;
            out.push(e);
        }
        out
    }

    #[test]
    fn genesis_is_all_zero_and_first_entry_anchors_to_it() {
        assert_eq!(GENESIS_PREV_HASH, [0u8; CHAIN_HASH_LEN]);
        let first = &chain(1)[0];
        let seal = first.seal.expect("sealed");
        assert!(seal.is_genesis());
        assert!(seal.content_matches(first));
        assert_ne!(seal.entry_hash, GENESIS_PREV_HASH);
    }

    #[test]
    fn an_untouched_chain_verifies_intact_and_reaches_the_genesis() {
        let entries = chain(5);
        assert_eq!(
            verify_chain(&entries),
            ChainStatus::Intact {
                checked: 5,
                unsealed_before: 0,
                unsealed_after: 0,
                scope_start_is_genesis: true,
                scope_end_is_head: true,
            }
        );
    }

    /// **Deleting a record is detected at the successor, and only because
    /// `entry_hash` covers `prev_hash`.**
    ///
    /// The remaining records are all self-consistent (each one's content still
    /// matches its own digest); what breaks is the link across the hole.
    #[test]
    fn deleting_a_record_is_detected_at_its_successor() {
        let mut entries = chain(5);
        entries.remove(2); // id 3 is gone
        match verify_chain(&entries) {
            ChainStatus::Broken { at_id, reason } => {
                assert_eq!(
                    at_id, 4,
                    "the successor of the deleted record is where the hole shows"
                );
                assert!(
                    matches!(reason, ChainBreak::MissingLink { .. }),
                    "expected a dangling back-pointer, got {reason:?}"
                );
            }
            other => panic!("deleting a record must break the chain, got {other:?}"),
        }
    }

    /// Editing a field breaks the record's own digest — and the check does not
    /// depend on the link, so this is what a recomputed-but-altered single row
    /// cannot hide.
    #[test]
    fn editing_a_field_is_detected_on_that_record() {
        let mut entries = chain(4);
        entries[1].permission = "write".to_string();
        assert_eq!(
            verify_chain(&entries),
            ChainStatus::Broken {
                at_id: 2,
                reason: ChainBreak::DigestMismatch,
            }
        );
    }

    /// A record whose content matches its digest but whose back-pointer was
    /// rewritten is caught too — the covering case for "hash ignores
    /// prev_hash".
    #[test]
    fn rewriting_a_back_pointer_is_detected() {
        let mut entries = chain(4);
        // The *predecessor's* digest is what record 3 no longer points at, so it
        // is captured before the rewrite (binding the record's own seal and
        // reading it after the mutation compares the forged value with itself).
        let predecessor = entries[1].seal.expect("sealed").entry_hash;
        // Self-consistent: recompute this record's digest over the new pointer.
        entries[2].seal = Some(AuditSeal {
            prev_hash: [7u8; CHAIN_HASH_LEN],
            entry_hash: chain_hash(&[7u8; CHAIN_HASH_LEN], &entries[2]),
        });
        assert!(entries[2]
            .seal
            .expect("sealed")
            .content_matches(&entries[2]));
        assert_eq!(
            verify_chain(&entries),
            ChainStatus::Broken {
                at_id: 3,
                reason: ChainBreak::MissingLink {
                    expected: [7u8; CHAIN_HASH_LEN],
                    found: predecessor,
                },
            }
        );
    }

    /// Two records that claim the same predecessor: a fork, as an unserialised
    /// concurrent append produces.
    #[test]
    fn a_fork_is_detected_at_the_second_branch() {
        let mut entries = chain(2);
        let mut forked = entries[1].clone();
        forked.id = 99;
        forked.permission = "write".to_string();
        // Same predecessor as record 2, own digest recomputed: the classic
        // concurrent-append fork, which the advisory lock prevents and this
        // verifier catches if it ever happens anyway.
        forked.seal = Some(AuditSeal {
            prev_hash: entries[0].seal.expect("sealed").entry_hash,
            entry_hash: [0u8; CHAIN_HASH_LEN],
        });
        let fork_seal = AuditSeal::following(&forked.seal.expect("sealed").prev_hash, &forked);
        forked.seal = Some(fork_seal);
        entries.insert(1, forked);

        match verify_chain(&entries) {
            ChainStatus::Broken { at_id, reason } => {
                assert_eq!(at_id, 2, "the original record 2 is orphaned by the branch");
                assert!(
                    matches!(reason, ChainBreak::MissingLink { .. }),
                    "{reason:?}"
                );
            }
            other => panic!("a fork must be reported, got {other:?}"),
        }
    }

    #[test]
    fn a_later_record_claiming_the_genesis_pointer_is_detected() {
        let mut entries = chain(3);
        entries[2].seal = Some(AuditSeal::genesis(&entries[2]));
        assert_eq!(
            verify_chain(&entries),
            ChainStatus::Broken {
                at_id: 3,
                reason: ChainBreak::UnexpectedGenesis,
            }
        );
    }

    #[test]
    fn unsealed_records_are_excluded_and_reported_not_assumed() {
        let mut entries = chain(3);
        // An old, unchained record in front of the chain.
        let mut legacy = entry(0, "read", true);
        legacy.seal = None;
        entries.insert(0, legacy);

        match verify_chain(&entries) {
            ChainStatus::Intact {
                checked,
                unsealed_before,
                unsealed_after,
                scope_start_is_genesis,
                scope_end_is_head,
            } => {
                assert_eq!(checked, 3);
                assert_eq!(
                    unsealed_before, 1,
                    "the unchained record is reported, not hidden"
                );
                assert_eq!(unsealed_after, 0);
                assert!(scope_start_is_genesis);
                assert!(scope_end_is_head);
            }
            other => panic!("an unchained prefix must not break the chain, got {other:?}"),
        }
    }

    /// Stripping a record's seal is a deletion in disguise and must not pass.
    #[test]
    fn a_stripped_seal_is_detected() {
        let mut entries = chain(4);
        entries[2].seal = None;
        assert_eq!(
            verify_chain(&entries),
            ChainStatus::Broken {
                at_id: 3,
                reason: ChainBreak::MissingSeal,
            }
        );
    }

    #[test]
    fn a_filtered_range_is_reported_as_unanchored_rather_than_intact() {
        let entries = chain(5);
        assert_eq!(
            verify_chain(&entries[1..3]),
            ChainStatus::Broken {
                at_id: 2,
                reason: ChainBreak::UnanchoredRun,
            },
            "a run that starts mid-chain has an unverified predecessor and must \
             not be called intact: a `since` filter and a deleted prefix look the \
             same from here"
        );
    }

    #[test]
    fn an_empty_range_is_intact_and_covers_nothing() {
        assert_eq!(
            verify_chain(&[]),
            ChainStatus::Intact {
                checked: 0,
                unsealed_before: 0,
                unsealed_after: 0,
                scope_start_is_genesis: false,
                scope_end_is_head: true,
            }
        );
    }

    /// The canonical form is unambiguous: fields cannot be shifted across
    /// delimiters, and a missing verdict is not the same bytes as an empty one.
    #[test]
    fn canonical_form_is_injective_across_field_boundaries() {
        let mut a = entry(1, "read", true);
        a.subject_id = "ab".to_string();
        a.subject_type = "c".to_string();
        let mut b = entry(2, "read", true);
        b.subject_id = "a".to_string();
        b.subject_type = "bc".to_string();
        assert_ne!(canonical_bytes(&a), canonical_bytes(&b));

        let mut unscored = entry(3, "read", true);
        unscored.verdict = None;
        assert_ne!(
            canonical_bytes(&unscored),
            canonical_bytes(&entry(3, "read", true))
        );

        // `id` and `seal` are excluded, so a re-imported record keeps its digest.
        let mut reimported = entry(1, "read", true);
        reimported.id = 4242;
        assert_eq!(
            canonical_bytes(&reimported),
            canonical_bytes(&entry(1, "read", true))
        );
    }

    #[test]
    fn seal_from_bytes_refuses_a_wrong_length() {
        assert!(seal_from_bytes(&[0u8; 32], &[0u8; 32]).is_ok());
        assert!(seal_from_bytes(&[0u8; 31], &[0u8; 32]).is_err());
        assert!(seal_from_bytes(&[0u8; 32], &[0u8; 33]).is_err());
    }

    /// A seal computed over a truncated instant is reproducible from the
    /// truncated value — and a seal over an un-truncated one is not, which is
    /// exactly the trap `DbAuditStore` has to avoid.
    #[test]
    fn a_seal_over_a_microsecond_truncated_instant_is_reproducible() {
        let at = DateTime::from_timestamp(1_700_000_000, 123_456_789).expect("instant");
        assert_eq!(
            truncate_to_stored_precision(at).timestamp_subsec_nanos(),
            123_456_000
        );
        // Idempotent.
        let once = truncate_to_stored_precision(at);
        assert_eq!(truncate_to_stored_precision(once), once);

        let mut sealed = entry(1, "read", true);
        sealed.created_at = once;
        let seal = AuditSeal::genesis(&sealed);
        let mut reread = sealed.clone();
        reread.created_at = truncate_to_stored_precision(at);
        assert!(
            seal.content_matches(&reread),
            "a seal must be recomputable from the value a microsecond column returns"
        );

        // The counter-example: sealing the un-truncated value does not survive.
        let mut nanosecond_entry = entry(1, "read", true);
        nanosecond_entry.created_at = at;
        let nanosecond_seal = AuditSeal::genesis(&nanosecond_entry);
        assert!(
            !nanosecond_seal.content_matches(&reread),
            "sealing nanoseconds over a microsecond column breaks every record"
        );
    }

    #[test]
    fn hash_hex_is_lowercase_two_chars_per_byte() {
        assert_eq!(hash_hex(&GENESIS_PREV_HASH), "00".repeat(CHAIN_HASH_LEN));
    }
}
