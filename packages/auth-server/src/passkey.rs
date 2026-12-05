//! A4: the passkey roster.
//!
//! The ceremony itself lives upstream (`kirino::auth::passport::webauthn`:
//! registration verification, assertion verification, the single-use
//! challenge store). What every downstream re-implemented is the ROSTER —
//! which credentials an account holds, their names, their counters, and
//! the questions a login asks of them:
//!
//! * the announced factor set (a passkey is a second factor when the
//!   account holds one),
//! * the exclusion list a registration ceremony must carry,
//! * the credential a presented assertion claims,
//! * the counter update an assertion implies (regression = refusal),
//! * rename and delete, with the "passkey is a supplement, never the
//!   account-opening path" policy ([`PasskeySupplement`]).
//!
//! Memory-first: [`InMemoryPasskeyStore`] is the reference implementation;
//! a deployment with a database supplies its own [`PasskeyStore`].

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use crate::error::{AuthError, AuthErrorCode};

/// One enrolled credential, as the roster keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskey {
    /// The credential id the authenticator minted (the roster's key).
    pub credential_id: Vec<u8>,
    /// The account the credential belongs to (the user handle).
    pub subject: String,
    /// The COSE public key, verbatim from the registration ceremony.
    pub public_key_cose: Vec<u8>,
    /// The authenticator's AAGUID (all-zero = no specific model) — carried
    /// so an operator can tell which device class enrolled.
    pub aaguid: [u8; 16],
    /// Backup-eligible / backup-state flags from the registration ceremony
    /// (a synced credential is a different risk posture).
    pub backup_eligible: bool,
    /// The backup state at the last ceremony.
    pub backup_state: bool,
    /// The signature counter to compare the next assertion against.
    pub sign_count: u32,
    /// A human label ("Work laptop") — never an identifier.
    pub name: String,
    /// When the credential was enrolled (RFC 3339).
    pub created_at: String,
}

impl StoredPasskey {
    /// The credential id in the base64url form the wire uses.
    pub fn credential_id_b64(&self) -> String {
        kirino::auth::passport::webauthn::base64url_encode(&self.credential_id)
    }
}

/// Why a roster operation was refused — one vocabulary, one wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyRefusal {
    /// No such credential on this account.
    Unknown,
    /// The credential id is already enrolled (a duplicate ceremony).
    AlreadyRegistered,
    /// The account holds no passkey (so no second factor to announce).
    NotEnrolled,
    /// The presented counter did not advance — a cloned authenticator.
    CounterRegression,
}

impl PasskeyRefusal {
    /// The refusal's vocabulary member.
    pub fn code(&self) -> AuthErrorCode {
        match self {
            Self::Unknown => AuthErrorCode::PasskeyInvalid,
            Self::AlreadyRegistered => AuthErrorCode::PasskeyAlreadyRegistered,
            Self::NotEnrolled => AuthErrorCode::PasskeyNotConfigured,
            Self::CounterRegression => AuthErrorCode::PasskeyInvalid,
        }
    }

    /// The refusal as the shared wire shape.
    pub fn error(&self) -> AuthError {
        AuthError::new(
            self.code(),
            match self {
                Self::Unknown => "this credential is not enrolled on the account",
                Self::AlreadyRegistered => "this credential is already enrolled",
                Self::NotEnrolled => "the account holds no passkey",
                Self::CounterRegression => "the authenticator's counter did not advance",
            },
        )
    }
}

/// The roster a downstream supplies (memory or database).
pub trait PasskeyStore: Send + Sync {
    /// Every credential the account holds (empty when it holds none).
    fn list(&self, subject: &str) -> Vec<StoredPasskey>;

    /// One credential by id, if this account holds it.
    fn get(&self, subject: &str, credential_id: &[u8]) -> Option<StoredPasskey>;

    /// EVERY account holding this credential.
    ///
    /// A credential is scoped to the relying party, not the account: one
    /// platform credential may legitimately serve two accounts, so a
    /// presented credential id names a SET of owners, never one. The
    /// caller disambiguates with the user handle the ceremony carries —
    /// returning a single row here would resolve the ambiguity by
    /// iteration order and could verify an assertion against the wrong
    /// account (R2-a4 S1).
    fn owners_of(&self, credential_id: &[u8]) -> Vec<StoredPasskey>;

    /// Enrol a credential. Refuses a duplicate id (`AlreadyRegistered`).
    fn insert(&self, passkey: StoredPasskey) -> Result<(), PasskeyRefusal>;

    /// Rename a credential (the label only).
    fn rename(
        &self,
        subject: &str,
        credential_id: &[u8],
        name: &str,
    ) -> Result<StoredPasskey, PasskeyRefusal>;

    /// Delete a credential.
    fn delete(&self, subject: &str, credential_id: &[u8]) -> Result<(), PasskeyRefusal>;

    /// Record a successful assertion's counter. Refuses a counter that did
    /// not advance (`CounterRegression`) — the cloned-authenticator signal.
    fn advance_counter(
        &self,
        subject: &str,
        credential_id: &[u8],
        sign_count: u32,
    ) -> Result<u32, PasskeyRefusal>;
}

/// A reference roster in memory (the shape a single-instance deployment
/// wants; a multi-replica one supplies its own).
/// The roster's key: the account plus the credential id. A credential is
/// scoped to the RELYING PARTY, not the account (WebAuthn §7.1: one
/// platform credential can legitimately serve two accounts), so the pair
/// is the row. A row must carry the credential id and the COSE key a
/// verified ceremony produced; the CEREMONY does not yet name the account
/// (upstream `RegistrationOutputs` carries no user handle — R3-a4 S2), so
/// the host supplies `subject` from the session that drove the ceremony,
/// never from the request body. The upstream user-handle return is the
/// noted follow-up.
type RosterKey = (String, Vec<u8>);

/// The reference roster's shared state.
type RosterMap = Arc<Mutex<HashMap<RosterKey, StoredPasskey>>>;

#[derive(Debug, Default)]
pub struct InMemoryPasskeyStore {
    /// Keyed by [`RosterKey`].
    roster: RosterMap,
}

impl InMemoryPasskeyStore {
    /// An empty roster.
    pub fn new() -> Self {
        Self::default()
    }
}

impl PasskeyStore for InMemoryPasskeyStore {
    fn list(&self, subject: &str) -> Vec<StoredPasskey> {
        let guard = self.roster.lock().expect("roster lock");
        let mut found: Vec<StoredPasskey> = guard
            .values()
            .filter(|p| p.subject == subject)
            .cloned()
            .collect();
        found.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        found
    }

    fn get(&self, subject: &str, credential_id: &[u8]) -> Option<StoredPasskey> {
        let guard = self.roster.lock().expect("roster lock");
        guard
            .get(&(subject.to_owned(), credential_id.to_vec()))
            .cloned()
    }

    fn owners_of(&self, credential_id: &[u8]) -> Vec<StoredPasskey> {
        let guard = self.roster.lock().expect("roster lock");
        let mut found: Vec<StoredPasskey> = guard
            .values()
            .filter(|p| p.credential_id == credential_id)
            .cloned()
            .collect();
        found.sort_by(|a, b| a.subject.cmp(&b.subject));
        found
    }

    fn insert(&self, passkey: StoredPasskey) -> Result<(), PasskeyRefusal> {
        // Evidence gate: a row with no credential id or no public key did not
        // come from a verified ceremony, whatever the caller says.
        if passkey.subject.is_empty()
            || passkey.credential_id.is_empty()
            || passkey.public_key_cose.is_empty()
        {
            return Err(PasskeyRefusal::Unknown);
        }
        let mut guard = self.roster.lock().expect("roster lock");
        let key = (passkey.subject.clone(), passkey.credential_id.clone());
        if guard.contains_key(&key) {
            return Err(PasskeyRefusal::AlreadyRegistered);
        }
        guard.insert(key, passkey);
        Ok(())
    }

    fn rename(
        &self,
        subject: &str,
        credential_id: &[u8],
        name: &str,
    ) -> Result<StoredPasskey, PasskeyRefusal> {
        let mut guard = self.roster.lock().expect("roster lock");
        let key = (subject.to_owned(), credential_id.to_vec());
        let entry = guard.get_mut(&key).ok_or(PasskeyRefusal::Unknown)?;
        entry.name = name.to_owned();
        Ok(entry.clone())
    }

    fn delete(&self, subject: &str, credential_id: &[u8]) -> Result<(), PasskeyRefusal> {
        let mut guard = self.roster.lock().expect("roster lock");
        guard
            .remove(&(subject.to_owned(), credential_id.to_vec()))
            .map(|_| ())
            .ok_or(PasskeyRefusal::Unknown)
    }

    fn advance_counter(
        &self,
        subject: &str,
        credential_id: &[u8],
        sign_count: u32,
    ) -> Result<u32, PasskeyRefusal> {
        let mut guard = self.roster.lock().expect("roster lock");
        let entry = guard
            .get_mut(&(subject.to_owned(), credential_id.to_vec()))
            .ok_or(PasskeyRefusal::Unknown)?;
        // The authenticator's counter MUST advance (WebAuthn §7.2 step 21),
        // and by no more than the re-sync ceiling the upstream verifier
        // enforces (`MAX_SIGN_COUNT_GAP`) — an unbounded forward jump is the
        // re-sync DoS the ceiling exists for. Equal is allowed only when
        // both are zero (a counterless device).
        const MAX_SIGN_COUNT_GAP: u32 = 1024;
        let advanced = sign_count > entry.sign_count || (sign_count == 0 && entry.sign_count == 0);
        let within_ceiling = sign_count.saturating_sub(entry.sign_count) <= MAX_SIGN_COUNT_GAP;
        if !advanced || !within_ceiling {
            return Err(PasskeyRefusal::CounterRegression);
        }
        entry.sign_count = sign_count;
        Ok(sign_count)
    }
}

/// The "passkey is a supplement, never the account-opening path" policy
/// (lifted from ayane's `passkey.rs` header): a passkey proves a second
/// factor for an account that already exists; it does not create one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeySupplement {
    /// The deployment allows a passkey to be the ONLY factor on an account
    /// that was created by other means (the ayane posture).
    Supplement,
    /// The deployment requires another factor alongside it.
    Mandatory,
}

impl PasskeySupplement {
    /// Whether the announced factor set should include the passkey for an
    /// account holding `passkey_count` credentials.
    pub fn announces(&self, passkey_count: usize) -> bool {
        passkey_count > 0
    }

    /// Whether account creation may proceed with only this factor.
    ///
    /// Never: both postures forbid it. A passkey proves a second factor for
    /// an account that already exists (the ayane header's "never an account
    /// creation path"); `Mandatory` additionally requires another factor
    /// alongside it at sign-in.
    pub fn opens_account_with_only_this(&self) -> bool {
        false
    }
}

/// The credentials the account already holds, in the base64url form a
/// registration ceremony's exclusion list carries (WebAuthn §5.1.3).
///
/// R1-a4-c S2: the upstream attestation path
/// (`kirino::auth::passport::webauthn::verify_attestation_none`) does NOT
/// yet accept an exclusion list — its `AttestationPolicy` carries only
/// user-verification and origin rules — so this helper produces the values
/// a host puts in the ceremony's `excludeCredentials`, and the upstream
/// parameter is the follow-up. A duplicate ceremony is refused by
/// [`PasskeyStore::insert`] either way, so the roster is closed even
/// before the ceremony learns to exclude.
pub fn exclude_list(store: &dyn PasskeyStore, subject: &str) -> Vec<String> {
    store
        .list(subject)
        .iter()
        .map(StoredPasskey::credential_id_b64)
        .collect()
}

/// The FACTOR the roster contributes when the account holds a passkey.
///
/// `"fido"` is the upstream factor vocabulary's spelling
/// (`kirino::auth::mfa::Factor::Fido.amr()`), which is what an `amr` set and
/// the step-up rule compare against — `"passkey"` is the *method* id
/// (`AuthMethod::Passkey.as_str()`) used for audit rows and discovery
/// descriptors, and feeding it into `amr` would yield `Factor::Other(...)`
/// (R1-a4-c S2).
pub const ANNOUNCED_FACTOR: &str = "fido";

/// The announced factor set for an account: `["fido"]` when it holds a
/// passkey, empty otherwise. The login layer unions this with the
/// pipeline's own factors.
pub fn announced_factors(store: &dyn PasskeyStore, subject: &str) -> Vec<&'static str> {
    if store.list(subject).is_empty() {
        Vec::new()
    } else {
        vec![ANNOUNCED_FACTOR]
    }
}

/// The METHOD id the roster's announcement corresponds to (discovery
/// descriptors and audit rows), as opposed to the factor name.
pub const ANNOUNCED_METHOD: &str = "passkey";

#[cfg(test)]
mod tests {
    use super::*;

    fn passkey(subject: &str, id: u8, name: &str) -> StoredPasskey {
        StoredPasskey {
            credential_id: vec![id; 4],
            subject: subject.to_owned(),
            public_key_cose: vec![0xa0],
            aaguid: [0u8; 16],
            backup_eligible: false,
            backup_state: false,
            sign_count: 0,
            name: name.to_owned(),
            created_at: "2026-12-05T00:00:00+00:00".to_owned(),
        }
    }

    /// MUT:passkey-roster-lifecycle — enrol, list, rename, delete, and the
    /// duplicate refusal.
    #[test]
    fn the_roster_lifecycle() {
        let store = InMemoryPasskeyStore::new();
        assert!(store.list("alice").is_empty());
        assert_eq!(store.insert(passkey("alice", 1, "Laptop")), Ok(()));
        // A duplicate id on the SAME account is refused.
        assert_eq!(
            store.insert(passkey("alice", 1, "Again")),
            Err(PasskeyRefusal::AlreadyRegistered)
        );
        // The same id on a DIFFERENT account is a different row.
        assert_eq!(store.insert(passkey("bob", 1, "Bob's")), Ok(()));

        let listed = store.list("alice");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "Laptop");

        let renamed = store
            .rename("alice", &[1, 1, 1, 1], "Work laptop")
            .expect("rename");
        assert_eq!(renamed.name, "Work laptop");
        assert_eq!(
            store.rename("alice", &[9, 9, 9, 9], "ghost"),
            Err(PasskeyRefusal::Unknown)
        );

        assert_eq!(store.delete("alice", &[1, 1, 1, 1]), Ok(()));
        assert!(store.list("alice").is_empty());
        assert_eq!(
            store.delete("alice", &[1, 1, 1, 1]),
            Err(PasskeyRefusal::Unknown)
        );
    }

    /// MUT:passkey-counter-advances — the counter must move forward; a
    /// regression (or a stale replay) is refused, and the counterless
    /// device's 0→0 is the one allowed equality.
    #[test]
    fn the_counter_must_advance() {
        let store = InMemoryPasskeyStore::new();
        store.insert(passkey("alice", 7, "Key")).expect("insert");
        assert_eq!(store.advance_counter("alice", &[7; 4], 0), Ok(0));
        assert_eq!(store.advance_counter("alice", &[7; 4], 5), Ok(5));
        assert_eq!(
            store.advance_counter("alice", &[7; 4], 5),
            Err(PasskeyRefusal::CounterRegression)
        );
        assert_eq!(
            store.advance_counter("alice", &[7; 4], 4),
            Err(PasskeyRefusal::CounterRegression)
        );
        assert_eq!(store.advance_counter("alice", &[7; 4], 6), Ok(6));
    }

    /// MUT:passkey-get-scoped — `get` answers only the OWNING account's
    /// row (R1-a4-b S1: a credential-id-only read was a cross-account
    /// leak, and the method had no test at all), and `list` orders by the
    /// enrolment time (a stable order the panel renders).
    #[test]
    fn get_is_subject_scoped_and_list_orders_by_time() {
        let store = InMemoryPasskeyStore::new();
        let mut older = passkey("alice", 5, "Older");
        older.created_at = "2026-01-01T00:00:00+00:00".to_owned();
        let mut newer = passkey("alice", 6, "Newer");
        newer.created_at = "2026-06-01T00:00:00+00:00".to_owned();
        store.insert(newer.clone()).expect("insert");
        store.insert(older.clone()).expect("insert");

        // The order is the enrolment time, oldest first — two distinct
        // timestamps so the assertion can see it.
        let listed = store.list("alice");
        assert_eq!(
            listed.iter().map(|p| p.name.clone()).collect::<Vec<_>>(),
            vec!["Older".to_owned(), "Newer".to_owned()]
        );

        // `get` answers the owner's row…
        assert_eq!(
            store.get("alice", &[5; 4]).map(|p| p.name),
            Some("Older".to_owned())
        );
        // …and NOT another account's, even with the right id.
        assert_eq!(store.get("bob", &[5; 4]), None);
        assert_eq!(store.get("alice", &[99; 4]), None);
    }

    /// MUT:passkey-counter-not-written-on-refusal — a refused assertion
    /// must leave the stored counter untouched (R1-a4-b S3).
    #[test]
    fn a_refused_assertion_leaves_the_counter_alone() {
        let store = InMemoryPasskeyStore::new();
        store.insert(passkey("alice", 11, "Key")).expect("insert");
        assert_eq!(store.advance_counter("alice", &[11; 4], 5), Ok(5));
        assert_eq!(
            store.advance_counter("alice", &[11; 4], 3),
            Err(PasskeyRefusal::CounterRegression)
        );
        // The row still holds 5, so the next legitimate 6 is accepted.
        assert_eq!(
            store.get("alice", &[11; 4]).map(|p| p.sign_count),
            Some(5),
            "the refusal did not write"
        );
        assert_eq!(store.advance_counter("alice", &[11; 4], 6), Ok(6));
    }

    /// MUT:passkey-owner-lookup — an assertion starts from a presented
    /// credential id, which names no account by itself (R1-a4-c S2).
    #[test]
    fn the_owner_lookup_resolves_a_presented_credential() {
        let store = InMemoryPasskeyStore::new();
        store.insert(passkey("alice", 3, "A")).expect("insert");
        store.insert(passkey("bob", 4, "B")).expect("insert");
        let alice_owners: Vec<String> = store
            .owners_of(&[3; 4])
            .into_iter()
            .map(|p| p.subject)
            .collect();
        assert_eq!(alice_owners, vec!["alice".to_owned()]);
        let bob_owners: Vec<String> = store
            .owners_of(&[4; 4])
            .into_iter()
            .map(|p| p.subject)
            .collect();
        assert_eq!(bob_owners, vec!["bob".to_owned()]);
        assert!(store.owners_of(&[9; 4]).is_empty());
    }

    /// MUT:passkey-owners-disambiguated — one credential id may serve two
    /// accounts (per-RP scope), so the lookup answers a SET and the caller
    /// disambiguates by user handle — a single-row answer would resolve by
    /// iteration order (R2-a4 S1).
    #[test]
    fn a_shared_credential_answers_every_owner() {
        let store = InMemoryPasskeyStore::new();
        // Inserted in REVERSE name order so a passive (hash-order) walk
        // cannot coincide with the asserted order: the assertion passes
        // only if the lookup actually sorts (R3-a4 S1 — the two-owner form
        // passed or failed per process).
        store
            .insert(passkey("charlie", 40, "Shared"))
            .expect("insert");
        store.insert(passkey("bob", 40, "Shared")).expect("insert");
        store
            .insert(passkey("alice", 40, "Shared"))
            .expect("insert");
        let owners: Vec<String> = store
            .owners_of(&[40; 4])
            .into_iter()
            .map(|p| p.subject)
            .collect();
        assert_eq!(
            owners,
            vec!["alice".to_owned(), "bob".to_owned(), "charlie".to_owned()],
            "every owner, in the asserted order"
        );
        // And an ownerless row is refused at enrolment.
        let mut ghost = passkey("", 41, "Ghost");
        assert_eq!(store.insert(ghost.clone()), Err(PasskeyRefusal::Unknown));
        ghost.subject = "alice".to_owned();
        assert_eq!(store.insert(ghost), Ok(()));
    }

    /// MUT:passkey-counter-ceiling — an unbounded forward jump is the
    /// re-sync DoS the upstream verifier's ceiling refuses (R1-a4-a S1).
    #[test]
    fn the_counter_ceiling_refuses_an_unbounded_jump() {
        let store = InMemoryPasskeyStore::new();
        store.insert(passkey("alice", 8, "Key")).expect("insert");
        assert_eq!(store.advance_counter("alice", &[8; 4], 1024), Ok(1024));
        assert_eq!(
            store.advance_counter("alice", &[8; 4], 4096),
            Err(PasskeyRefusal::CounterRegression)
        );
    }

    /// MUT:passkey-evidence-gate — a row with no credential id or no COSE
    /// key did not come from a verified ceremony (R1-a4-a S1).
    #[test]
    fn the_roster_refuses_a_row_without_evidence() {
        let store = InMemoryPasskeyStore::new();
        let mut keyless = passkey("alice", 9, "Key");
        keyless.public_key_cose.clear();
        assert_eq!(
            store.insert(keyless),
            Err(PasskeyRefusal::Unknown),
            "no public key = no ceremony"
        );
        let mut idless = passkey("alice", 10, "Key");
        idless.credential_id.clear();
        assert_eq!(store.insert(idless), Err(PasskeyRefusal::Unknown));
    }

    /// MUT:passkey-announced — the announced set and the exclusion list
    /// follow the roster, and the supplement policy does not open accounts.
    #[test]
    fn the_announced_set_and_exclusion_follow_the_roster() {
        let store = InMemoryPasskeyStore::new();
        assert!(announced_factors(&store, "alice").is_empty());
        assert!(exclude_list(&store, "alice").is_empty());

        store.insert(passkey("alice", 1, "A")).expect("insert");
        store.insert(passkey("alice", 2, "B")).expect("insert");
        assert_eq!(announced_factors(&store, "alice"), vec!["fido"]);
        assert_eq!(
            ANNOUNCED_FACTOR, "fido",
            "the FACTOR spelling, not the method id"
        );
        assert_eq!(ANNOUNCED_METHOD, "passkey");
        let excluded = exclude_list(&store, "alice");
        assert_eq!(excluded.len(), 2, "both credentials are excluded");
        assert!(excluded.contains(&passkey("alice", 1, "A").credential_id_b64()));

        assert!(PasskeySupplement::Supplement.announces(1));
        assert!(!PasskeySupplement::Supplement.announces(0));
        // NEITHER posture opens an account with a passkey alone (the ayane
        // header's "never an account creation path") — a tautology here
        // would certify nothing (R1-a4-a).
        assert!(!PasskeySupplement::Supplement.opens_account_with_only_this());
        assert!(!PasskeySupplement::Mandatory.opens_account_with_only_this());
    }

    /// MUT:passkey-refusals-mapped — every refusal answers a vocabulary
    /// member with prose, never a bare string.
    #[test]
    fn every_refusal_maps_to_the_vocabulary() {
        for refusal in [
            PasskeyRefusal::Unknown,
            PasskeyRefusal::AlreadyRegistered,
            PasskeyRefusal::NotEnrolled,
            PasskeyRefusal::CounterRegression,
        ] {
            let error = refusal.error();
            assert!(error.code_path.starts_with("Auth."), "{refusal:?}");
            assert!(!error.prose.is_empty(), "{refusal:?}");
        }
        // The already-enrolled outcome keeps its OWN member (409), not the
        // "ceremony not configured" 501 (R1-a4-a S1).
        let already = PasskeyRefusal::AlreadyRegistered.error();
        assert_eq!(already.code_path, "Auth.PasskeyAlreadyRegistered");
        assert_eq!(already.http_status, 409);
    }
}
