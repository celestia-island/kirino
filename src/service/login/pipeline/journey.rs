//! The pending record: one login in flight, parked between requests.
//!
//! A password sign-in that needs a second factor does not hold a connection
//! open; it parks what it proved under a random token in the host's
//! [`ConsumableStore`](crate::auth::store::ConsumableStore) and hands the
//! token to the client. The store's atomic claim is what makes the token
//! single-use, and its fingerprint keying is what keeps the token itself out
//! of the persisted row. The record is the payload: serializable, secret-free,
//! and enough to rebuild the journey when the client comes back.
//!
//! **Trust.** The record carries the policy and the factors proven so far as
//! data. A pending store is infrastructure of the same trust as a session
//! store — whoever can write it can mint sessions — so the record is not
//! signed. What the pipeline does guarantee is that a record, however it was
//! produced, cannot skip a proof: the journey is rebuilt by replaying every
//! factor it lists into a fresh [`Journey`], and the grant is issued only when
//! the **next** presented factor completes that journey.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::mfa::{AcrScale, Factor, Journey, Policy, Presented};

use super::LoginError;

/// Wrong proofs a pending login tolerates before it is voided.
///
/// Five, the same as the default lockout budget: a client that mistypes a
/// code a few times keeps its token, and a client that is guessing loses it
/// — and, because every wrong proof is also counted by the lockout store, the
/// account with it.
pub const MAX_PENDING_ATTEMPTS: u32 = 5;

/// What a parked journey is for: a sign-in, or a password change that has to
/// pass the second-factor gate before it is written.
///
/// A password change verifies the current password, so under any policy that
/// demands a second factor it is gated exactly like a sign-in — otherwise the
/// change would be the way around the gate: prove the password once, replace
/// it, and never present the factor. The change is parked with the **hash of
/// the new password already computed**, and written only when the journey
/// completes.
///
/// # What the pending store then holds
///
/// [`Self::PasswordChange`] carries the new password's PHC string — never
/// the plaintext, which the pipeline discards as soon as it has hashed it.
/// The hash is an offline-crackable artifact of exactly the kind the user
/// table already holds for every account, at the live Argon2id cost, so a
/// pending store that holds change journeys has the same threat surface as
/// the user table and must be protected the same way (and swept on expiry,
/// which the single-use store's `sweep` does).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum JourneyPurpose {
    /// A sign-in.
    Login,
    /// A password change, to be written when the journey completes.
    PasswordChange {
        /// The new password's PHC hash (Argon2id at the live cost), never
        /// the plaintext.
        new_password_hash: String,
    },
}

/// One journey in flight, parked between the password step and the factor
/// step.
///
/// The fields are private: a host stores and hands back records, it never
/// builds one. The accessors are what a host needs to show an operator who is
/// mid-login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JourneyRecord {
    account: String,
    purpose: JourneyPurpose,
    policy: Policy,
    /// The `amr` so far, in presentation order: the factors proven, named the
    /// way the journey names them (`pwd`, `otp`, `fido`, `recovery`, or a
    /// deployment's own name).
    presented: Vec<String>,
    started_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    hop: Option<String>,
    attempts: u32,
}

impl JourneyRecord {
    /// A record for a journey that has folded `presented` so far.
    pub(super) fn new(
        account: &str,
        purpose: JourneyPurpose,
        policy: &Policy,
        presented: &[String],
        hop: Option<&str>,
        started_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            account: account.to_owned(),
            purpose,
            policy: policy.clone(),
            presented: presented.to_vec(),
            started_at,
            expires_at,
            hop: hop.map(str::to_owned),
            attempts: 0,
        }
    }

    /// The account the journey is for.
    #[must_use]
    pub fn account(&self) -> &str {
        &self.account
    }

    /// What completes the journey: a sign-in, or a password change.
    #[must_use]
    pub fn purpose(&self) -> &JourneyPurpose {
        &self.purpose
    }

    /// The client hop the login started from.
    #[must_use]
    pub fn hop(&self) -> Option<&str> {
        self.hop.as_deref()
    }

    /// Wrong proofs so far.
    #[must_use]
    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// When the login started: the `auth_time` a completed journey reports.
    #[must_use]
    pub fn started_at(&self) -> DateTime<Utc> {
        self.started_at
    }

    /// When the pending login stops being claimable.
    #[must_use]
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// Whether the record is past its expiry at `now`.
    ///
    /// The store's `claim` already refuses an expired token; this is the
    /// pipeline's own check, so a store that does not enforce expiry still
    /// cannot hand out an old record.
    pub(super) fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }

    /// The same login with one more wrong proof counted.
    pub(super) fn with_attempts(&self, attempts: u32) -> Self {
        Self {
            attempts,
            ..self.clone()
        }
    }

    /// The same login, having also proven whatever `journey` has folded in
    /// since. The expiry does not move: a retry never lengthens the window.
    pub(super) fn with_progress(&self, journey: &Journey) -> Self {
        Self {
            presented: journey.amr().to_vec(),
            ..self.clone()
        }
    }

    /// Rebuild the journey by replaying every factor the record says was
    /// proven.
    ///
    /// A record whose factors cannot be replayed into its own policy — a
    /// repeat, a factor the policy refuses — or whose replay already completes
    /// the journey is refused as [`LoginError::InvalidPending`]: a pending
    /// login is by definition one with something still outstanding, so
    /// whatever wrote it, it is not a login this pipeline parked. Refusing it
    /// here means no factor proof is ever verified against a record that
    /// could not have been live.
    pub(super) fn rebuild(&self, scale: &AcrScale) -> Result<Journey, LoginError> {
        let mut journey = Journey::start(self.policy.clone(), self.started_at);
        for name in &self.presented {
            let presented = presented_from_amr(name);
            journey
                .verify(presented, scale)
                .map_err(|_| LoginError::InvalidPending)?;
        }
        if journey.is_complete() {
            return Err(LoginError::InvalidPending);
        }
        Ok(journey)
    }
}

/// The `amr` name a presented factor is recorded under.
pub(super) fn amr_of(presented: &Presented) -> &str {
    match presented {
        Presented::Password => Factor::Password.amr(),
        Presented::Otp => Factor::Otp.amr(),
        Presented::Fido => Factor::Fido.amr(),
        Presented::Other(name) => name.as_str(),
        Presented::Recovery => "recovery",
    }
}

/// The factor an `amr` name records. The reverse of [`amr_of`]: a name the
/// journey reserves maps to its factor, anything else to the deployment's own.
fn presented_from_amr(name: &str) -> Presented {
    match name {
        "pwd" => Presented::Password,
        "otp" => Presented::Otp,
        "fido" => Presented::Fido,
        "recovery" => Presented::Recovery,
        other => Presented::Other(other.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    fn scale() -> AcrScale {
        AcrScale::declared([
            ("urn:c:1fa", vec![Factor::Password]),
            ("urn:c:2fa", vec![Factor::Password, Factor::Otp]),
        ])
        .unwrap()
    }

    fn record(presented: &[&str], policy: Policy) -> JourneyRecord {
        let now = Utc::now();
        let presented: Vec<String> = presented.iter().map(|s| (*s).to_owned()).collect();
        JourneyRecord::new(
            "alice",
            JourneyPurpose::Login,
            &policy,
            &presented,
            Some("192.0.2.10"),
            now,
            now + Duration::seconds(300),
        )
    }

    /// A password-change record carries its purpose — and with it only the
    /// new password's hash — through every re-park and through serialization;
    /// the type has no field that could hold the plaintext.
    #[test]
    fn a_password_change_record_keeps_its_purpose_through_every_re_park() {
        let hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA";
        let mut r = record(
            &["pwd"],
            Policy::all([Factor::Password, Factor::Otp, Factor::Fido]).unwrap(),
        );
        r = JourneyRecord {
            purpose: JourneyPurpose::PasswordChange {
                new_password_hash: hash.to_owned(),
            },
            ..r
        };
        let mut journey = r.rebuild(&scale()).unwrap();
        journey.verify(Presented::Otp, &scale()).unwrap();
        let re_parked = r.with_progress(&journey).with_attempts(1);
        assert_eq!(
            re_parked.purpose(),
            &JourneyPurpose::PasswordChange {
                new_password_hash: hash.to_owned()
            }
        );
        let json = serde_json::to_string(&re_parked).unwrap();
        assert!(
            json.contains(hash),
            "the hash travels, the password does not"
        );
        assert_eq!(
            serde_json::from_str::<JourneyRecord>(&json).unwrap(),
            re_parked
        );
    }

    #[test]
    fn a_record_round_trips_through_serialization() {
        let r = record(
            &["pwd"],
            Policy::all([Factor::Password, Factor::Otp]).unwrap(),
        );
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<JourneyRecord>(&json).unwrap(), r);
        assert_eq!(r.account(), "alice");
        assert_eq!(r.hop(), Some("192.0.2.10"));
        assert_eq!(r.attempts(), 0);
    }

    #[test]
    fn a_record_rebuilds_its_journey_and_the_next_factor_completes_it() {
        let r = record(
            &["pwd"],
            Policy::all([Factor::Password, Factor::Otp]).unwrap(),
        );
        let mut journey = r.rebuild(&scale()).unwrap();
        assert_eq!(journey.amr(), &["pwd".to_owned()]);
        assert!(matches!(
            journey.verify(Presented::Otp, &scale()).unwrap(),
            crate::auth::mfa::FactorOutcome::Done { .. }
        ));
    }

    /// A record is replayed, never trusted: one that says the journey is
    /// already complete cannot be used to grant anything, and one that lists a
    /// factor twice is refused outright.
    #[test]
    fn a_record_that_cannot_be_replayed_is_refused() {
        let complete = record(&["pwd"], Policy::all([Factor::Password]).unwrap());
        assert!(matches!(
            complete.rebuild(&scale()),
            Err(LoginError::InvalidPending)
        ));
        let repeated = record(
            &["pwd", "pwd"],
            Policy::all([Factor::Password, Factor::Otp]).unwrap(),
        );
        assert!(matches!(
            repeated.rebuild(&scale()),
            Err(LoginError::InvalidPending)
        ));
        let alien = record(
            &["sms"],
            Policy::all([Factor::Password, Factor::Otp]).unwrap(),
        );
        // An unknown "other" factor is recorded but satisfies nothing, so the
        // rebuild succeeds — and still leaves otp outstanding.
        let mut journey = alien.rebuild(&scale()).unwrap();
        assert!(matches!(
            journey.verify(Presented::Password, &scale()).unwrap(),
            crate::auth::mfa::FactorOutcome::NeedMore(_)
        ));
    }

    /// Every factor a journey can record has a **non-empty** `amr` name, so
    /// no grant path can hand a host an empty proof list by construction.
    ///
    /// This is the decision of 2026-12-07 spelled as a property of the one
    /// function the pipeline uses: whatever a client presents, the name
    /// written is a non-empty string. An empty list would tell the
    /// security-label gate "the host did not write the claim" when in fact the
    /// pipeline granted — the two states must not be reachable from each
    /// other.
    ///
    /// MUT:amr-name-empty (returning `""` for any arm) reds the assertion for
    /// that arm.
    #[test]
    fn every_presented_factor_has_a_non_empty_amr_name() {
        for presented in [
            Presented::Password,
            Presented::Otp,
            Presented::Fido,
            Presented::Recovery,
            Presented::Other("hwk".into()),
        ] {
            let name = amr_of(&presented);
            assert!(
                !name.is_empty(),
                "{presented:?} must be recorded under a non-empty `amr` name"
            );
        }
        // The three canonical factors, spelled exactly as the journey writes
        // them, so a rename reds here rather than in a consumer.
        assert_eq!(amr_of(&Presented::Password), "pwd");
        assert_eq!(amr_of(&Presented::Otp), "otp");
        assert_eq!(amr_of(&Presented::Fido), "fido");
        assert_eq!(amr_of(&Presented::Recovery), "recovery");
    }

    #[test]
    fn amr_names_and_factors_are_each_others_inverse() {
        for presented in [
            Presented::Password,
            Presented::Otp,
            Presented::Fido,
            Presented::Recovery,
            Presented::Other("hwk".into()),
        ] {
            let back = presented_from_amr(amr_of(&presented));
            assert_eq!(amr_of(&back), amr_of(&presented));
        }
    }

    #[test]
    fn progress_and_attempts_keep_the_original_window() {
        let r = record(
            &["pwd"],
            Policy::all([Factor::Password, Factor::Otp, Factor::Fido]).unwrap(),
        );
        let later = JourneyRecord::with_attempts(&r, 3);
        assert_eq!(later.attempts(), 3);
        assert_eq!(later.expires_at(), r.expires_at());
        let mut journey = r.rebuild(&scale()).unwrap();
        journey.verify(Presented::Otp, &scale()).unwrap();
        let progressed = r.with_progress(&journey);
        assert_eq!(progressed.presented, vec!["pwd", "otp"]);
        assert_eq!(progressed.expires_at(), r.expires_at());
    }
}
