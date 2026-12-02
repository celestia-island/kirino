//! What the pipeline tells the audit sink.
//!
//! Every event is a fact about a sign-in attempt that is worth keeping: what
//! was refused, what was required, what was granted. Two rules shape the type:
//!
//! - **No secrets.** No variant carries a password, a factor proof or a
//!   pending token — not even partially, not even hashed. An account name, a
//!   client hop, an `amr` list and a reason are the whole vocabulary, so a sink
//!   may write the serialized form straight into a table or a log without a
//!   redaction pass. (The pipeline's tests serialize every event a full login
//!   produces and assert the secrets are absent.)
//! - **No oracle.** A refused password is one event whether the account exists
//!   or not, mirroring the one error the client sees.

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::{auth::mfa::Factor, rbac::policy::PasswordChangeReason};

/// One auditable fact about a sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LoginEvent {
    /// A password was refused: unknown account or wrong secret, one event.
    PasswordRejected {
        /// The account name as presented, not normalized.
        account: String,
        /// The client hop the attempt came from, when the host has one.
        hop: Option<String>,
    },
    /// The account is blocked until `until`.
    AccountLocked {
        /// The account name as presented.
        account: String,
        /// When the block ends.
        until: DateTime<Utc>,
    },
    /// The password was right but may not be used for anything but a change.
    PasswordChangeRequired {
        /// The account name as presented.
        account: String,
        /// Why: still the bootstrap password, or past its maximum age.
        reason: PasswordChangeReason,
    },
    /// The instance requires a factor this account has not enrolled.
    EnrollmentRequired {
        /// The account name as presented.
        account: String,
        /// The factors the policy asks for and the account lacks.
        missing: Vec<Factor>,
    },
    /// The password was accepted; one or more factors are still outstanding.
    FactorRequired {
        /// The account name as presented.
        account: String,
        /// What the client must still present.
        missing: Vec<Factor>,
    },
    /// A factor proof was refused by the host's verifier.
    FactorRejected {
        /// The account name as presented.
        account: String,
        /// The `amr` name of the factor that was attempted.
        method: String,
    },
    /// A pending token was unknown, expired, spent, or voided after too many
    /// wrong proofs. The account is known only when the token was.
    PendingRejected {
        /// The account, when the token resolved to one.
        account: Option<String>,
        /// The client hop the attempt came from.
        hop: Option<String>,
    },
    /// A pending token was presented from a different client hop than the one
    /// that started the login.
    PendingHopMismatch {
        /// The account the token belongs to.
        account: String,
        /// The hop the attempt came from.
        hop: Option<String>,
    },
    /// A sign-in completed: every factor the policy asked for was proven.
    Granted {
        /// The account name as presented.
        account: String,
        /// The methods proven, most recent last.
        amr: Vec<String>,
        /// The `acr` class the deployment's scale awarded, if any.
        acr: Option<String>,
    },
    /// The current password given to a change was refused.
    PasswordChangeRejected {
        /// The account name as presented.
        account: String,
    },
    /// The password was changed and the new state recorded.
    PasswordChanged {
        /// The account name as presented.
        account: String,
    },
    /// An account with no recorded password state was adopted under the
    /// deployment's legacy rule and the adoption written back. Recorded so
    /// the compliance trail says which accounts have an age the system only
    /// guessed at.
    LegacyPasswordAdopted {
        /// The account name as presented.
        account: String,
    },
}

impl LoginEvent {
    /// A stable name for the variant, for a sink that files by kind.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::PasswordRejected { .. } => "password_rejected",
            Self::AccountLocked { .. } => "account_locked",
            Self::PasswordChangeRequired { .. } => "password_change_required",
            Self::EnrollmentRequired { .. } => "enrollment_required",
            Self::FactorRequired { .. } => "factor_required",
            Self::FactorRejected { .. } => "factor_rejected",
            Self::PendingRejected { .. } => "pending_rejected",
            Self::PendingHopMismatch { .. } => "pending_hop_mismatch",
            Self::Granted { .. } => "granted",
            Self::PasswordChangeRejected { .. } => "password_change_rejected",
            Self::PasswordChanged { .. } => "password_changed",
            Self::LegacyPasswordAdopted { .. } => "legacy_password_adopted",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_variant_serializes_under_its_own_tag() {
        let now = Utc::now();
        let account = || "alice".to_owned();
        let events = [
            LoginEvent::PasswordRejected {
                account: account(),
                hop: None,
            },
            LoginEvent::AccountLocked {
                account: account(),
                until: now,
            },
            LoginEvent::PasswordChangeRequired {
                account: account(),
                reason: PasswordChangeReason::InitialPassword,
            },
            LoginEvent::EnrollmentRequired {
                account: account(),
                missing: vec![Factor::Otp],
            },
            LoginEvent::FactorRequired {
                account: account(),
                missing: vec![Factor::Otp, Factor::Fido],
            },
            LoginEvent::FactorRejected {
                account: account(),
                method: "otp".to_owned(),
            },
            LoginEvent::PendingRejected {
                account: None,
                hop: Some("192.0.2.10".to_owned()),
            },
            LoginEvent::PendingHopMismatch {
                account: account(),
                hop: Some("192.0.2.20".to_owned()),
            },
            LoginEvent::Granted {
                account: account(),
                amr: vec!["pwd".to_owned(), "otp".to_owned()],
                acr: Some("urn:c:2fa".to_owned()),
            },
            LoginEvent::PasswordChangeRejected { account: account() },
            LoginEvent::PasswordChanged { account: account() },
            LoginEvent::LegacyPasswordAdopted { account: account() },
        ];
        for event in &events {
            let json = serde_json::to_string(event).unwrap();
            assert!(
                json.contains(&format!(r#""event":"{}""#, event.kind())),
                "{json} must carry its kind {:?}",
                event.kind()
            );
        }
    }
}
