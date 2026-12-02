//! The login pipeline: where kirino's login-time policies become an execution
//! path.
//!
//! The policies were all here already — [`Policy`](crate::auth::mfa::Policy)
//! and [`Journey`](crate::auth::mfa::Journey) for second factors,
//! [`PasswordPolicy`](crate::rbac::policy::PasswordPolicy) for expiry and
//! first-login rotation, the fixed-window lockout — but each was a pure
//! decision function with no caller inside kirino, so every consuming service
//! hand-wrote its own sequence and the three of them drifted. This module is
//! the sequence, written once:
//!
//! ```mermaid
//! flowchart LR
//!   L["1 lockout.status"] --> V["2 verify_password"]
//!   V -->|refused| F["3 record_failure<br/>InvalidCredentials"]
//!   V -->|verified| S["4 PasswordState<br/>change_requirement"]
//!   S --> C["PasswordChangeRequired"]
//!   S --> M["5 MFA gate<br/>Policy / Journey"]
//!   M --> N["NeedsFactor<br/>pending token"]
//!   N -.->|complete_login| G
//!   M --> G["6 lockout.clear<br/>Granted"]
//! ```
//!
//! The pipeline does the policy and never the storage or the cryptography: a
//! host supplies four [ports](self::ports) — [`CredentialVerifier`] (its user
//! table), [`FactorSource`] (its `mfa_factors` table and verifiers),
//! [`LockoutStore`] (a table or Redis, so a lockout outlives the process and
//! counts across replicas) and [`LoginAuditSink`] — plus the two stores kirino
//! already had a trait for, [`PasswordStateStore`] and the pending
//! [`ConsumableStore`](crate::auth::store::ConsumableStore). With the ports in
//! place a downstream does not re-implement MFA, expiry or lockout; it writes
//! a few lines of adapter per table and inherits every rule change.
//!
//! # What the host still does
//!
//! - **Issues the session.** [`LoginOutcome::Granted`] carries `amr` / `acr`;
//!   minting the token, binding a server-side session and revoking sessions on a
//!   password change are the host's.
//! - **Restricts the change-only session.** [`LoginOutcome::PasswordChangeRequired`]
//!   means the password was right and nothing else is allowed: whatever
//!   session the host mints for it must reach the change-password endpoint
//!   and nothing else.
//! - **Verifies factors for real.** TOTP against the secret *and* the replay
//!   guard, WebAuthn assertions, one-time codes against the sender — all in
//!   [`FactorSource::verify_factor`]. The pipeline trusts a `true` and only
//!   decides what it means for the policy.
//!
//! # Secrets
//!
//! The pipeline logs nothing itself and audits through [`LoginEvent`], which
//! by construction carries no password, proof or token. A pending token is
//! 256 bits from the OS RNG and is parked under its
//! [fingerprint](crate::auth::store::fingerprint) by the store, never in
//! plain.

pub mod events;
pub mod journey;
pub mod ports;

use chrono::{DateTime, Duration, Utc};
use rand::RngExt;
use std::sync::Arc;

use thiserror::Error;

use self::journey::amr_of;
pub use self::{
    events::LoginEvent,
    journey::{JourneyRecord, MAX_PENDING_ATTEMPTS},
    ports::{
        CredentialVerdict, CredentialVerifier, FactorSource, LoginAuditSink, MemoryLoginAuditSink,
        NoopLoginAuditSink,
    },
};
pub use super::lockout::{InMemoryLockoutStore, LockKey, LockStatus, LockoutPolicy, LockoutStore};
pub use crate::auth::mfa::{AcrScale, Factor, Policy, Presented};
use crate::{
    auth::{
        mfa::{FactorOutcome as JourneyOutcome, Journey, JourneyError},
        passport::static_password::{hash_password, verify_password, DUMMY_HASH},
        store::{Claim, ConsumableStore},
    },
    error::KirinoError,
    rbac::policy::{
        InMemoryPasswordStateStore, PasswordChangeReason, PasswordPolicy, PasswordState,
        PasswordStateStore,
    },
    service::login::validate_password,
};

/// How an account with no recorded [`PasswordState`] is adopted.
///
/// `Ok(None)` from the [`PasswordStateStore`] is the "predates the tracking"
/// case; the pipeline does not guess, the deployment says: a closure of the
/// account and the current instant. The default adopts as
/// [`PasswordState::rotated`]`(now)` — no mass lockout, and the age clock
/// starts at the account's first tracked login. A deployment that wants a
/// one-off forced rotation of every legacy account adopts as
/// [`PasswordState::initial`]`(now)` instead. A deployment that can justify
/// the age from its own rows (a `created_at` column) does better still: it
/// answers from its store and never reaches this rule.
pub type LegacyPasswordState = Arc<dyn Fn(&str, DateTime<Utc>) -> PasswordState + Send + Sync>;

/// Whether, and how strictly, a second factor is demanded of a sign-in.
///
/// An instance-level setting: the three values are the three deployments the
/// family runs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MfaRequirement {
    /// The password alone signs in. The password-only journey is still run,
    /// so the `amr` / `acr` shape of every grant is the same.
    Off,
    /// An account that has enrolled any factor must present one; an account
    /// with none signs in with the password alone. The policy is "any one of
    /// the account's enabled factors".
    WhenEnrolled,
    /// Every account must satisfy this policy, whether enrolled or not. An
    /// account that holds no factor able to satisfy it is refused with
    /// [`LoginOutcome::NeedsEnrollment`] — never silently waved through, and
    /// never left unable to sign in once it enrolls.
    Required(Policy),
}

/// Which attempts share a lockout bucket.
///
/// The `hop` a caller passes is always recorded in the pending record and
/// checked at the factor step; this setting says whether it also scopes the
/// lockout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LockoutScope {
    /// One bucket per account, whatever the client. The default, and the
    /// kirino `LoginRateLimiter` rule.
    #[default]
    Account,
    /// One bucket per (client hop, account) — a deployment that counts each
    /// client's attempts separately. With no hop the bucket is the account's.
    AccountAndHop,
}

/// How one password sign-in ended.
///
/// Exactly one of these is a grant. Every other variant is a stop the host
/// must act on, and none of them is an error in the `Err` sense: they are
/// answers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoginOutcome {
    /// The policy is satisfied; the host issues a session with these claims.
    Granted {
        /// The methods proven, most recent last.
        amr: Vec<String>,
        /// The class the deployment's [`AcrScale`] awarded, if it declared one.
        acr: Option<String>,
    },
    /// The password was right and a second factor is outstanding. The host
    /// hands `pending_token` to the client and calls
    /// [`LoginPipeline::complete_login`] with the proof.
    NeedsFactor {
        /// The single-use token under which the login is parked.
        pending_token: String,
        /// What the client must still present.
        missing: Vec<Factor>,
    },
    /// The instance requires a factor this account has not enrolled.
    NeedsEnrollment {
        /// What the account must enroll in before it can sign in.
        missing: Vec<Factor>,
    },
    /// The password was right but may be used for nothing but a change.
    PasswordChangeRequired {
        /// Why: still the bootstrap password, or past its maximum age.
        reason: PasswordChangeReason,
    },
    /// The account is blocked; nothing was verified.
    Locked {
        /// When the block ends.
        until: DateTime<Utc>,
    },
}

/// How one factor step ended. Both variants name the account the parked
/// login was for: the host hands the pipeline an opaque token and gets back
/// who to issue a session to, without keeping a token-to-account map of its
/// own.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FactorOutcome {
    /// Every factor the policy asked for is proven; the host issues a session.
    Granted {
        /// The account the sign-in was for.
        account: String,
        /// The methods proven, most recent last.
        amr: Vec<String>,
        /// The class the deployment's [`AcrScale`] awarded, if it declared one.
        acr: Option<String>,
    },
    /// The factor was accepted and more is needed. The token the client held
    /// is spent; **`pending_token` is a new one**.
    NeedMore {
        /// The account the sign-in is for.
        account: String,
        /// The new single-use token.
        pending_token: String,
        /// What is still outstanding.
        missing: Vec<Factor>,
    },
}

/// Why the pipeline refused to answer with an outcome.
///
/// Refusals that are answers about the sign-in are variants of the outcome
/// types; this is for the cases where there is nothing to report except
/// "no": a wrong secret, a bad pending token, a port that failed. The variants
/// are typed so a host can map each to its own wire error, and
/// [`InvalidCredentials`](Self::InvalidCredentials) covers both "no such
/// account" and "wrong password" with one spelling on purpose.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LoginError {
    /// The secret is wrong, or the account does not exist. One variant for
    /// both: which one it was is nobody's business but the audit sink's, and
    /// the audit sink is told the same single thing.
    #[error("authentication failed")]
    InvalidCredentials,
    /// The factor proof was refused by the host's verifier, or the journey
    /// cannot use it (a factor already presented, one the policy refuses).
    #[error("the second factor is not valid")]
    InvalidFactor,
    /// The pending token is unknown, expired, already spent, voided after too
    /// many wrong proofs, presented from another client hop, or names a
    /// journey that cannot be continued. One variant: which one it was is not
    /// told apart, for the same reason a consumed credential is not.
    #[error("the pending login is not valid")]
    InvalidPending,
    /// The account is blocked; a step other than the password step found it.
    #[error("too many login attempts")]
    Locked {
        /// When the block ends.
        until: DateTime<Utc>,
    },
    /// The new password does not meet the kernel's strength rules.
    #[error("the new password is not acceptable: {0}")]
    WeakPassword(String),
    /// A port failed. Fail-closed: the sign-in is refused, never waved
    /// through on an unreachable store.
    #[error(transparent)]
    Port(#[from] anyhow::Error),
}

/// The MFA setting and the ports it needs.
#[derive(Clone)]
struct MfaConfig {
    requirement: MfaRequirement,
    factors: Arc<dyn FactorSource>,
    pending: Arc<dyn ConsumableStore<JourneyRecord>>,
    ttl: Duration,
}

/// Runs one sign-in through every login-time policy. Build one with
/// [`LoginPipeline::builder`].
///
/// Cheap to build and to clone: every field is an `Arc` or a `Copy`, so a
/// host builds one at start-up, or one per request from its settings — the
/// ports are shared either way. Two pipelines over one [`LockoutStore`] and
/// one pending store are two replicas of one deployment.
#[derive(Clone)]
pub struct LoginPipeline {
    credentials: Arc<dyn CredentialVerifier>,
    password_policy: PasswordPolicy,
    password_states: Arc<dyn PasswordStateStore>,
    legacy_password_state: LegacyPasswordState,
    lockout: Arc<dyn LockoutStore>,
    lockout_policy: LockoutPolicy,
    lockout_scope: LockoutScope,
    mfa: Option<MfaConfig>,
    acr_scale: AcrScale,
    audit: Arc<dyn LoginAuditSink>,
    /// The journey of a sign-in with no second factor: `all([Password])`,
    /// run for its `amr` / `acr` so every grant has the same shape.
    password_only: Policy,
}

/// Builder for [`LoginPipeline`]. Every item has the default the type's
/// documentation states; the credential verifier is the one port with no
/// default and is taken by [`LoginPipeline::builder`] itself.
#[derive(Clone)]
pub struct LoginPipelineBuilder {
    credentials: Arc<dyn CredentialVerifier>,
    password_policy: PasswordPolicy,
    password_states: Arc<dyn PasswordStateStore>,
    legacy_password_state: LegacyPasswordState,
    lockout: Arc<dyn LockoutStore>,
    lockout_policy: LockoutPolicy,
    lockout_scope: LockoutScope,
    mfa: Option<MfaConfig>,
    acr_scale: Option<AcrScale>,
    audit: Arc<dyn LoginAuditSink>,
}

impl LoginPipeline {
    /// A builder over `credentials`, the port that reads the user table.
    #[must_use]
    pub fn builder(credentials: Arc<dyn CredentialVerifier>) -> LoginPipelineBuilder {
        LoginPipelineBuilder {
            credentials,
            // Product default of `PasswordPolicy`: the bootstrap rule on, no
            // expiry. Safe with the default adoption rule below, which never
            // marks an account `initial`, so no account is forced into a
            // change it did not opt into.
            password_policy: PasswordPolicy::default(),
            password_states: Arc::new(InMemoryPasswordStateStore::new()),
            legacy_password_state: Arc::new(|_account, now| PasswordState::rotated(now)),
            lockout: Arc::new(InMemoryLockoutStore::new()),
            // Login: 5 failures per 300 s, then a 900 s lockout — the numbers
            // `AuthService::new` has always used.
            lockout_policy: LockoutPolicy::new(5, 300, 900),
            lockout_scope: LockoutScope::Account,
            mfa: None,
            acr_scale: None,
            audit: Arc::new(NoopLoginAuditSink),
        }
    }

    /// The lockout numbers in force.
    #[must_use]
    pub fn lockout_policy(&self) -> LockoutPolicy {
        self.lockout_policy
    }

    /// The password policy in force.
    #[must_use]
    pub fn password_policy(&self) -> PasswordPolicy {
        self.password_policy
    }

    /// The MFA requirement in force.
    #[must_use]
    pub fn mfa_requirement(&self) -> MfaRequirement {
        match &self.mfa {
            None => MfaRequirement::Off,
            Some(config) => config.requirement.clone(),
        }
    }

    fn lock_key(&self, account: &str, hop: Option<&str>) -> LockKey {
        match (self.lockout_scope, hop) {
            (LockoutScope::AccountAndHop, Some(hop)) => LockKey::scoped(hop, account),
            _ => LockKey::account(account),
        }
    }

    /// Run one password sign-in through every login-time policy.
    ///
    /// The order is the threat model, and each step is pinned by a test:
    ///
    /// 1. **Lockout first.** [`LockoutStore::status`]. A blocked account is
    ///    refused before any credential is read, hashed or compared, so a
    ///    block costs an attacker nothing to probe and a legitimate user gets
    ///    a plain answer: [`LoginOutcome::Locked`].
    /// 2. **Verify.** [`CredentialVerifier::verify_password`]. An unknown
    ///    account is answered by paying one full Argon2id against
    ///    [`DUMMY_HASH`] *here* — the host's verifier is not asked to, so it
    ///    is never paid twice — and the unknown path costs what the
    ///    wrong-password path costs.
    /// 3. **Count the failure.** Any refusal records one failure against the
    ///    lockout key. If that record finds the key *already* blocked (a
    ///    racing replica closed the window first) the answer is
    ///    [`LoginOutcome::Locked`]; otherwise it is
    ///    [`LoginError::InvalidCredentials`] — one error for "no such
    ///    account" and "wrong password" alike, and one audit event. The
    ///    attempt that *reaches* the limit is still a plain refusal; the block
    ///    is observed by the next call, exactly as the in-process limiter has
    ///    always answered.
    /// 4. **Password state.** The recorded [`PasswordState`] — or, for an
    ///    account with none, what `legacy_password_state` adopts it as — is
    ///    asked [`PasswordPolicy::change_requirement`]. `Some(reason)` is
    ///    [`LoginOutcome::PasswordChangeRequired`]: the host must answer it
    ///    with a session that can do nothing but change the password. An
    ///    adoption is written back once the password is found acceptable, so
    ///    the next replica reads the same state.
    /// 5. **MFA gate.** The [`MfaRequirement`] is resolved against the
    ///    account's enabled factors and a [`Journey`] is started with the
    ///    password folded in. Factors still outstanding are
    ///    [`LoginOutcome::NeedsFactor`], parked under a fresh token; an
    ///    account that cannot meet a `Required` policy is
    ///    [`LoginOutcome::NeedsEnrollment`].
    /// 6. **Clear, then grant.** Only when every factor is proven — here, or
    ///    in [`complete_login`](Self::complete_login) — is the lockout
    ///    [`LockoutStore::clear`]ed. Never after the password alone: an
    ///    attacker who guesses a password must not reset the counter with it.
    ///
    /// `account` is passed to every port exactly as given; the host decides
    /// what its canonical spelling is. `hop` is the client's hop (an address,
    /// a device id) and is recorded in the pending record so the factor step
    /// can refuse a token presented from elsewhere.
    ///
    /// # Errors
    ///
    /// [`LoginError::InvalidCredentials`] for a refused secret;
    /// [`LoginError::Port`] when a port fails, in which case the sign-in is
    /// refused rather than guessed at.
    pub async fn password_login(
        &self,
        account: &str,
        secret: &str,
        hop: Option<&str>,
    ) -> Result<LoginOutcome, LoginError> {
        let now = Utc::now();
        let key = self.lock_key(account, hop);

        // 1. A blocked account is refused before any credential work.
        if let LockStatus::LockedUntil(until) = self.lockout.status(&key).await? {
            self.audit(LoginEvent::AccountLocked {
                account: account.to_owned(),
                until,
            })
            .await;
            return Ok(LoginOutcome::Locked { until });
        }

        // 2. Verify.
        let verdict = self.credentials.verify_password(account, secret).await?;

        // 3. Count the failure, with one answer for every kind of refusal.
        if verdict != CredentialVerdict::Verified {
            if verdict == CredentialVerdict::UnknownAccount {
                self.pay_dummy_cost(secret).await;
            }
            if let LockStatus::LockedUntil(until) = self
                .lockout
                .record_failure(&key, &self.lockout_policy, now)
                .await?
            {
                self.audit(LoginEvent::AccountLocked {
                    account: account.to_owned(),
                    until,
                })
                .await;
                return Ok(LoginOutcome::Locked { until });
            }
            self.audit(LoginEvent::PasswordRejected {
                account: account.to_owned(),
                hop: hop.map(str::to_owned),
            })
            .await;
            return Err(LoginError::InvalidCredentials);
        }

        // 4. Password state.
        let stored = self.password_states.get(account).await?;
        let state = match stored {
            Some(state) => state,
            None => (self.legacy_password_state)(account, now),
        };
        if let Some(reason) = self.password_policy.change_requirement(&state, now) {
            self.audit(LoginEvent::PasswordChangeRequired {
                account: account.to_owned(),
                reason,
            })
            .await;
            return Ok(LoginOutcome::PasswordChangeRequired { reason });
        }
        if stored.is_none() {
            self.password_states.put(account, state).await?;
        }

        // 5. MFA gate.
        let policy = match self.resolve_mfa(account).await? {
            ResolvedMfa::Enroll(missing) => {
                self.audit(LoginEvent::EnrollmentRequired {
                    account: account.to_owned(),
                    missing: missing.clone(),
                })
                .await;
                return Ok(LoginOutcome::NeedsEnrollment { missing });
            }
            ResolvedMfa::Need(policy) => policy,
            ResolvedMfa::Off => self.password_only.clone(),
        };
        let mut journey = Journey::start(policy.clone(), now);
        let step = journey
            .verify(Presented::Password, &self.acr_scale)
            .map_err(|e| {
                LoginError::Port(anyhow::anyhow!("the MFA policy cannot be started: {e}"))
            })?;

        // 6. Clear, then grant — or park what is still outstanding.
        match step {
            JourneyOutcome::Done { amr, acr } => {
                self.clear_and_record_grant(account, &key, &amr, &acr)
                    .await?;
                Ok(LoginOutcome::Granted { amr, acr })
            }
            JourneyOutcome::NeedMore(missing) => {
                let mfa = self.mfa.as_ref().ok_or_else(|| {
                    LoginError::Port(anyhow::anyhow!(
                        "a password-only journey reported factors outstanding"
                    ))
                })?;
                let expires_at = now + mfa.ttl;
                let record =
                    JourneyRecord::new(account, &policy, journey.amr(), hop, now, expires_at);
                let token = new_pending_token();
                mfa.pending.put(&token, record, expires_at, now).await?;
                self.audit(LoginEvent::FactorRequired {
                    account: account.to_owned(),
                    missing: missing.clone(),
                })
                .await;
                Ok(LoginOutcome::NeedsFactor {
                    pending_token: token,
                    missing,
                })
            }
        }
    }

    /// Finish a sign-in that needs a factor: fold one presented factor into
    /// the parked journey.
    ///
    /// The order:
    ///
    /// 1. **Claim.** The pending token is claimed from the store, which is
    ///    what makes it single-use: a second presentation of the same token,
    ///    by anyone, is [`LoginError::InvalidPending`]. The claim happens
    ///    *first*, so a token is spent by the attempt that presents it, not
    ///    by the one that happens to win a race later.
    /// 2. **Expiry and hop.** The record must not be past its expiry and must
    ///    have been started from the same `hop`. A mismatch is refused and —
    ///    having been claimed — the token is burned: a token lifted from one
    ///    client cannot be retried from the right one afterwards.
    /// 3. **Lockout.** A blocked account is refused here too, so the factor
    ///    step is never a way around a lock.
    /// 4. **Verify the factor.** [`FactorSource::verify_factor`] does the
    ///    real check. A refused proof is [`LoginError::InvalidFactor`] and
    ///    counts against the lockout — otherwise an attacker holding the
    ///    password could buy unlimited factor guesses by starting a fresh
    ///    login each time — **and does not consume the pending login**: the
    ///    record is re-parked under the same token with one more attempt, up
    ///    to [`MAX_PENDING_ATTEMPTS`], after which it is voided and the next
    ///    presentation of the token is simply unknown.
    /// 5. **Fold.** [`Journey::verify`] decides what the proven factor means
    ///    for the policy. Done is cleared and granted (step 6 of
    ///    [`password_login`](Self::password_login)); still outstanding is
    ///    [`FactorOutcome::NeedMore`] under a **new** token — the old one is
    ///    spent.
    ///
    /// # Errors
    ///
    /// [`LoginError::InvalidPending`], [`LoginError::InvalidFactor`],
    /// [`LoginError::Locked`], or [`LoginError::Port`].
    pub async fn complete_login(
        &self,
        pending_token: &str,
        factor: &Presented,
        proof: &str,
        hop: Option<&str>,
    ) -> Result<FactorOutcome, LoginError> {
        let now = Utc::now();
        let Some(mfa) = &self.mfa else {
            return Err(LoginError::InvalidPending);
        };

        // 1. Claim: single use from this point on.
        let Claim::Won(record) = mfa.pending.claim(pending_token, now).await? else {
            self.audit(LoginEvent::PendingRejected {
                account: None,
                hop: hop.map(str::to_owned),
            })
            .await;
            return Err(LoginError::InvalidPending);
        };
        let account = record.account().to_owned();

        // 2. Expiry and hop. The token is already spent.
        if record.is_expired(now) {
            self.audit(LoginEvent::PendingRejected {
                account: Some(account),
                hop: hop.map(str::to_owned),
            })
            .await;
            return Err(LoginError::InvalidPending);
        }
        if record.hop() != hop {
            self.audit(LoginEvent::PendingHopMismatch {
                account,
                hop: hop.map(str::to_owned),
            })
            .await;
            return Err(LoginError::InvalidPending);
        }

        // 3. Lockout.
        let key = self.lock_key(&account, hop);
        if let LockStatus::LockedUntil(until) = self.lockout.status(&key).await? {
            self.audit(LoginEvent::AccountLocked { account, until })
                .await;
            return Err(LoginError::Locked { until });
        }

        // 4. Verify the factor; a refusal re-parks rather than consumes.
        let proven = mfa.factors.verify_factor(&account, factor, proof).await?;
        if !proven {
            self.audit(LoginEvent::FactorRejected {
                account: account.clone(),
                method: amr_of(factor).to_owned(),
            })
            .await;
            self.lockout
                .record_failure(&key, &self.lockout_policy, now)
                .await?;
            if record.attempts() + 1 >= MAX_PENDING_ATTEMPTS {
                return Err(LoginError::InvalidFactor);
            }
            let record = record.with_attempts(record.attempts() + 1);
            let expires_at = record.expires_at();
            mfa.pending
                .put(pending_token, record, expires_at, now)
                .await?;
            return Err(LoginError::InvalidFactor);
        }

        // 5. Fold.
        let mut journey = record.rebuild(&self.acr_scale)?;
        match journey.verify(factor.clone(), &self.acr_scale) {
            Ok(JourneyOutcome::Done { amr, acr }) => {
                self.clear_and_record_grant(&account, &key, &amr, &acr)
                    .await?;
                Ok(FactorOutcome::Granted { account, amr, acr })
            }
            Ok(JourneyOutcome::NeedMore(missing)) => {
                let record = record.with_progress(&journey);
                let expires_at = record.expires_at();
                let token = new_pending_token();
                mfa.pending.put(&token, record, expires_at, now).await?;
                self.audit(LoginEvent::FactorRequired {
                    account: account.clone(),
                    missing: missing.clone(),
                })
                .await;
                Ok(FactorOutcome::NeedMore {
                    account,
                    pending_token: token,
                    missing,
                })
            }
            // A journey that is already complete cannot be a pending login.
            Err(JourneyError::Complete) => Err(LoginError::InvalidPending),
            Err(_) => Err(LoginError::InvalidFactor),
        }
    }

    /// Change a password: the one path that writes a credential.
    ///
    /// A locked account is refused first — a password change verifies the
    /// current password, so it is a guessing oracle like login and is counted
    /// the same way: a wrong current password is one failure against the
    /// lockout. The current password is verified; the new one must pass the
    /// kernel's strength rules; and the host stores the fresh hash **and** the
    /// [`PasswordState::rotated`] state in one transaction through
    /// [`CredentialVerifier::set_password`]. The old password stops working
    /// the moment that returns.
    ///
    /// Revoking the account's sessions is the host's: it knows what a session
    /// is.
    ///
    /// # Errors
    ///
    /// [`LoginError::Locked`], [`LoginError::InvalidCredentials`],
    /// [`LoginError::WeakPassword`], or [`LoginError::Port`].
    pub async fn change_password(
        &self,
        account: &str,
        current: &str,
        new: &str,
        hop: Option<&str>,
    ) -> Result<(), LoginError> {
        let now = Utc::now();
        let key = self.lock_key(account, hop);
        if let LockStatus::LockedUntil(until) = self.lockout.status(&key).await? {
            self.audit(LoginEvent::AccountLocked {
                account: account.to_owned(),
                until,
            })
            .await;
            return Err(LoginError::Locked { until });
        }

        let verdict = self.credentials.verify_password(account, current).await?;
        if verdict != CredentialVerdict::Verified {
            if verdict == CredentialVerdict::UnknownAccount {
                self.pay_dummy_cost(current).await;
            }
            self.lockout
                .record_failure(&key, &self.lockout_policy, now)
                .await?;
            self.audit(LoginEvent::PasswordChangeRejected {
                account: account.to_owned(),
            })
            .await;
            return Err(LoginError::InvalidCredentials);
        }

        validate_password(new).map_err(|e| {
            LoginError::WeakPassword(match e.downcast_ref::<KirinoError>() {
                Some(KirinoError::Validation(message)) => message.clone(),
                _ => e.to_string(),
            })
        })?;
        let hash = hash_password(new)?;

        self.credentials
            .set_password(account, &hash, &PasswordState::rotated(now))
            .await?;
        self.audit(LoginEvent::PasswordChanged {
            account: account.to_owned(),
        })
        .await;
        Ok(())
    }

    /// Which policy the MFA gate runs for `account`, or none.
    async fn resolve_mfa(&self, account: &str) -> Result<ResolvedMfa, LoginError> {
        let Some(mfa) = &self.mfa else {
            return Ok(ResolvedMfa::Off);
        };
        let enabled = mfa.factors.enabled_factors(account).await?;
        // The contract says no password here; a host that lists it anyway
        // must not have the password count as a second factor.
        let enabled: Vec<Factor> = enabled
            .into_iter()
            .filter(|factor| *factor != Factor::Password)
            .collect();
        match &mfa.requirement {
            MfaRequirement::Off => Ok(ResolvedMfa::Off),
            MfaRequirement::WhenEnrolled => {
                if enabled.is_empty() {
                    Ok(ResolvedMfa::Off)
                } else {
                    Ok(ResolvedMfa::Need(
                        Policy::any(enabled).map_err(|e| LoginError::Port(e.into()))?,
                    ))
                }
            }
            MfaRequirement::Required(policy) => {
                if satisfiable(policy, &enabled) {
                    Ok(ResolvedMfa::Need(policy.clone()))
                } else {
                    Ok(ResolvedMfa::Enroll(missing_for(policy, &enabled)))
                }
            }
        }
    }

    /// Step 6: the identity is proven, so the lockout is cleared and the
    /// grant recorded. Callers turn it into their outcome.
    async fn clear_and_record_grant(
        &self,
        account: &str,
        key: &LockKey,
        amr: &[String],
        acr: &Option<String>,
    ) -> Result<(), LoginError> {
        self.lockout.clear(key).await?;
        self.audit(LoginEvent::Granted {
            account: account.to_owned(),
            amr: amr.to_vec(),
            acr: acr.clone(),
        })
        .await;
        Ok(())
    }

    /// Equalize the unknown-account path: one full Argon2id against the dummy
    /// hash, so it answers neither faster nor differently than a wrong
    /// password. Do not remove or cheapen (see [`DUMMY_HASH`]).
    async fn pay_dummy_cost(&self, secret: &str) {
        if let Err(e) = verify_password(secret, DUMMY_HASH) {
            tracing::error!(target: "kirino::service::login::pipeline",
                error = %e,
                "dummy hash verification failed"
            );
        }
    }

    /// Record an event; a sink failure is logged and otherwise ignored.
    async fn audit(&self, event: LoginEvent) {
        if let Err(e) = self.audit.record(&event).await {
            tracing::warn!(target: "kirino::service::login::pipeline",
                error = %e,
                kind = event.kind(),
                "login audit sink failed; the sign-in continues"
            );
        }
    }
}

impl LoginPipelineBuilder {
    /// The password policy: expiry and first-login rotation.
    #[must_use]
    pub fn password_policy(mut self, policy: PasswordPolicy) -> Self {
        self.password_policy = policy;
        self
    }

    /// Where a password's state is read from and written to.
    #[must_use]
    pub fn password_states(mut self, store: Arc<dyn PasswordStateStore>) -> Self {
        self.password_states = store;
        self
    }

    /// How an account with no recorded state is adopted. Default: rotated at
    /// the login instant.
    #[must_use]
    pub fn legacy_password_state(
        mut self,
        rule: impl Fn(&str, DateTime<Utc>) -> PasswordState + Send + Sync + 'static,
    ) -> Self {
        self.legacy_password_state = Arc::new(rule);
        self
    }

    /// Where lockouts are counted, and by which numbers.
    #[must_use]
    pub fn lockout(mut self, store: Arc<dyn LockoutStore>, policy: LockoutPolicy) -> Self {
        self.lockout = store;
        self.lockout_policy = policy;
        self
    }

    /// Which attempts share a lockout bucket. Default: one per account.
    #[must_use]
    pub fn lockout_scope(mut self, scope: LockoutScope) -> Self {
        self.lockout_scope = scope;
        self
    }

    /// Second factors: the requirement, where they are read and verified, the
    /// store pending logins are parked in, and how long a pending login stays
    /// claimable.
    #[must_use]
    pub fn mfa(
        mut self,
        requirement: MfaRequirement,
        factors: Arc<dyn FactorSource>,
        pending: Arc<dyn ConsumableStore<JourneyRecord>>,
        ttl: Duration,
    ) -> Self {
        self.mfa = Some(MfaConfig {
            requirement,
            factors,
            pending,
            ttl,
        });
        self
    }

    /// The deployment's `acr` vocabulary. Without one every grant reports
    /// `acr: None`.
    #[must_use]
    pub fn acr_scale(mut self, scale: AcrScale) -> Self {
        self.acr_scale = Some(scale);
        self
    }

    /// Where the pipeline's events go. Default: nowhere.
    #[must_use]
    pub fn audit(mut self, sink: Arc<dyn LoginAuditSink>) -> Self {
        self.audit = sink;
        self
    }

    /// Build the pipeline.
    #[must_use]
    pub fn build(self) -> LoginPipeline {
        LoginPipeline {
            credentials: self.credentials,
            password_policy: self.password_policy,
            password_states: self.password_states,
            legacy_password_state: self.legacy_password_state,
            lockout: self.lockout,
            lockout_policy: self.lockout_policy,
            lockout_scope: self.lockout_scope,
            mfa: self.mfa,
            acr_scale: self.acr_scale.unwrap_or_default(),
            audit: self.audit,
            password_only: Policy::all([Factor::Password])
                .expect("a one-factor policy is never empty"),
        }
    }
}

/// What the MFA gate resolved to.
enum ResolvedMfa {
    Off,
    Need(Policy),
    Enroll(Vec<Factor>),
}

/// Whether an account holding `enabled` can satisfy `policy` at all.
fn satisfiable(policy: &Policy, enabled: &[Factor]) -> bool {
    let uncovered = missing_for(policy, enabled).len();
    if policy.is_any() {
        // Any one required factor — the password, an enrolled one, or a
        // recovery code — completes the policy.
        uncovered < policy.required().count() || policy.allows_recovery()
    } else {
        // Under `all`, a recovery code covers exactly one missing factor.
        uncovered <= usize::from(policy.allows_recovery())
    }
}

/// The non-password factors a policy demands that `enabled` does not hold.
fn missing_for(policy: &Policy, enabled: &[Factor]) -> Vec<Factor> {
    policy
        .required()
        .filter(|factor| **factor != Factor::Password && !enabled.contains(factor))
        .cloned()
        .collect()
}

/// 256 bits from the OS RNG, hex-encoded: a pending token is unguessable and
/// never derived from anything about the login.
fn new_pending_token() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

#[cfg(test)]
mod tests;
