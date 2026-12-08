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
//!   R["1 lockout.reserve<br/>(the attempt slot)"] --> V["2 verify_password"]
//!   V -->|refused| F["InvalidCredentials<br/>(slot already counted)"]
//!   V -->|verified| C["clear the slot"]
//!   C --> S["4 PasswordState<br/>change_requirement"]
//!   S --> P["PasswordChangeRequired"]
//!   S --> M["5 MFA gate<br/>Policy / Journey"]
//!   M --> N["NeedsFactor<br/>pending token"]
//!   N -.->|complete_login| G["Granted"]
//!   M --> G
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
//! plain. A parked password change holds the new password's hash, never the
//! password (see [`JourneyPurpose`]).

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
    journey::{JourneyPurpose, JourneyRecord, MAX_PENDING_ATTEMPTS},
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

/// The pipeline's source of time. Every instant the pipeline uses — the
/// attempt slot, the password state, the pending record's expiry — comes from
/// one call, so a host with one clock stays consistent and a test drives a
/// window without sleeping. Default: the wall clock.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// How an account with no recorded [`PasswordState`] is adopted.
///
/// `Ok(None)` from the [`PasswordStateStore`] is the "predates the tracking"
/// case; the pipeline does not guess, the deployment says: a closure of the
/// account and the current instant. Two modes matter for compliance, and the
/// choice is the deployment's:
///
/// - **Lenient (the default):** adopt as [`PasswordState::rotated`]`(now)`.
///   No mass lockout on the day the policy is switched on, and the age clock
///   starts at the account's first tracked login — which means the real age of
///   a legacy password is *not* recorded; the system only knows it from now.
///   The adoption is written back and audited as
///   [`LoginEvent::LegacyPasswordAdopted`], so the trail says which accounts
///   have a guessed age.
/// - **Strict:** `legacy_password_state(|account, now| PasswordState::initial(now))`.
///   Every legacy account is treated as still holding a bootstrap password and
///   is forced to change it on its first tracked login — the expiry question
///   never arises for an old password, because the password is replaced. This
///   is the mode a maximum-age rule is meant to be enforced with.
///
/// A deployment that can justify the age from its own rows (a `created_at`
/// column) does better still: it answers from its store and never reaches
/// this rule.
pub type LegacyPasswordState = Arc<dyn Fn(&str, DateTime<Utc>) -> PasswordState + Send + Sync>;

/// Whether, and how strictly, a second factor is demanded of a sign-in.
///
/// An instance-level setting: the three values are the three deployments the
/// family runs. The same setting gates a password change: a change verifies
/// the current password, so under any policy that asks for a second factor
/// the change is parked and completed through
/// [`complete_login`](LoginPipeline::complete_login) like a sign-in, spending
/// its own change budget while it is parked and subject to the sign-in lock.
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
/// checked at the factor step; this setting says whether it also names a
/// bucket. Whatever the setting, the account's own bucket is always counted:
/// a hop is a caller-supplied string, and a bucket keyed by it alone would
/// hand anyone who varies their hop a fresh budget per value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LockoutScope {
    /// One bucket per account, whatever the client. The default, and the
    /// kirino `LoginRateLimiter` rule.
    #[default]
    Account,
    /// Two buckets per attempt — the account's and the (client hop, account)
    /// one — and either one locked refuses the attempt. This lets a deployment
    /// throttle one client of an account without widening the account's
    /// budget: five failures from one hop lock that hop *and* count against
    /// the account, so the next hop meets the account's lock.
    ///
    /// **The hop must come from the transport layer** (the peer address the
    /// server sees, a mTLS identity), never from a header the client controls
    /// (`X-Forwarded-For` unless it is set by a trusted proxy, a device id
    /// the client picks): a client that can choose its hop can still split
    /// its own failures across many hop buckets. It cannot escape the account
    /// bucket, which is why that one is always counted.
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

/// How one password change ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasswordChangeOutcome {
    /// The new password is stored and its rotated state recorded.
    Changed,
    /// The current password was right, but the account's policy demands a
    /// second factor before the change is written: the change is parked under
    /// `pending_token` and the host calls [`LoginPipeline::complete_login`].
    NeedsFactor {
        /// The single-use token under which the change is parked.
        pending_token: String,
        /// What the client must present before the change is written.
        missing: Vec<Factor>,
    },
    /// The account holds no factor able to satisfy the policy; the change is
    /// not written.
    NeedsEnrollment {
        /// What the account must enroll in first.
        missing: Vec<Factor>,
    },
}

/// How one factor step ended. Every variant names the account the parked
/// journey was for: the host hands the pipeline an opaque token and gets back
/// who to act for, without keeping a token-to-account map of its own.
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
    /// Every factor for a parked password change is proven; the new password
    /// is stored and its rotated state recorded. No session is implied.
    PasswordChanged {
        /// The account whose password changed.
        account: String,
        /// The methods proven, most recent last.
        amr: Vec<String>,
        /// The class the deployment's [`AcrScale`] awarded, if it declared one.
        acr: Option<String>,
    },
    /// A factor was accepted and more is needed. The token the client held
    /// is spent; **`pending_token` is a new one**.
    NeedMore {
        /// The account the journey is for.
        account: String,
        /// The new single-use token.
        pending_token: String,
        /// What is still outstanding.
        missing: Vec<Factor>,
    },
    /// The host's verifier refused the proof. The token the client held is
    /// spent — a second concurrent presentation of it is simply unknown — and
    /// if any attempts remain, `pending_token` is a fresh one to retry with.
    /// `None` means the pending journey is voided: the client starts over.
    Rejected {
        /// Wrong proofs still tolerated on this journey after this one.
        attempts_left: u32,
        /// A fresh token to retry with, or `None` when the journey is voided.
        pending_token: Option<String>,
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
    /// The host verified the proof but the journey cannot use it: a factor
    /// already presented in this journey, or one the policy refuses. The
    /// pending journey is spent.
    #[error("the second factor is not valid for this login")]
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

/// The identity is fully proven: the outcome a host issues a session from.
///
/// # The `amr` is never empty (user decision, 2026-12-07)
///
/// **Every** grant path builds its outcome through this function, so "the
/// pipeline always writes `amr`" is a property of one place a reviewer reads,
/// not a rule every future path has to remember. The journey itself already
/// cannot report a done grant with no factors — finishing a
/// [`Policy`](crate::auth::mfa::Policy) means every required factor was
/// presented, and each presentation pushed its [`Factor::amr`] name — so an
/// empty list here means a bug upstream, and it is reported as
/// [`LoginError::Port`] rather than handed to a host as a session with no
/// proof (which
/// [`clearance_for`](crate::rbac::security_label::clearance_for) would then
/// have to interpret).
///
/// The empty list therefore no longer has a *design* meaning in this pipeline:
/// the only way a host sees `amr: []` is building the claim itself. That is the
/// settled reading the security-label model depends on (see
/// [`CapabilityTier::for_amr`](crate::rbac::security_label::CapabilityTier::for_amr)
/// and the `clearance_for` note).
fn granted(amr: Vec<String>, acr: Option<String>) -> Result<LoginOutcome, LoginError> {
    if amr.is_empty() {
        return Err(LoginError::Port(anyhow::anyhow!(
            "a completed journey reported no factor: the grant would carry an empty `amr`"
        )));
    }
    Ok(LoginOutcome::Granted { amr, acr })
}

/// [`granted`] for the factor step, which also names the account.
fn factor_granted(
    account: String,
    amr: Vec<String>,
    acr: Option<String>,
) -> Result<FactorOutcome, LoginError> {
    if amr.is_empty() {
        return Err(LoginError::Port(anyhow::anyhow!(
            "a completed journey reported no factor: the grant would carry an empty `amr`"
        )));
    }
    Ok(FactorOutcome::Granted { account, amr, acr })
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
    clock: Clock,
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
    clock: Clock,
    audit: Arc<dyn LoginAuditSink>,
}

/// The buckets one attempt is counted in: the account's, and under
/// [`LockoutScope::AccountAndHop`] the (hop, account) one as well.
type LockKeys = (LockKey, Option<LockKey>);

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
            clock: Arc::new(Utc::now),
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

    fn lock_keys(&self, account: &str, hop: Option<&str>) -> LockKeys {
        let by_hop = match (self.lockout_scope, hop) {
            (LockoutScope::AccountAndHop, Some(hop)) => Some(LockKey::scoped(hop, account)),
            _ => None,
        };
        (LockKey::account(account), by_hop)
    }

    /// The buckets a password CHANGE spends, kept apart from the sign-in ones.
    ///
    /// A change is attempted from inside an already-authenticated session, so
    /// the question its budget answers is "is someone who holds a session
    /// guessing the OLD password?" - never "is someone guessing this account's
    /// password?", which is the sign-in budget's question. Keying the change
    /// into the sign-in bucket let someone who holds a session for the account
    /// AND knows its current password burn the sign-in budget with a few wrong
    /// current passwords, and lock the real owner out of signing in with the
    /// right one for the sign-in window. Holding the session alone is not
    /// enough to reach that: burning the budget takes a current-password
    /// attempt, so the exposure is a valid credential used against its own
    /// account, not any token. Both buckets live under the `pwdchange`
    /// namespace, so a change attempt can never spend a sign-in slot. Recovery is kept apart too: a completed change
    /// (directly, or in the fold of a parked one) clears the change budget and
    /// never the sign-in one, and a successful sign-in clears the sign-in
    /// budget and never the change one - so each budget is only ever cleared
    /// by the kind of attempt that spent it, or by its own window passing.
    fn change_lock_keys(&self, account: &str, hop: Option<&str>) -> LockKeys {
        const NAMESPACE: &str = "pwdchange";
        let by_hop = match (self.lockout_scope, hop) {
            (LockoutScope::AccountAndHop, Some(hop)) => {
                Some(LockKey::scoped(&format!("{NAMESPACE}|{hop}"), account))
            }
            _ => None,
        };
        (LockKey::scoped(NAMESPACE, account), by_hop)
    }

    /// Take the attempt slot in every bucket before any credential is read:
    /// `Some(until)` when any bucket is already blocked.
    async fn reserve_attempt(
        &self,
        keys: &LockKeys,
        now: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>, LoginError> {
        for key in std::iter::once(&keys.0).chain(keys.1.iter()) {
            if let LockStatus::LockedUntil(until) =
                self.lockout.reserve(key, &self.lockout_policy, now).await?
            {
                return Ok(Some(until));
            }
        }
        Ok(None)
    }

    /// Whether any bucket is blocked at `now`, without counting. A pure read.
    async fn blocked_at(
        &self,
        keys: &LockKeys,
        now: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>, LoginError> {
        for key in std::iter::once(&keys.0).chain(keys.1.iter()) {
            if let LockStatus::LockedUntil(until) = self.lockout.status(key, now).await? {
                return Ok(Some(until));
            }
        }
        Ok(None)
    }

    /// Release the attempt slot in every bucket: the identity is proven.
    async fn release_attempt(&self, keys: &LockKeys) -> Result<(), LoginError> {
        for key in std::iter::once(&keys.0).chain(keys.1.iter()) {
            self.lockout.clear(key).await?;
        }
        Ok(())
    }

    /// Count a wrong factor proof in every bucket, after the fact. The only
    /// post-hoc count in the pipeline: a pending token is a single-flight
    /// credential (its claim is an atomic compare-and-swap), so concurrent
    /// guesses cannot multiply against one journey, and the count is a
    /// bookkeeping consequence rather than the thing that bounds concurrency.
    async fn count_factor_failure(
        &self,
        keys: &LockKeys,
        now: DateTime<Utc>,
    ) -> Result<(), LoginError> {
        for key in std::iter::once(&keys.0).chain(keys.1.iter()) {
            self.lockout
                .record_failure(key, &self.lockout_policy, now)
                .await?;
        }
        Ok(())
    }

    /// Run one password sign-in through every login-time policy.
    ///
    /// The order is the threat model, and each step is pinned by a test:
    ///
    /// 1. **The attempt slot, first.** [`LockoutStore::reserve`] in every
    ///    bucket, atomically, before any credential is read, hashed or
    ///    compared. A key already at its budget is refused with
    ///    [`LoginOutcome::Locked`] and the credential verifier is never
    ///    called (the counting verifier in the tests asserts zero calls). The
    ///    slot is taken for an unknown account too, so a lock says nothing
    ///    about whether the account exists. Because the slot is taken before
    ///    the attempt rather than after it, twenty concurrent wrong passwords
    ///    against a budget of five put exactly five into the verifier.
    /// 2. **Verify.** [`CredentialVerifier::verify_password`]. An unknown
    ///    account is answered by paying one full Argon2id against
    ///    [`DUMMY_HASH`] *here* — the host's verifier is not asked to, so it
    ///    is never paid twice — and the unknown path costs what the
    ///    wrong-password path costs.
    /// 3. **A refusal is one answer.** The slot was already counted, so
    ///    nothing is recorded here: [`LoginError::InvalidCredentials`] for
    ///    "no such account" and "wrong password" alike, and one audit event.
    ///    The attempt that *reaches* the budget is still a plain refusal; the
    ///    block is observed by the next call, exactly as the in-process
    ///    limiter has always answered.
    /// 4. **Release, then state.** The moment the password is proven the
    ///    slot is released in every bucket — the limiter has always reset on
    ///    a successful authentication, and a correct password that stops at
    ///    a factor or a change must not leave the account locked behind it.
    ///    Then the recorded [`PasswordState`] — or, for an account with
    ///    none, what `legacy_password_state` adopts it as — is asked
    ///    [`PasswordPolicy::change_requirement`]. `Some(reason)` is
    ///    [`LoginOutcome::PasswordChangeRequired`]: the host must answer it
    ///    with a session that can do nothing but change the password. An
    ///    adoption is written back once the password is found acceptable and
    ///    audited as [`LoginEvent::LegacyPasswordAdopted`], so the next
    ///    replica reads the same state.
    /// 5. **MFA gate.** The [`MfaRequirement`] is resolved against the
    ///    account's enabled factors and a [`Journey`] is started with the
    ///    password folded in. Factors still outstanding are
    ///    [`LoginOutcome::NeedsFactor`], parked under a fresh token; an
    ///    account that cannot meet a `Required` policy is
    ///    [`LoginOutcome::NeedsEnrollment`].
    /// 6. **Grant.** With nothing outstanding the sign-in is
    ///    [`LoginOutcome::Granted`].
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
        let now = (self.clock)();
        let keys = self.lock_keys(account, hop);

        // 1. The attempt slot, before any credential work.
        if let Some(until) = self.reserve_attempt(&keys, now).await? {
            self.audit(LoginEvent::AccountLocked {
                account: account.to_owned(),
                until,
            })
            .await;
            return Ok(LoginOutcome::Locked { until });
        }

        // 2. Verify.
        let verdict = self.credentials.verify_password(account, secret).await?;

        // 3. A refusal: one answer, already counted.
        if verdict != CredentialVerdict::Verified {
            if verdict == CredentialVerdict::UnknownAccount {
                self.pay_dummy_cost(secret).await;
            }
            self.audit(LoginEvent::PasswordRejected {
                account: account.to_owned(),
                hop: hop.map(str::to_owned),
            })
            .await;
            return Err(LoginError::InvalidCredentials);
        }
        // 4. The password is proven: release the slot, then read the state.
        self.release_attempt(&keys).await?;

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
            self.audit(LoginEvent::LegacyPasswordAdopted {
                account: account.to_owned(),
            })
            .await;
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

        // 6. Grant — or park what is still outstanding.
        match step {
            JourneyOutcome::Done { amr, acr } => {
                self.record_grant(account, &amr, &acr).await?;
                granted(amr, acr)
            }
            JourneyOutcome::NeedMore(missing) => {
                let mfa = self.mfa.as_ref().ok_or_else(|| {
                    LoginError::Port(anyhow::anyhow!(
                        "a password-only journey reported factors outstanding"
                    ))
                })?;
                let expires_at = now + mfa.ttl;
                let record = JourneyRecord::new(
                    account,
                    JourneyPurpose::Login,
                    &policy,
                    journey.amr(),
                    hop,
                    now,
                    expires_at,
                );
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

    /// Finish a parked journey: fold one presented factor into it and, when
    /// it completes, do what it was parked for — issue the grant of a sign-in,
    /// or write the password of a change.
    ///
    /// The order:
    ///
    /// 1. **Claim.** The pending token is claimed from the store, which is
    ///    what makes it single-use: a second presentation of the same token,
    ///    by anyone, is [`LoginError::InvalidPending`]. The claim happens
    ///    *first*, so a token is spent by the attempt that presents it, not
    ///    by the one that happens to win a race later — and whatever happens
    ///    next, the token the client held is gone: a refused proof comes back
    ///    with a fresh token or with none.
    /// 2. **Expiry and hop.** The record must not be past its expiry and must
    ///    have been started from the same `hop`. A mismatch is refused and,
    ///    the token being spent, burns the journey: a token lifted from one
    ///    client cannot be retried from the right one afterwards.
    /// 3. **Lockout.** A blocked account — in any bucket — is refused here
    ///    too, so the factor step is never a way around a lock. The journey
    ///    reads its own budget (the sign-in one for a sign-in, the change one
    ///    for a change) and a parked change also reads the sign-in lock. Like
    ///    step 2 the refusal burns the token: a `Locked` answer re-issues
    ///    nothing, so the user waits out the window and starts again.
    /// 4. **Verify the factor.** [`FactorSource::verify_factor`] does the
    ///    real check. A refused proof is [`FactorOutcome::Rejected`]: the
    ///    old token is spent and, while attempts remain, a **new** one is
    ///    issued for the retry; after [`MAX_PENDING_ATTEMPTS`] the journey is
    ///    voided (`pending_token: None`). The refusal is also counted against
    ///    the lockout after the fact — the one post-hoc count in the
    ///    pipeline, safe because the claim above makes a journey
    ///    single-flight — so an attacker holding the password cannot buy
    ///    unlimited factor guesses by starting a fresh login each time.
    /// 5. **Fold.** [`Journey::verify`] decides what the proven factor means
    ///    for the policy. Still outstanding is [`FactorOutcome::NeedMore`]
    ///    under a **new** token. Done releases the slot and completes the
    ///    journey's purpose: a sign-in is [`FactorOutcome::Granted`], a
    ///    password change writes the parked hash and is
    ///    [`FactorOutcome::PasswordChanged`].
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
        let now = (self.clock)();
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

        // 3. Lockout, in every bucket - the buckets THIS journey spends. A
        //    journey parked for a factor continues the attempt that parked
        //    it, so it spends that attempt's budget: a sign-in journey the
        //    sign-in buckets, a change journey the change ones. Keying the
        //    change journey into the sign-in buckets here let someone who had
        //    already parked a change (which takes the current password) burn
        //    the sign-in budget through wrong factors against it - the lockout
        //    this namespace split exists to remove, reached by a second door.
        let keys = match record.purpose() {
            JourneyPurpose::Login => self.lock_keys(&account, hop),
            JourneyPurpose::PasswordChange { .. } => self.change_lock_keys(&account, hop),
        };
        // A parked CHANGE is also refused while the account's SIGN-IN budget is
        // locked. Counting stays apart - a wrong factor on a change never
        // spends a sign-in slot - but the check reads both: the sign-in lock
        // is the account's last door, and someone who got a change parked on
        // the old password must not finish it with a stolen factor while the
        // owner is locked out. This mirrors the sign-in side, where a parked
        // factor step is refused once the account is locked.
        //
        // The refusal is terminal for the pending token: it was claimed above,
        // before this check, and a `Locked` answer re-issues nothing (unlike a
        // `Rejected` one, which hands back a fresh token). The user who hits it
        // waits out the sign-in window and starts the change again.
        let sign_in_keys = match record.purpose() {
            JourneyPurpose::Login => None,
            JourneyPurpose::PasswordChange { .. } => Some(self.lock_keys(&account, hop)),
        };
        if let Some(until) = self.blocked_at(&keys, now).await? {
            self.audit(LoginEvent::AccountLocked { account, until })
                .await;
            return Err(LoginError::Locked { until });
        }
        if let Some(sign_in) = &sign_in_keys {
            if let Some(until) = self.blocked_at(sign_in, now).await? {
                self.audit(LoginEvent::AccountLocked { account, until })
                    .await;
                return Err(LoginError::Locked { until });
            }
        }

        // 4. Verify the factor; a refusal spends the token and re-issues.
        let proven = mfa.factors.verify_factor(&account, factor, proof).await?;
        if !proven {
            self.audit(LoginEvent::FactorRejected {
                account: account.clone(),
                method: amr_of(factor).to_owned(),
            })
            .await;
            self.count_factor_failure(&keys, now).await?;
            let attempts = record.attempts() + 1;
            if attempts >= MAX_PENDING_ATTEMPTS {
                return Ok(FactorOutcome::Rejected {
                    attempts_left: 0,
                    pending_token: None,
                });
            }
            let record = record.with_attempts(attempts);
            let expires_at = record.expires_at();
            let token = new_pending_token();
            mfa.pending.put(&token, record, expires_at, now).await?;
            return Ok(FactorOutcome::Rejected {
                attempts_left: MAX_PENDING_ATTEMPTS - attempts,
                pending_token: Some(token),
            });
        }

        // 5. Fold.
        let mut journey = record.rebuild(&self.acr_scale)?;
        match journey.verify(factor.clone(), &self.acr_scale) {
            Ok(JourneyOutcome::Done { amr, acr }) => {
                match record.purpose() {
                    JourneyPurpose::Login => {
                        self.release_attempt(&keys).await?;
                        self.record_grant(&account, &amr, &acr).await?;
                        factor_granted(account, amr, acr)
                    }
                    JourneyPurpose::PasswordChange { new_password_hash } => {
                        // The keys were chosen by purpose above, so this
                        // releases the CHANGE budget - the one this journey
                        // and any wrong current passwords presented while it
                        // was parked actually spent - and never the sign-in one.
                        self.release_attempt(&keys).await?;
                        self.credentials
                            .set_password(&account, new_password_hash, &PasswordState::rotated(now))
                            .await?;
                        self.audit(LoginEvent::PasswordChanged {
                            account: account.clone(),
                        })
                        .await;
                        Ok(FactorOutcome::PasswordChanged { account, amr, acr })
                    }
                }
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
            // A journey that is already complete cannot be a pending one.
            Err(JourneyError::Complete) => Err(LoginError::InvalidPending),
            Err(_) => Err(LoginError::InvalidFactor),
        }
    }

    /// Change a password: the one path that writes a credential, gated like a
    /// sign-in.
    ///
    /// A password change verifies the current password, so it is a guessing
    /// oracle like login and takes an attempt slot before anything is read —
    /// but from the CHANGE budget, not the sign-in one (see `change_lock_keys`):
    /// a spent change budget refuses with [`LoginError::Locked`] and never
    /// costs the account a sign-in slot. An unknown account pays the dummy
    /// cost, and a wrong current password is [`LoginError::InvalidCredentials`].
    /// A change parked for a factor is refused by the sign-in lock too (see
    /// [`complete_login`](Self::complete_login)). The new password must pass the
    /// kernel's strength rules and is hashed at once. Then the **MFA gate**:
    /// a change is a credential write, and under any policy that demands a
    /// second factor it is parked under a pending token
    /// ([`PasswordChangeOutcome::NeedsFactor`]) and written only when
    /// [`complete_login`](Self::complete_login) proves the factor — otherwise
    /// the change would be the way around the gate. An account with no factor
    /// able to satisfy the policy is [`PasswordChangeOutcome::NeedsEnrollment`]
    /// and nothing is written. With no second factor demanded the host stores
    /// the fresh hash **and** the [`PasswordState::rotated`] state in one
    /// transaction through [`CredentialVerifier::set_password`], and the old
    /// password stops working the moment that returns.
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
    ) -> Result<PasswordChangeOutcome, LoginError> {
        let now = (self.clock)();
        let keys = self.change_lock_keys(account, hop);
        if let Some(until) = self.reserve_attempt(&keys, now).await? {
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
            self.audit(LoginEvent::PasswordChangeRejected {
                account: account.to_owned(),
            })
            .await;
            return Err(LoginError::InvalidCredentials);
        }
        // The current password is proven: release the slot before the gate.
        self.release_attempt(&keys).await?;

        validate_password(new).map_err(|e| {
            LoginError::WeakPassword(match e.downcast_ref::<KirinoError>() {
                Some(KirinoError::Validation(message)) => message.clone(),
                _ => e.to_string(),
            })
        })?;
        let hash = hash_password(new)?;

        // The MFA gate, the same resolution a sign-in gets.
        let policy = match self.resolve_mfa(account).await? {
            ResolvedMfa::Enroll(missing) => {
                return Ok(PasswordChangeOutcome::NeedsEnrollment { missing });
            }
            ResolvedMfa::Need(policy) => policy,
            ResolvedMfa::Off => self.password_only.clone(),
        };
        let mut journey = Journey::start(policy.clone(), now);
        match journey.verify(Presented::Password, &self.acr_scale) {
            Ok(JourneyOutcome::Done { .. }) => {
                self.write_new_password(account, &hash, now).await?;
                Ok(PasswordChangeOutcome::Changed)
            }
            Ok(JourneyOutcome::NeedMore(missing)) => {
                let mfa = self.mfa.as_ref().ok_or_else(|| {
                    LoginError::Port(anyhow::anyhow!(
                        "a password-only journey reported factors outstanding"
                    ))
                })?;
                let expires_at = now + mfa.ttl;
                let record = JourneyRecord::new(
                    account,
                    JourneyPurpose::PasswordChange {
                        new_password_hash: hash,
                    },
                    &policy,
                    journey.amr(),
                    hop,
                    now,
                    expires_at,
                );
                let token = new_pending_token();
                mfa.pending.put(&token, record, expires_at, now).await?;
                self.audit(LoginEvent::FactorRequired {
                    account: account.to_owned(),
                    missing: missing.clone(),
                })
                .await;
                Ok(PasswordChangeOutcome::NeedsFactor {
                    pending_token: token,
                    missing,
                })
            }
            Err(e) => Err(LoginError::Port(anyhow::anyhow!(
                "the MFA policy cannot be started: {e}"
            ))),
        }
    }

    /// Store the new hash with its rotated state and record the change.
    async fn write_new_password(
        &self,
        account: &str,
        hash: &str,
        now: DateTime<Utc>,
    ) -> Result<(), LoginError> {
        self.credentials
            .set_password(account, hash, &PasswordState::rotated(now))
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

    /// The identity is fully proven: record the grant. (The attempt slot was
    /// released when the password was proven; the factor path releases it
    /// again after its own count.)
    async fn record_grant(
        &self,
        account: &str,
        amr: &[String],
        acr: &Option<String>,
    ) -> Result<(), LoginError> {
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
    /// the login instant (the lenient mode; see [`LegacyPasswordState`] for
    /// the strict one).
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
    /// store pending journeys are parked in, and how long a pending journey
    /// stays claimable.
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

    /// Where the pipeline gets the time. Default: the wall clock.
    #[must_use]
    pub fn clock(mut self, clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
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
            clock: self.clock,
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
