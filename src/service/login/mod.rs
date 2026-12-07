pub mod policy;

mod lockout;
/// The login-time policies as an execution path, over host-supplied ports.
#[cfg(feature = "login-pipeline")]
pub mod pipeline;

use anyhow::Result;
use chrono::Utc;
// `HashSet` has its only users inside the `AuthService` impl below, which is
// itself gated on password login + JWT minting; with either off this import
// would be unused, and the crate denies warnings.
#[cfg(all(feature = "auth-password", feature = "auth-jwt"))]
use std::collections::HashSet;
use std::sync::Arc;
use uuid::Uuid;

use self::lockout::{InMemoryLockoutStore, LockKey, LockStatus, LockoutPolicy, LockoutStore};
use self::policy::PasswordLoginPolicy;
// The pipeline's types, for the `AuthService` impl below (same gate as the
// settings that hold them).
#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
use self::pipeline::{
    CredentialVerdict, CredentialVerifier, FactorOutcome, LoginAuditSink, LoginError, LoginOutcome,
    LoginPipeline, MfaRequirement, PasswordChangeOutcome,
};
// JwtManager is only held by the AuthService struct/impl below, which needs
// password login and JWT minting together; `auth-jwt` alone leaves it unused
// and the crate denies warnings.
#[cfg(all(feature = "auth-password", feature = "auth-jwt"))]
use crate::auth::credential::basic::JwtManager;
use crate::auth::mode::AuthMethod;
#[cfg(all(feature = "auth-password", feature = "auth-jwt"))]
use crate::auth::passport::static_password::{hash_password, verify_password, DUMMY_HASH};
#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
use crate::auth::store::ConsumableStore;
// The arbiter is only held by the AuthService struct/impl below (same gate as
// JwtManager) plus the dynamic feature itself.
#[cfg(all(
    feature = "rbac-dynamic",
    feature = "auth-password",
    feature = "auth-jwt"
))]
use crate::rbac::dynamic::arbiter::AuthorizationArbiter;
#[cfg(all(feature = "auth-password", feature = "auth-jwt"))]
use crate::rbac::traits::AssignmentStore;
// `Permission` is an rbac-core trait, but its only users here are the
// `P: Permission` bounds inside the auth-gated `AuthService` impl, so the
// import shares that impl's gate to stay used (and compiled) together with
// them.
#[cfg(all(feature = "auth-password", feature = "auth-jwt"))]
use crate::rbac::traits::Permission;
#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
use crate::{
    auth::mfa::Presented,
    rbac::policy::{PasswordChangeReason, PasswordPolicy, PasswordState, PasswordStateStore},
    service::login::pipeline::JourneyRecord,
};
use crate::{
    error::KirinoError,
    models::identity::Identity,
    rbac::{
        engine::RbacEngine,
        shared::Shared,
        store::{
            memory::InMemoryAssignmentStore,
            registry::{SimpleRole, StaticPermissionRegistry, StaticRoleRegistry},
        },
        subject::StringSubject,
    },
};

/// Fixed-window rate limiter keyed by an opaque string (a username).
///
/// A key accumulates failures; after `max_attempts` failures within
/// `window_secs` the key stays blocked until `window_secs + lockout_secs` have
/// elapsed since the window opened. Two properties shape the threat model:
///
/// - It is per key, not per source address. It slows guessing against one account,
///   but does not by itself stop a spray across many usernames, and anyone who
///   knows a victim's username can use it to keep that account locked out.
/// - State is in-process and unshared. N replicas allow N times the attempts, and a
///   restart clears every lockout, so a deployment that needs a hard guarantee must
///   put a shared limiter (or per-IP limiting) in front of this one — or move the
///   counting behind a [`pipeline::LockoutStore`] through the
///   [`pipeline::LoginPipeline`], which is the same rule with a host-supplied
///   store and the form that spans replicas.
///
///   Both are behind the `login-pipeline` feature, a default one.
///
/// The limiter is also not an existence oracle: it counts attempts for any key,
/// whether or not the account exists, and its error carries no account state.
///
/// The bucket rule itself lives in the lockout store
/// (`pipeline::InMemoryLockoutStore`); the limiter is the process-local
/// packaging of it that every consumer already uses. Its public API, its
/// counting (the attempt that reaches the limit is checked, the next is
/// refused; `max_attempts == 0` refuses the first), its fixed window and its
/// error text are unchanged. One thing did change: the window is now measured
/// on the wall clock rather than a monotonic source, because a value shared
/// across replicas has to be a timestamp. A clock that steps backwards
/// lengthens a block; one that jumps forward ends it early.
///
/// A limiter additionally carries a
/// [`PasswordLoginPolicy`] (default
/// [`Enabled`](policy::PasswordLoginPolicy::Enabled)); see
/// [`with_policy`](LoginRateLimiter::with_policy) for what `Disabled` skips.
pub struct LoginRateLimiter {
    store: Arc<InMemoryLockoutStore>,
    lockout: LockoutPolicy,
    policy: PasswordLoginPolicy,
}

/// Minimum password length in bytes, enforced by [`validate_password`].
///
/// 8 is the NIST SP 800-63B minimum password length; the length floor, not the
/// character-class rule below, is the control that actually raises guessing cost.
const MIN_PASSWORD_LEN: usize = 8;
/// Maximum password length in bytes.
///
/// Bounds how much attacker-controlled input reaches the Argon2id work function.
/// The 19 MiB memory cost is fixed, so a huge password cannot amplify memory much,
/// but it would still be hashed on every attempt; 128 keeps that cost flat and is
/// generous for both a passphrase and a password-manager value.
const MAX_PASSWORD_LEN: usize = 128;
/// Minimum username length in bytes; a local policy choice (shortest meaningful
/// operator-chosen name), not a security control - basis to be confirmed with
/// security review if any downstream treats it as one.
const MIN_USERNAME_LEN: usize = 2;
/// Maximum username length in bytes.
///
/// Bounds the size of every derived identifier: rate-limiter bucket key (see
/// the lockout store's capacity cap), audit subject id, store rows and log lines.
const MAX_USERNAME_LEN: usize = 64;

/// Normalize and validate a username, returning the trimmed canonical form.
///
/// Accepts 2..=64 bytes of `[A-Za-z0-9._-]` after trimming, which keeps path
/// separators, whitespace, quotes and shell metacharacters out of every
/// downstream store, log line and file name. The caller must use the returned
/// value - not the input - as the identity, otherwise the rate limiter and the
/// user table can disagree on what the "same" username is.
///
/// # Errors
///
/// [`KirinoError::Validation`] when the trimmed value is empty or too short, too
/// long, or contains a character outside the allowed set.
pub fn validate_username(username: &str) -> Result<String> {
    let trimmed = username.trim();
    if trimmed.is_empty() || trimmed.len() < MIN_USERNAME_LEN {
        return Err(KirinoError::Validation(format!(
            "username must be at least {MIN_USERNAME_LEN} characters"
        ))
        .into());
    }
    if trimmed.len() > MAX_USERNAME_LEN {
        return Err(KirinoError::Validation(format!(
            "username must be at most {MAX_USERNAME_LEN} characters"
        ))
        .into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(KirinoError::Validation(
            "username may only contain alphanumeric characters, underscores, hyphens, and dots"
                .to_string(),
        )
        .into());
    }
    Ok(trimmed.to_string())
}

/// Enforce the password policy: 8..=128 bytes and at least 3 of the 4 character
/// classes (uppercase, lowercase, digit, non-alphanumeric).
///
/// Lengths are counted in bytes, not characters, so a non-ASCII passphrase can
/// clear the floor with fewer than eight characters. The composition rule is a
/// local policy choice - NIST SP 800-63B prefers length and breach checks over
/// composition - and its basis is to be confirmed with security review. This
/// function only checks shape: it cannot tell whether a password is breached,
/// reused or otherwise known.
///
/// # Errors
///
/// [`KirinoError::Validation`] when the length or the class count is out of
/// policy.
pub fn validate_password(password: &str) -> Result<()> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(KirinoError::Validation(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        ))
        .into());
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(KirinoError::Validation(format!(
            "password must be at most {MAX_PASSWORD_LEN} characters"
        ))
        .into());
    }

    let has_uppercase = password.chars().any(|c| c.is_uppercase());
    let has_lowercase = password.chars().any(|c| c.is_lowercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_special = password.chars().any(|c| !c.is_alphanumeric());

    let categories = [has_uppercase, has_lowercase, has_digit, has_special]
        .iter()
        .filter(|&&x| x)
        .count();

    if categories < 3 {
        return Err(KirinoError::Validation(
            "password must contain at least 3 of: uppercase, lowercase, digit, special character"
                .to_string(),
        )
        .into());
    }

    Ok(())
}

impl LoginRateLimiter {
    /// Create a limiter allowing `max_attempts` failures per `window_secs`, then
    /// blocking the key for `lockout_secs`.
    ///
    /// The three numbers are policy, not derived constants: size them from the
    /// legitimate retry rate (a human mistyping a password) against the online
    /// guessing budget the deployment accepts, and record the reasoning here when
    /// changing them. [`AuthService::new`] constructs the login and registration
    /// limiters with the crate's defaults.
    #[must_use]
    pub fn new(max_attempts: u32, window_secs: u64, lockout_secs: u64) -> Self {
        Self {
            store: Arc::new(InMemoryLockoutStore::new()),
            lockout: LockoutPolicy::new(max_attempts, window_secs, lockout_secs),
            // Default-keep: a limiter built without an explicit policy keeps
            // counting, so every existing caller is unaffected.
            policy: PasswordLoginPolicy::Enabled,
        }
    }

    /// Attach a [`PasswordLoginPolicy`] to this
    /// limiter.
    ///
    /// While the policy is `Disabled` both mutation paths become no-ops:
    /// [`check_and_record_failure`](LoginRateLimiter::check_and_record_failure)
    /// returns `Ok(())` without taking the write lock or recording an entry,
    /// and [`reset`](LoginRateLimiter::reset) returns without touching the
    /// map. The intended pairing is a deployment that refuses password login
    /// outright (see
    /// [`AuthService::with_password_login_policy`](AuthService::with_password_login_policy)):
    /// a deployment with no password attempts must not accumulate lockout
    /// state, and an uncounted key can never lock an account out of the
    /// sign-in paths that remain. The no-op is "no bookkeeping", not "no
    /// enforcement" - a caller that keeps accepting password attempts while
    /// the limiter is `Disabled` has disarmed its limiter, so the refusal
    /// belongs in the caller's entry points, which is what `AuthService`
    /// does.
    #[must_use]
    pub fn with_policy(mut self, policy: PasswordLoginPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The [`PasswordLoginPolicy`] this limiter
    /// was configured with; `Enabled` unless
    /// [`with_policy`](LoginRateLimiter::with_policy) set otherwise.
    #[must_use]
    pub fn policy(&self) -> PasswordLoginPolicy {
        self.policy
    }

    /// Set the policy in place, keeping any recorded state.
    ///
    /// Private: the public path is the [`with_policy`](LoginRateLimiter::with_policy)
    /// builder. `AuthService::with_password_login_policy` uses this to keep its
    /// login limiter in step with the service-level policy without dropping
    /// live lockout windows on the floor.
    /// Only compiled with its sole callers (the `AuthService` impl below,
    /// which itself needs password login and JWT minting together).
    #[cfg(all(feature = "auth-password", feature = "auth-jwt"))]
    fn set_policy(&mut self, policy: PasswordLoginPolicy) {
        self.policy = policy;
    }

    /// The store the buckets live in, so the login pipeline counts through the
    /// same buckets this limiter does.
    ///
    /// `pub(crate)`: the pipeline-backed `AuthService` is its only caller.
    #[cfg(all(
        feature = "auth-password",
        feature = "auth-jwt",
        feature = "login-pipeline"
    ))]
    pub(crate) fn store(&self) -> Arc<InMemoryLockoutStore> {
        Arc::clone(&self.store)
    }

    /// The fixed-window numbers this limiter counts by.
    #[cfg(all(
        feature = "auth-password",
        feature = "auth-jwt",
        feature = "login-pipeline"
    ))]
    pub(crate) fn lockout_policy(&self) -> LockoutPolicy {
        self.lockout
    }

    /// Record one failed attempt for `key`, failing while the key is blocked.
    ///
    /// The window is fixed, not sliding: it opens on the first counted failure and is
    /// reset once `window_secs + lockout_secs` have elapsed, or once the window has
    /// passed with fewer than `max_attempts` failures. The counter only advances on
    /// this path, so a successful authentication must call
    /// [`LoginRateLimiter::reset`] (the [`AuthService`] login path does); otherwise
    /// earlier failures keep counting against the key until the window rolls over.
    ///
    /// # Errors
    ///
    /// [`KirinoError::Validation`] while the key is inside its lockout window. The
    /// message states only how long to wait - it never reveals account state and
    /// must stay that way, since callers surface it to unauthenticated clients.
    ///
    /// While this limiter's [`PasswordLoginPolicy`]
    /// is `Disabled` the call is a no-op that returns `Ok(())` without taking the
    /// write lock: see [`with_policy`](LoginRateLimiter::with_policy).
    pub async fn check_and_record_failure(&self, key: &str) -> Result<()> {
        if !self.policy.is_enabled() {
            return Ok(());
        }

        // Audit kirino-R1-A1: the bucket key is case-normalized — case
        // variants of one account name share a lockout, and no consumer
        // call site can forget to normalize (the account lookup itself
        // stays exact-match; only the limiter bucket collapses).
        // The attempt slot is taken before the caller verifies anything; the
        // attempt that reaches the limit still gets one, the next is refused.
        let now = Utc::now();
        match self
            .store
            .reserve(&LockKey::account(key), &self.lockout, now)
            .await?
        {
            LockStatus::Clear => Ok(()),
            LockStatus::LockedUntil(until) => {
                let remaining = until
                    .signed_duration_since(now)
                    .to_std()
                    .unwrap_or_default();
                Err(KirinoError::Validation(format!(
                    "too many login attempts, try again in {} seconds",
                    remaining.as_secs()
                ))
                .into())
            }
        }
    }

    /// Forget `key`'s failures, clearing any active lockout.
    ///
    /// Call it only after the identity has actually been proven (a successful login
    /// or registration). Resetting on an unverified request would let an attacker
    /// clear the counter at will.
    ///
    /// A no-op while this limiter's
    /// [`PasswordLoginPolicy`] is `Disabled`, since
    /// no entry can exist to forget - see
    /// [`with_policy`](LoginRateLimiter::with_policy).
    pub async fn reset(&self, key: &str) {
        if !self.policy.is_enabled() {
            return;
        }

        // Same normalization as check_and_record_failure: a success for
        // `Admin` must clear the bucket an `admin` failure filled. The
        // reference store cannot fail; a backend that could is surfaced
        // through the pipeline's lockout port, not here.
        let _ = self.store.clear(&LockKey::account(key)).await;
    }
}

#[derive(Clone)]
pub struct UserRecord {
    pub id: Uuid,
    pub username: String,
    pub(crate) password_hash: String,
    pub display_name: Option<String>,
    pub is_active: bool,
    pub identity: Identity,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
}

/// The `password_hash` of an account that has no local password.
///
/// Accounts created through an external sign-in (a provider, the relay
/// source) carry this sentinel instead of a hash. It is never handed to
/// [`verify_password`]: the password paths read it through
/// [`UserRecord::has_usable_password`] and answer such an account by
/// verifying against the dummy hash — a failed sign-in that costs exactly
/// what a wrong password costs, never an internal hash-format error.
pub const NO_LOCAL_PASSWORD: &str = "!no-local-password!";

impl std::fmt::Debug for UserRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserRecord")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"[redacted]")
            .field("display_name", &self.display_name)
            .field("is_active", &self.is_active)
            .field("identity", &self.identity)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl UserRecord {
    #[must_use]
    pub fn to_public(&self) -> UserInfo {
        UserInfo {
            id: self.id,
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            is_active: self.is_active,
            identity: self.identity.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    /// Whether this account can sign in with a local password.
    ///
    /// `false` for an account created through an external sign-in, whose
    /// hash is the [`NO_LOCAL_PASSWORD`] sentinel. A login panel uses this to
    /// avoid offering a password prompt the account cannot answer.
    #[must_use]
    pub fn has_usable_password(&self) -> bool {
        self.password_hash != NO_LOCAL_PASSWORD
    }
}

#[derive(Debug, Clone)]
pub struct UserInfo {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub is_active: bool,
    pub identity: Identity,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct LoginResult {
    pub token: String,
    pub user_id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub roles: Vec<String>,
    #[cfg(feature = "auth-jwt")]
    pub session_id: Option<uuid::Uuid>,
}

/// A sign-in finished through [`AuthService::complete_login`]: the login
/// result every sign-in path yields, plus how identity was proven.
///
/// [`LoginResult`] itself is deliberately left untouched — it is a public
/// struct with public fields, and adding one would break every consumer that
/// names its fields — so the method travels beside it.
#[derive(Debug, Clone)]
pub struct CompletedLogin {
    /// The login result, identical in shape to what a password sign-in yields.
    pub login: LoginResult,
    /// How identity was proven.
    pub method: AuthMethod,
}

/// Authentication service: registration, login, JWT issuance and password change.
///
/// # First user and the invitation-only model
///
/// The deployment model is invitation-only: accounts are created by an administrator who
/// already holds `rbac.manage`, so a fresh install normally has nobody who can administer it.
/// The **first** account is therefore a deliberate, narrow exemption from that model — it is
/// created without an invitation and it must be able to administer the install, otherwise the
/// install cannot be operated at all. This is an exemption, not a change of the model: the
/// second and every later account goes through the normal invitation path.
///
/// The exemption is opt-in, because the kernel cannot know whether an install bootstraps
/// itself or is seeded by an operator out of band:
///
/// * [`AuthService::new`] starts with the exemption **off** (`auto_admin_first_user = false`),
///   so the first account gets `default_role`.
/// * [`AuthService::with_auto_admin_first_user(true)`](AuthService::with_auto_admin_first_user)
///   turns it on: the first account that is registered against an empty user table receives
///   `first_user_role` (conventionally `"admin"`) instead of `default_role`.
///
/// A consumer that wants the forced behaviour must therefore set the switch explicitly; the
/// opt-in is visible in `examples/auth_service.rs` of this repository and in the workspace
/// services. The grant is guarded by both an in-process latch and an empty-table check, so it
/// can only ever hand out one first-user role, and it is applied to registration only: logging
/// in never changes a role.
///
/// # Password login policy
///
/// The service also carries a
/// [`PasswordLoginPolicy`] - whether the password
/// sign-in method is offered at all. It defaults to
/// [`Enabled`](policy::PasswordLoginPolicy::Enabled) (the historical
/// behaviour) and is turned off with
/// [`with_password_login_policy`](AuthService::with_password_login_policy),
/// which makes [`login`](AuthService::login) and
/// [`login_with_session`](AuthService::login_with_session) refuse the attempt
/// before any credential is read. Third-party-only deployments (the family
/// ERP signs in via Feishu only) configure it from their settings; see the
/// [`policy`] module docs for the full contract.
///
/// # Login pipeline
///
/// With the `login-pipeline` feature (a default one) every password sign-in
/// — [`login`](AuthService::login), [`login_with_session`](AuthService::login_with_session)
/// and [`change_password`](AuthService::change_password) — runs through the
/// [`LoginPipeline`], so the service's own entry point is where the login-time
/// policies execute: lockout, password expiry and first-login rotation, and
/// the second-factor gate — for the password change too, which is parked and
/// finished through [`continue_login`](AuthService::continue_login) when the
/// account's policy demands a factor. The defaults keep the historical behaviour exactly
/// (no password policy, no MFA, the service's own limiter as the lockout
/// store); the `with_*` builders below switch each policy on:
/// [`with_password_policy`](AuthService::with_password_policy),
/// [`with_password_state_store`](AuthService::with_password_state_store),
/// [`with_lockout_store`](AuthService::with_lockout_store),
/// [`with_mfa`](AuthService::with_mfa) and
/// [`with_login_audit`](AuthService::with_login_audit).
///
/// [`login`](AuthService::login) keeps returning a finished [`LoginResult`]
/// and refuses with a typed [`LoginStepRequired`] error when the sign-in
/// needs a second factor or a password change; [`login_step`](AuthService::login_step)
/// returns those as answers, and [`continue_login`](AuthService::continue_login)
/// finishes a parked sign-in.
#[cfg(all(feature = "auth-password", feature = "auth-jwt"))]
pub struct AuthService<DB, P, A>
where
    P: Permission,
    A: AssignmentStore<StringSubject, P>,
{
    db: DB,
    jwt: JwtManager,
    engine: Shared<RbacEngine<StringSubject, P, A>>,
    #[cfg(feature = "rbac-dynamic")]
    arbiter: Option<Shared<AuthorizationArbiter>>,
    rate_limiter: LoginRateLimiter,
    register_rate_limiter: LoginRateLimiter,
    password_login_policy: PasswordLoginPolicy,
    first_user_role: String,
    default_role: String,
    auto_admin_first_user: bool,
    has_first_user: std::sync::atomic::AtomicBool,
    /// What the login pipeline reads for this service: the policies switched
    /// on through the `with_*` builders. The pipeline itself is assembled per
    /// call from these and the limiter, so no builder order can leave a
    /// stale pipeline behind.
    #[cfg(feature = "login-pipeline")]
    login: LoginSettings,
}

/// What [`AuthService::sign_in`] resolved a pipeline grant to: the account,
/// or a stop the client must act on.
#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
enum SignedIn {
    Done(UserRecord),
    NeedsFactor {
        pending_token: String,
        missing: Vec<pipeline::Factor>,
    },
    PasswordChangeRequired {
        reason: PasswordChangeReason,
    },
}

/// The service's user table as the pipeline's credential port.
#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
struct DbCredentialVerifier<DB> {
    db: DB,
    states: Arc<dyn PasswordStateStore>,
}

#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
#[async_trait::async_trait]
impl<DB> CredentialVerifier for DbCredentialVerifier<DB>
where
    DB: UserDatabase,
{
    /// The legacy `authenticate_user` rule, told apart by verdict: an unknown
    /// account is `UnknownAccount` and the pipeline pays the dummy cost; an
    /// inactive account or one without a local password pays the cost **here**
    /// and is `WrongSecret`, so neither answers faster nor differently from a
    /// wrong password.
    async fn verify_password(&self, account: &str, secret: &str) -> Result<CredentialVerdict> {
        let Some(user) = self.db.find_by_username(account).await? else {
            return Ok(CredentialVerdict::UnknownAccount);
        };
        if !user.is_active {
            // Timing equalization, not authentication (see the legacy path's
            // note): the deactivated-account path pays the same Argon2id cost
            // as a wrong password, so response time is not an account-state
            // oracle. The result is discarded on purpose; never an early return.
            let _ = verify_password(secret, &user.password_hash);
            return Ok(CredentialVerdict::WrongSecret);
        }
        // An account without a local password is refused BY the verification,
        // against the dummy hash: the refusal and its cost are one statement.
        let hash = if user.has_usable_password() {
            user.password_hash.as_str()
        } else {
            DUMMY_HASH
        };
        Ok(if verify_password(secret, hash)? {
            CredentialVerdict::Verified
        } else {
            CredentialVerdict::WrongSecret
        })
    }

    /// kirino's in-memory `UserDatabase` has no transaction across its hash
    /// and the state store, so this is a **compensation, not a transaction**:
    /// the hash goes first and the state second, and when the state write
    /// fails the previous hash is put back before the failure is returned, so
    /// the two never disagree for longer than the round trip. A real host
    /// does both in one statement in its own database.
    async fn set_password(
        &self,
        account: &str,
        password_hash: &str,
        state: &PasswordState,
    ) -> Result<()> {
        let user = self
            .db
            .find_by_username(account)
            .await?
            .ok_or_else(|| KirinoError::NotFound("user not found".to_string()))?;
        let previous_hash = user.password_hash.clone();
        self.db.update_password(&user.id, password_hash).await?;
        if let Err(state_error) = self.states.put(account, *state).await {
            if let Err(rollback_error) = self.db.update_password(&user.id, &previous_hash).await {
                return Err(anyhow::anyhow!(
                    "password state write failed ({state_error}); restoring the previous hash failed too ({rollback_error})"
                ));
            }
            return Err(anyhow::Error::context(
                state_error,
                "password state write failed; the previous hash was restored",
            ));
        }
        Ok(())
    }
}

/// The pipeline-facing settings of an [`AuthService`]: every policy the
/// service can switch on, with the historical behaviour as the default.
#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
struct LoginSettings {
    /// Default-keep: no expiry, no forced first-login change.
    password_policy: PasswordPolicy,
    /// Default: in-memory, so nothing is required of a consumer that never
    /// configures a policy.
    password_states: Arc<dyn PasswordStateStore>,
    /// `None` means the service's own login limiter is the lockout store,
    /// so `with_rate_limiter` keeps governing the login path.
    lockout: Option<Arc<dyn LockoutStore>>,
    mfa: Option<MfaSettings>,
    pending_ttl: chrono::Duration,
    audit: Arc<dyn LoginAuditSink>,
}

/// The second-factor setting of an [`AuthService`] and the ports it needs.
#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
struct MfaSettings {
    requirement: MfaRequirement,
    factors: Arc<dyn pipeline::FactorSource>,
    pending: Arc<dyn ConsumableStore<JourneyRecord>>,
}

#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
impl Default for LoginSettings {
    fn default() -> Self {
        Self {
            password_policy: PasswordPolicy::disabled(),
            password_states: Arc::new(crate::rbac::policy::InMemoryPasswordStateStore::new()),
            lockout: None,
            mfa: None,
            // Five minutes: long enough for a user to reach their device,
            // short enough that an abandoned login is not parked for long.
            pending_ttl: chrono::Duration::seconds(300),
            audit: Arc::new(pipeline::NoopLoginAuditSink),
        }
    }
}

/// What [`AuthService::login_step`] answers with: a finished sign-in, or a
/// stop the client must act on.
///
/// Two stops are the client's to resolve — present a factor, change the
/// password — and are answers, not errors. (An account that cannot meet a
/// `Required` second-factor policy is a deployment condition rather than a
/// client step, and is reported as [`LoginStepRequired::NeedsEnrollment`].)
#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum LoginStep {
    /// The policy is satisfied and the token is issued.
    Complete(LoginResult),
    /// The password was right; a second factor is outstanding. Finish with
    /// [`AuthService::continue_login`].
    NeedsFactor {
        /// The single-use token the login is parked under.
        pending_token: String,
        /// What the client must still present.
        missing: Vec<pipeline::Factor>,
    },
    /// The password was right but may be used for nothing but a change: the
    /// session the host mints for it must reach the change-password endpoint
    /// and nothing else.
    PasswordChangeRequired {
        /// Why: still the bootstrap password, or past its maximum age.
        reason: PasswordChangeReason,
    },
    /// A password change parked at [`NeedsFactor`](Self::NeedsFactor) has
    /// been completed through [`AuthService::continue_login`]: the factor was
    /// proven and the new password written. No session is implied; the host
    /// revokes what it wants to and sends the client to sign in again.
    PasswordChanged {
        /// The account whose password changed.
        username: String,
    },
}

/// What [`AuthService::login`] and [`AuthService::login_with_session`]
/// raise when the password was right but the sign-in could not finish: the
/// same stops [`LoginStep`] reports as answers, as a typed error for callers
/// that want one finished result or none. `downcast_ref` to read the stop.
#[cfg(all(
    feature = "auth-password",
    feature = "auth-jwt",
    feature = "login-pipeline"
))]
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum LoginStepRequired {
    /// A second factor is outstanding.
    #[error("a second factor is required before the sign-in can finish")]
    NeedsFactor {
        /// The single-use token the login is parked under.
        pending_token: String,
        /// What the client must still present.
        missing: Vec<pipeline::Factor>,
    },
    /// The password must be changed before the sign-in can finish.
    #[error("the password must be changed before the sign-in can finish")]
    PasswordChangeRequired {
        /// Why: still the bootstrap password, or past its maximum age.
        reason: PasswordChangeReason,
    },
    /// The instance requires a second factor this account has not enrolled;
    /// the host enrolls it through its own factor source.
    #[error("the instance requires a second factor this account has not enrolled")]
    NeedsEnrollment {
        /// What the account must enroll in.
        missing: Vec<pipeline::Factor>,
    },
    /// A parked password change finished: the factor was proven and the new
    /// password stored. No token is issued for it - the caller sends the
    /// client back to sign in with the new password.
    #[error("the password was changed; sign in again with the new one")]
    PasswordChanged {
        /// The account whose password changed.
        username: String,
    },
    /// A factor proof presented to [`AuthService::continue_login`] was
    /// refused. The token the client held is spent; `pending_token` is a
    /// fresh one to retry with while attempts remain, and `None` once the
    /// pending journey is voided (the client starts over).
    #[error("the second factor was refused")]
    FactorRejected {
        /// Wrong proofs still tolerated on this journey.
        attempts_left: u32,
        /// A fresh token to retry with, or `None` when the journey is voided.
        pending_token: Option<String>,
    },
}

#[cfg(all(feature = "auth-password", feature = "auth-jwt"))]
impl<DB, P, A> AuthService<DB, P, A>
where
    DB: UserDatabase,
    P: Permission,
    A: AssignmentStore<StringSubject, P>,
{
    pub fn new(
        db: DB,
        jwt_secret: &str,
        jwt_expiration_hours: i64,
        engine: Shared<RbacEngine<StringSubject, P, A>>,
        first_user_role: &str,
        default_role: &str,
    ) -> Result<Self> {
        Ok(Self {
            db,
            jwt: JwtManager::new(jwt_secret, jwt_expiration_hours)?,
            engine,
            #[cfg(feature = "rbac-dynamic")]
            arbiter: None,
            // Login: 5 failures per 300 s window, then a 900 s lockout. Rationale:
            // five covers a human mistyping a password a few times, while staying far
            // below what an online guessing session would need; the lockout is 3x the
            // window so the block outlives the observation period instead of expiring
            // with it. The exact numbers have no recorded derivation - treat them as
            // tunable policy defaults pending confirmation with security review.
            rate_limiter: LoginRateLimiter::new(5, 300, 900),
            // Registration: 3 failures per 300 s window, then a 1800 s lockout.
            // Stricter than login because account creation is not a repeated human
            // action and is the more attractive automation target (mass registration,
            // name squatting). A rejected duplicate name also counts as a failure,
            // since only a successful registration resets the key. Same caveat as
            // above: defaults without a recorded derivation, pending security review.
            register_rate_limiter: LoginRateLimiter::new(3, 300, 1800),
            // Default-keep: password login stays enabled unless the consumer
            // opts out, so existing callers behave exactly as before.
            password_login_policy: PasswordLoginPolicy::Enabled,
            first_user_role: first_user_role.to_string(),
            default_role: default_role.to_string(),
            auto_admin_first_user: false,
            has_first_user: std::sync::atomic::AtomicBool::new(false),
            // Default-keep: the historical behaviour with every policy off.
            #[cfg(feature = "login-pipeline")]
            login: LoginSettings::default(),
        })
    }

    #[must_use]
    pub fn with_rate_limiter(mut self, limiter: LoginRateLimiter) -> Self {
        // Keep the limiter's policy in step with the service's: a limiter
        // built standalone defaults to Enabled, and leaving it there after
        // the service was set to Disabled would resurrect password-attempt
        // bookkeeping the policy just switched off (builder-order trap,
        // flagged by verification round 1 — the service gate still refuses
        // the login itself, so this is consistency, not a security fix).
        let policy = self.password_login_policy;
        self.rate_limiter = limiter;
        self.rate_limiter.set_policy(policy);
        self
    }

    /// Sets whether the password sign-in method is offered at all.
    ///
    /// With [`Disabled`](policy::PasswordLoginPolicy::Disabled)
    /// the password login entry points ([`login`](AuthService::login) and
    /// [`login_with_session`](AuthService::login_with_session)) refuse every
    /// attempt with a validation error before any credential is looked up,
    /// hashed or compared, and the login rate limiter stops recording
    /// password attempts (see
    /// [`LoginRateLimiter::with_policy`]). This is the configuration shape
    /// for third-party-only deployments - the family ERP keeps Feishu
    /// sign-in only - where each service parses the value from its own
    /// settings with [`PasswordLoginPolicy::parse`](policy::PasswordLoginPolicy::parse)
    /// and fails closed on `None`. The default is
    /// [`Enabled`](policy::PasswordLoginPolicy::Enabled); the policy only
    /// governs the login method, it does not delete stored hashes or change
    /// [`change_password`](AuthService::change_password).
    #[must_use]
    pub fn with_password_login_policy(mut self, policy: PasswordLoginPolicy) -> Self {
        self.password_login_policy = policy;
        self.rate_limiter.set_policy(policy);
        self
    }

    /// The [`PasswordLoginPolicy`] this service
    /// was configured with; [`Enabled`](policy::PasswordLoginPolicy::Enabled)
    /// unless [`with_password_login_policy`](AuthService::with_password_login_policy)
    /// set otherwise. A consumer uses it to decide which sign-in options to
    /// offer in its UI.
    #[must_use]
    pub fn password_login_policy(&self) -> PasswordLoginPolicy {
        self.password_login_policy
    }

    /// Switch on the password policy: expiry and first-login rotation.
    ///
    /// With it on, a sign-in whose [`PasswordState`]
    /// is stale stops at [`LoginStep::PasswordChangeRequired`] instead of
    /// issuing a token. The state is read from the store passed to
    /// [`with_password_state_store`](Self::with_password_state_store) (an
    /// in-memory one by default). Default: [`PasswordPolicy::disabled`], the
    /// historical behaviour.
    #[cfg(feature = "login-pipeline")]
    #[must_use]
    pub fn with_password_policy(mut self, policy: PasswordPolicy) -> Self {
        self.login.password_policy = policy;
        self
    }

    /// Where a password's state is read from and written to.
    ///
    /// A registration records [`PasswordState::rotated`] here, a change
    /// through [`change_password`](Self::change_password) overwrites it, and
    /// a sign-in reads it. Mirror it with a table in production: the in-memory
    /// default forgets every state on restart.
    #[cfg(feature = "login-pipeline")]
    #[must_use]
    pub fn with_password_state_store(mut self, store: Arc<dyn PasswordStateStore>) -> Self {
        self.login.password_states = store;
        self
    }

    /// Count lockouts in a shared store instead of the service's own limiter.
    ///
    /// This is what lets a lockout outlive the process and count across
    /// replicas. The fixed-window numbers stay the login limiter's (see
    /// [`with_rate_limiter`](Self::with_rate_limiter), 5 / 300 / 900 by
    /// default): the store says *where* the buckets live, the limiter's
    /// numbers say *how many*. Default: the limiter's in-process store.
    #[cfg(feature = "login-pipeline")]
    #[must_use]
    pub fn with_lockout_store(mut self, store: Arc<dyn LockoutStore>) -> Self {
        self.login.lockout = Some(store);
        self
    }

    /// Demand a second factor: the requirement, where factors are read and
    /// verified, and where pending logins are parked between requests.
    ///
    /// `factors` is the host's `mfa_factors` table and verifiers; `pending`
    /// any [`ConsumableStore`] of [`JourneyRecord`] (kirino's in-memory one
    /// for a single replica, a DB-backed one to finish a login on another
    /// replica). A sign-in that needs a factor stops at
    /// [`LoginStep::NeedsFactor`] and finishes through
    /// [`continue_login`](Self::continue_login). Default: no second factor.
    #[cfg(feature = "login-pipeline")]
    #[must_use]
    pub fn with_mfa(
        mut self,
        requirement: MfaRequirement,
        factors: Arc<dyn pipeline::FactorSource>,
        pending: Arc<dyn ConsumableStore<JourneyRecord>>,
    ) -> Self {
        self.login.mfa = Some(MfaSettings {
            requirement,
            factors,
            pending,
        });
        self
    }

    /// How long a parked sign-in stays claimable. Default: five minutes.
    #[cfg(feature = "login-pipeline")]
    #[must_use]
    pub fn with_mfa_pending_ttl(mut self, ttl: chrono::Duration) -> Self {
        self.login.pending_ttl = ttl;
        self
    }

    /// Where the pipeline's login events go. Default: nowhere.
    #[cfg(feature = "login-pipeline")]
    #[must_use]
    pub fn with_login_audit(mut self, sink: Arc<dyn LoginAuditSink>) -> Self {
        self.login.audit = sink;
        self
    }

    /// Refuse password login before any credential work when the policy is
    /// `Disabled`.
    ///
    /// The error is a deliberate validation refusal, not
    /// [`KirinoError::AuthenticationFailed`]: the deployment shape (password
    /// login off, use a third-party provider) is public configuration that a
    /// sign-in UI needs to relay, not a guess about one credential.
    fn ensure_password_login_allowed(&self) -> Result<()> {
        if !self.password_login_policy.is_enabled() {
            return Err(KirinoError::Validation(
                "password login is disabled by policy; sign in with a third-party identity provider"
                    .to_string(),
            )
            .into());
        }
        Ok(())
    }

    /// Enables the first-user exemption from the invitation-only model.
    ///
    /// With `enabled = true`, the first account registered against an empty user table is
    /// assigned `first_user_role` (conventionally `"admin"`) instead of `default_role`, so a
    /// fresh install has an administrator without an invitation. This is the only exemption:
    /// every later account goes through the normal invitation path. The default is `false`
    /// (opt-in), see the [`AuthService`] type docs for the rationale.
    #[must_use]
    pub fn with_auto_admin_first_user(mut self, enabled: bool) -> Self {
        self.auto_admin_first_user = enabled;
        self
    }

    #[must_use]
    #[cfg(feature = "rbac-dynamic")]
    pub fn with_arbiter(mut self, arbiter: AuthorizationArbiter) -> Self {
        self.arbiter = Some(Shared::new(arbiter));
        self
    }

    #[cfg(feature = "rbac-dynamic")]
    #[must_use]
    pub fn arbiter(&self) -> Option<Shared<AuthorizationArbiter>> {
        self.arbiter.clone()
    }

    #[must_use]
    pub fn jwt_manager(&self) -> &JwtManager {
        &self.jwt
    }

    #[must_use]
    pub fn engine(&self) -> Shared<RbacEngine<StringSubject, P, A>> {
        self.engine.clone()
    }

    pub async fn register(
        &self,
        username: &str,
        password: &str,
        display_name: Option<&str>,
    ) -> Result<UserInfo> {
        let username = validate_username(username)?;
        validate_password(password)?;

        self.register_rate_limiter
            .check_and_record_failure(&username)
            .await?;

        let result = self.register_impl(&username, password, display_name).await;

        if result.is_ok() {
            self.register_rate_limiter.reset(&username).await;
        }
        result
    }

    async fn register_impl(
        &self,
        username: &str,
        password: &str,
        display_name: Option<&str>,
    ) -> Result<UserInfo> {
        if self.db.find_by_username(username).await?.is_some() {
            return Err(KirinoError::Validation("username already exists".to_string()).into());
        }

        let password_hash = hash_password(password)?;
        let user_id = Uuid::now_v7();
        let now = Utc::now();
        let identity = Identity::Basic {
            id: user_id,
            created_at: now,
        };

        let user = UserRecord {
            id: user_id,
            username: username.to_string(),
            password_hash,
            display_name: display_name.map(ToString::to_string),
            is_active: true,
            identity,
            created_at: now,
            updated_at: now,
        };

        let is_first = self.auto_admin_first_user
            && !self
                .has_first_user
                .swap(true, std::sync::atomic::Ordering::SeqCst)
            && self.db.count_users().await? == 0;

        self.db.create_user(&user).await?;

        // A user-chosen password at registration is a rotation: record its
        // state now, so an expiry policy measures from this day rather than
        // from the account's first tracked login. Fail-closed: a store that
        // cannot record it is reported, not papered over by the adoption rule.
        #[cfg(feature = "login-pipeline")]
        self.login
            .password_states
            .put(&user.username, PasswordState::rotated(now))
            .await?;

        let role_name = if is_first {
            &self.first_user_role
        } else {
            &self.default_role
        };

        let subject = StringSubject::new(user_id.to_string());
        self.engine
            .assignment_store()
            .assign_role(&subject, role_name)
            .await?;

        Ok(user.to_public())
    }

    /// The legacy direct password path, for builds without the login
    /// pipeline. With the feature on, the pipeline runs the same rule over
    /// the [`UserDatabase`] through the adapter below.
    #[cfg(not(feature = "login-pipeline"))]
    async fn authenticate_user(&self, username: &str, password: &str) -> Result<UserRecord> {
        let Some(user) = self.db.find_by_username(username).await? else {
            if let Err(e) = verify_password(password, DUMMY_HASH) {
                tracing::error!(target: "kirino::service::login",
                    error = %e,
                    "dummy hash verification failed"
                );
            }
            return Err(KirinoError::AuthenticationFailed.into());
        };

        if !user.is_active {
            // Timing equalization, not authentication: the deactivated-account path
            // must pay the same Argon2id cost as a wrong password on an active
            // account, otherwise response time becomes an account-state oracle
            // (the unknown-user branch above does the equivalent with DUMMY_HASH).
            // The result is intentionally discarded, and the cost is only paid if
            // `password_hash` is a valid PHC string - which `hash_password`
            // guarantees for anything stored through this crate. Do not remove this
            // call or turn it into an early return.
            let _ = verify_password(password, &user.password_hash);
            return Err(KirinoError::AuthenticationFailed.into());
        }

        // An account without a local password (created through an external
        // sign-in) cannot answer a password prompt. It is refused BY the
        // verification below, against the dummy hash: the refusal and its
        // Argon2id cost are one statement, so a no-password account answers
        // neither faster nor with a different error than a wrong password on
        // a normal one (no account-shape timing oracle, and the sentinel is
        // never parsed as a hash — which would surface as an internal error).
        let hash = if user.has_usable_password() {
            user.password_hash.as_str()
        } else {
            DUMMY_HASH
        };
        if !verify_password(password, hash)? {
            return Err(KirinoError::AuthenticationFailed.into());
        }

        self.rate_limiter.reset(username).await;
        Ok(user)
    }

    /// The service's user table as the pipeline's credential port.
    #[cfg(feature = "login-pipeline")]
    fn credential_verifier(&self) -> Arc<dyn CredentialVerifier> {
        Arc::new(DbCredentialVerifier {
            db: self.db.clone(),
            states: Arc::clone(&self.login.password_states),
        })
    }

    /// Assemble the pipeline from the current settings and the login limiter.
    ///
    /// Per call, not per builder step: `with_rate_limiter` and
    /// `with_password_login_policy` change the limiter in place, and a
    /// pipeline captured earlier would count in a stale store or by stale
    /// numbers.
    #[cfg(feature = "login-pipeline")]
    fn pipeline(&self) -> LoginPipeline {
        let lockout: Arc<dyn LockoutStore> = match &self.login.lockout {
            Some(store) => Arc::clone(store),
            None => self.rate_limiter.store(),
        };
        let mut builder = LoginPipeline::builder(self.credential_verifier())
            .password_policy(self.login.password_policy)
            .password_states(Arc::clone(&self.login.password_states))
            .lockout(lockout, self.rate_limiter.lockout_policy())
            .audit(Arc::clone(&self.login.audit));
        if let Some(mfa) = &self.login.mfa {
            builder = builder.mfa(
                mfa.requirement.clone(),
                Arc::clone(&mfa.factors),
                Arc::clone(&mfa.pending),
                self.login.pending_ttl,
            );
        }
        builder.build()
    }

    /// The limiter's own lockout message, for a lock the pipeline reported.
    #[cfg(feature = "login-pipeline")]
    fn locked_error(until: chrono::DateTime<Utc>) -> anyhow::Error {
        KirinoError::Validation(format!(
            "too many login attempts, try again in {} seconds",
            until
                .signed_duration_since(Utc::now())
                .to_std()
                .unwrap_or_default()
                .as_secs()
        ))
        .into()
    }

    /// The pipeline's refusals in the service's error vocabulary: a refused
    /// credential is the historical `AuthenticationFailed`, a lock the
    /// limiter's own message, a weak password the validation it always was.
    #[cfg(feature = "login-pipeline")]
    fn login_error(error: LoginError) -> anyhow::Error {
        match error {
            // A pending token is a credential too: unknown, spent or expired
            // are one answer, same as a wrong password or proof.
            LoginError::InvalidCredentials
            | LoginError::InvalidFactor
            | LoginError::InvalidPending => KirinoError::AuthenticationFailed.into(),
            LoginError::Locked { until } => Self::locked_error(until),
            LoginError::WeakPassword(message) => KirinoError::Validation(message).into(),
            LoginError::Port(source) => source,
        }
    }

    /// Resolve a username to an **active** account, or refuse.
    ///
    /// Used after the pipeline has proven a credential: the proof was the
    /// adapter's word over the same table, so a miss here means the account
    /// went away in between and is refused, not found.
    #[cfg(feature = "login-pipeline")]
    async fn load_active_user_by_name(&self, username: &str) -> Result<UserRecord> {
        let user = self
            .db
            .find_by_username(username)
            .await?
            .ok_or(KirinoError::AuthenticationFailed)?;
        if !user.is_active {
            return Err(KirinoError::AuthenticationFailed.into());
        }
        Ok(user)
    }

    /// Issue the token every sign-in path yields for `user`: same roles, same
    /// permissions, same `user_id` claim, with or without a session binding.
    async fn issue_login(
        &self,
        user: &UserRecord,
        roles: Vec<String>,
        perm_names: Vec<String>,
        session_id: Option<&str>,
    ) -> Result<LoginResult> {
        let user_id = user.id.to_string();
        let token = self.jwt.issue_with_options(
            &user_id,
            &user.username,
            roles.clone(),
            perm_names,
            session_id.map(str::to_owned),
        )?;
        Ok(LoginResult {
            token,
            user_id,
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            roles,
            session_id: session_id.and_then(|id| id.parse().ok()),
        })
    }

    /// The pipeline over this service's tables: lockout, password state, MFA.
    #[cfg(feature = "login-pipeline")]
    async fn sign_in(&self, username: &str, password: &str) -> Result<SignedIn> {
        self.ensure_password_login_allowed()?;
        let username = username.trim();
        let outcome = self
            .pipeline()
            .password_login(username, password, None)
            .await
            .map_err(Self::login_error)?;
        Ok(match outcome {
            LoginOutcome::Granted { .. } => {
                SignedIn::Done(self.load_active_user_by_name(username).await?)
            }
            LoginOutcome::NeedsFactor {
                pending_token,
                missing,
            } => SignedIn::NeedsFactor {
                pending_token,
                missing,
            },
            LoginOutcome::PasswordChangeRequired { reason } => {
                SignedIn::PasswordChangeRequired { reason }
            }
            LoginOutcome::NeedsEnrollment { missing } => {
                return Err(LoginStepRequired::NeedsEnrollment { missing }.into());
            }
            LoginOutcome::Locked { until } => return Err(Self::locked_error(until)),
        })
    }

    /// Sign in with a username and password and issue the token.
    ///
    /// A sign-in that needs a second factor or a password change is refused
    /// with a typed [`LoginStepRequired`] error rather than issued a token;
    /// [`login_step`](Self::login_step) reports those as answers. A refused
    /// credential is [`KirinoError::AuthenticationFailed`] — one error for an
    /// unknown account and a wrong password alike — and a locked account gets
    /// the limiter's own message.
    pub async fn verify_token(
        &self,
        token: &str,
    ) -> Result<crate::auth::credential::basic::Claims> {
        self.jwt.verify_with_revocation(token).await
    }

    #[must_use]
    pub async fn check_permission(&self, user_id: &str, permission: &P) -> bool {
        let subject = StringSubject::new(user_id);
        self.engine.check(&subject, permission).await
    }

    #[cfg(feature = "rbac-dynamic")]
    #[must_use]
    pub async fn check_static_and_dynamic(
        &self,
        user_id: &str,
        permission: &P,
        action_request: &crate::rbac::dynamic::metrics::ActionRequest,
    ) -> bool {
        let subject = StringSubject::new(user_id);
        if !self.engine.check(&subject, permission).await {
            return false;
        }
        if let Some(ref arbiter) = self.arbiter {
            let verdict = arbiter.authorize(action_request).await;
            return verdict.allowed;
        }
        true
    }

    /// [`complete_login`](Self::complete_login) with a server-side session.
    ///
    /// Mirrors [`login_with_session`](Self::login_with_session) the way
    /// `complete_login` mirrors `login`: the session is created with the
    /// account's effective roles and bound into the token's session claim.
    ///
    /// # Errors
    ///
    /// As [`complete_login`](Self::complete_login), plus whatever the
    /// session manager reports.
    pub async fn complete_login_with_session<SM>(
        &self,
        user_id: &str,
        method: AuthMethod,
        session_mgr: &SM,
        session_ttl: chrono::Duration,
    ) -> Result<(CompletedLogin, crate::rbac::session::Session<StringSubject>)>
    where
        SM: crate::rbac::session::SessionManager<StringSubject>,
    {
        let user = self.load_active_user(user_id).await?;
        let (login, session) = self
            .finish_with_session(&user, session_mgr, session_ttl)
            .await?;
        Ok((CompletedLogin { login, method }, session))
    }

    /// Finish a sign-in whose identity was proven elsewhere.
    ///
    /// The single entry every externally-authenticated sign-in goes through
    /// once the local account is known — a provider callback, the relay
    /// source, a passkey assertion. It resolves the account, refuses an
    /// inactive one, and issues exactly the token [`login`](Self::login)
    /// would: same roles, same permissions, same `user_id` claim. It never
    /// changes roles and never consults the password policy or the rate
    /// limiter — the caller has already authenticated the visitor by another
    /// means, and the password switch says nothing about those.
    ///
    /// Deciding *which* account an external identity maps to (and whether an
    /// unknown one is provisioned, refused or offered a bind step) is the
    /// caller's policy; this method starts after that decision.
    ///
    /// # Errors
    ///
    /// [`KirinoError::Validation`] for a malformed id,
    /// [`KirinoError::NotFound`] for no such account,
    /// [`KirinoError::AuthenticationFailed`] for an inactive account.
    pub async fn complete_login(
        &self,
        user_id: &str,
        method: AuthMethod,
    ) -> Result<CompletedLogin> {
        let user = self.load_active_user(user_id).await?;
        let (roles, perm_names) = self
            .fetch_user_roles_and_perms(&user.id.to_string())
            .await?;
        let login = self.issue_login(&user, roles, perm_names, None).await?;
        Ok(CompletedLogin { login, method })
    }

    /// Resolve a user id to an **active** account, or refuse.
    ///
    /// Shared by `complete_login` and `complete_login_with_session` so both
    /// refuse the same accounts for the same reasons.
    async fn load_active_user(&self, user_id: &str) -> Result<UserRecord> {
        let uid = Uuid::parse_str(user_id)
            .map_err(|_| KirinoError::Validation("invalid user_id".to_string()))?;
        let user = self
            .db
            .find_by_id(&uid)
            .await?
            .ok_or_else(|| KirinoError::NotFound("user not found".to_string()))?;
        if !user.is_active {
            return Err(KirinoError::AuthenticationFailed.into());
        }
        Ok(user)
    }

    pub async fn login(&self, username: &str, password: &str) -> Result<LoginResult> {
        // The pipeline path: the historical result for a finished sign-in, a
        // typed error for a stop.
        #[cfg(feature = "login-pipeline")]
        {
            match self.login_step(username, password).await? {
                LoginStep::Complete(result) => Ok(result),
                LoginStep::NeedsFactor {
                    pending_token,
                    missing,
                } => Err(LoginStepRequired::NeedsFactor {
                    pending_token,
                    missing,
                }
                .into()),
                LoginStep::PasswordChangeRequired { reason } => {
                    Err(LoginStepRequired::PasswordChangeRequired { reason }.into())
                }
                LoginStep::PasswordChanged { username } => {
                    Err(LoginStepRequired::PasswordChanged { username }.into())
                }
            }
        }
        // The legacy direct path for builds without the pipeline.
        #[cfg(not(feature = "login-pipeline"))]
        {
            self.ensure_password_login_allowed()?;
            let username = username.trim();
            self.rate_limiter.check_and_record_failure(username).await?;

            let user = self.authenticate_user(username, password).await?;
            let user_id = user.id.to_string();
            let (roles, perm_names) = self.fetch_user_roles_and_perms(&user_id).await?;
            self.issue_login(&user, roles, perm_names, None).await
        }
    }

    async fn fetch_user_roles_and_perms(
        &self,
        user_id: &str,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let subject = StringSubject::new(user_id);
        let roles = self
            .engine
            .assignment_store()
            .roles_of(&subject)
            .await
            .map_err(|e| {
                tracing::warn!("failed to fetch roles for user {user_id}: {e}");
                KirinoError::AuthorizationDenied("store unavailable".into())
            })?;

        let perm_names: Vec<String> = self
            .engine
            .effective_permissions(&subject)
            .await
            .map_err(|e| {
                tracing::warn!("failed to fetch effective permissions: {e}");
                KirinoError::AuthorizationDenied("store unavailable".into())
            })?
            .into_iter()
            .map(|p| p.name().to_string())
            .collect();

        Ok((roles, perm_names))
    }

    /// Run one password sign-in and report how far it got.
    ///
    /// [`LoginStep::Complete`] is what [`login`](Self::login) returns; the
    /// other two are the stops [`login`](Self::login) raises as
    /// [`LoginStepRequired`], here as answers a sign-in UI can act on: prompt
    /// for a factor and call [`continue_login`](Self::continue_login), or
    /// mint the change-only session the reason asks for.
    ///
    /// # Errors
    ///
    /// As [`login`](Self::login) — a refused credential, a lock, a store
    /// that could not be reached — plus [`LoginStepRequired::NeedsEnrollment`]
    /// for an account that cannot meet a `Required` factor policy.
    #[cfg(feature = "login-pipeline")]
    pub async fn login_step(&self, username: &str, password: &str) -> Result<LoginStep> {
        match self.sign_in(username, password).await? {
            SignedIn::Done(user) => {
                let (roles, perm_names) = self
                    .fetch_user_roles_and_perms(&user.id.to_string())
                    .await?;
                Ok(LoginStep::Complete(
                    self.issue_login(&user, roles, perm_names, None).await?,
                ))
            }
            SignedIn::NeedsFactor {
                pending_token,
                missing,
            } => Ok(LoginStep::NeedsFactor {
                pending_token,
                missing,
            }),
            SignedIn::PasswordChangeRequired { reason } => {
                Ok(LoginStep::PasswordChangeRequired { reason })
            }
        }
    }

    /// Finish a journey that stopped at [`LoginStep::NeedsFactor`]: present a
    /// factor for a parked sign-in, or for a parked password change.
    ///
    /// The pending token is single-use whatever happens: a wrong proof does
    /// not leave it live for a replay. A refused proof is raised as
    /// [`LoginStepRequired::FactorRejected`] carrying a **fresh** token to
    /// retry with while attempts remain, and `None` once the journey is voided.
    /// When the policy needs more than one factor the answer is
    /// [`LoginStep::NeedsFactor`] again, under a **new** token. A parked
    /// password change that completes is [`LoginStep::PasswordChanged`]; a
    /// parked sign-in that completes is [`LoginStep::Complete`], with the
    /// plain session [`login`](Self::login) issues (no server-side session is
    /// created on this path).
    ///
    /// # Errors
    ///
    /// [`KirinoError::AuthenticationFailed`] for an unknown, spent or expired
    /// token, or a proof the journey cannot use; the lockout message while
    /// the account is blocked.
    #[cfg(feature = "login-pipeline")]
    pub async fn continue_login(
        &self,
        pending_token: &str,
        factor: &Presented,
        proof: &str,
        hop: Option<&str>,
    ) -> Result<LoginStep> {
        self.ensure_password_login_allowed()?;
        match self
            .pipeline()
            .complete_login(pending_token, factor, proof, hop)
            .await
            .map_err(Self::login_error)?
        {
            FactorOutcome::Granted { account, .. } => {
                let user = self.load_active_user_by_name(&account).await?;
                let (roles, perm_names) = self
                    .fetch_user_roles_and_perms(&user.id.to_string())
                    .await?;
                Ok(LoginStep::Complete(
                    self.issue_login(&user, roles, perm_names, None).await?,
                ))
            }
            FactorOutcome::PasswordChanged { account, .. } => {
                // The change is written: the account's sessions go with the
                // old password, as they do on the unparked path.
                let user = self.load_active_user_by_name(&account).await?;
                self.jwt.revoke_all_for_user(&user.id.to_string()).await;
                Ok(LoginStep::PasswordChanged { username: account })
            }
            FactorOutcome::NeedMore {
                pending_token,
                missing,
                ..
            } => Ok(LoginStep::NeedsFactor {
                pending_token,
                missing,
            }),
            FactorOutcome::Rejected {
                attempts_left,
                pending_token,
            } => Err(LoginStepRequired::FactorRejected {
                attempts_left,
                pending_token,
            }
            .into()),
        }
    }

    /// Change a password: verify the current one, store the new one.
    ///
    /// With the login pipeline (a default feature) the change runs through it
    /// and is gated like a sign-in, because it verifies a password and writes
    /// a credential: a locked account is refused before anything is read; a
    /// wrong current password takes an attempt slot against the lockout; the
    /// new one must pass the kernel's strength rules; and under a second-factor
    /// policy the change is **parked** and raised as
    /// [`LoginStepRequired::NeedsFactor`] — it is written only when
    /// [`continue_login`](Self::continue_login) proves the factor, answering
    /// [`LoginStep::PasswordChanged`]. Otherwise the fresh hash is stored
    /// together with a
    /// [`PasswordState::rotated`](crate::rbac::policy::PasswordState::rotated)
    /// state, which is what an expiry policy measures from. Every session of
    /// the account is revoked once the change is written.
    ///
    /// # Errors
    ///
    /// [`KirinoError::Validation`] for a malformed id or a weak new password,
    /// [`KirinoError::NotFound`] for no such account,
    /// [`KirinoError::AuthenticationFailed`] for a wrong current password,
    /// [`LoginStepRequired::NeedsFactor`] / [`LoginStepRequired::NeedsEnrollment`]
    /// under a second-factor policy.
    pub async fn change_password(
        &self,
        user_id: &str,
        old_password: &str,
        new_password: &str,
    ) -> Result<()> {
        let uid = Uuid::parse_str(user_id)
            .map_err(|_| KirinoError::Validation("invalid user_id".to_string()))?;

        let user = self
            .db
            .find_by_id(&uid)
            .await?
            .ok_or_else(|| KirinoError::NotFound("user not found".to_string()))?;

        #[cfg(feature = "login-pipeline")]
        {
            match self
                .pipeline()
                .change_password(&user.username, old_password, new_password, None)
                .await
                .map_err(Self::login_error)?
            {
                PasswordChangeOutcome::Changed => {}
                PasswordChangeOutcome::NeedsFactor {
                    pending_token,
                    missing,
                } => {
                    return Err(LoginStepRequired::NeedsFactor {
                        pending_token,
                        missing,
                    }
                    .into())
                }
                PasswordChangeOutcome::NeedsEnrollment { missing } => {
                    return Err(LoginStepRequired::NeedsEnrollment { missing }.into())
                }
            }
            self.jwt.revoke_all_for_user(user_id).await;
            Ok(())
        }

        #[cfg(not(feature = "login-pipeline"))]
        {
            // An account with no local password is refused BY the verification,
            // against the dummy hash — the same failed-verification answer and
            // the same cost as a wrong old password, never an internal
            // hash-format error from parsing the sentinel.
            let current = if user.has_usable_password() {
                user.password_hash.as_str()
            } else {
                DUMMY_HASH
            };
            if !verify_password(old_password, current)? {
                return Err(KirinoError::AuthenticationFailed.into());
            }

            validate_password(new_password)?;

            let new_hash = hash_password(new_password)?;
            self.jwt.revoke_all_for_user(user_id).await;
            self.db.update_password(&uid, &new_hash).await
        }
    }

    pub async fn list_users(&self) -> Result<Vec<UserInfo>> {
        let users = self.db.list_users().await?;
        Ok(users.iter().map(UserRecord::to_public).collect())
    }

    pub async fn delete_user(&self, user_id: &str) -> Result<bool> {
        let uid = Uuid::parse_str(user_id)
            .map_err(|_| KirinoError::Validation("invalid user_id".to_string()))?;
        self.jwt.revoke_all_for_user(user_id).await;
        self.db.delete_user(&uid).await
    }

    /// [`login`](Self::login) with a server-side session: the session is
    /// created with the account's effective roles and bound into the token's
    /// session claim.
    ///
    /// Runs the same login pipeline; a sign-in that needs a second factor or
    /// a password change is refused with [`LoginStepRequired`] exactly as
    /// [`login`](Self::login) refuses it. (A parked sign-in is finished
    /// through [`continue_login`](Self::continue_login), which issues the
    /// plain session; there is no session-bound variant of that step.)
    ///
    /// # Errors
    ///
    /// As [`login`](Self::login), plus whatever the session manager reports.
    pub async fn login_with_session<SM>(
        &self,
        username: &str,
        password: &str,
        session_mgr: &SM,
        session_ttl: chrono::Duration,
    ) -> Result<(LoginResult, crate::rbac::session::Session<StringSubject>)>
    where
        SM: crate::rbac::session::SessionManager<StringSubject>,
    {
        // The pipeline path.
        #[cfg(feature = "login-pipeline")]
        let user = match self.sign_in(username, password).await? {
            SignedIn::Done(user) => user,
            SignedIn::NeedsFactor {
                pending_token,
                missing,
            } => {
                return Err(LoginStepRequired::NeedsFactor {
                    pending_token,
                    missing,
                }
                .into())
            }
            SignedIn::PasswordChangeRequired { reason } => {
                return Err(LoginStepRequired::PasswordChangeRequired { reason }.into())
            }
        };
        // The legacy direct path for builds without the pipeline.
        #[cfg(not(feature = "login-pipeline"))]
        let user = {
            self.ensure_password_login_allowed()?;
            let username_trimmed = username.trim();
            self.rate_limiter
                .check_and_record_failure(username_trimmed)
                .await?;
            self.authenticate_user(username_trimmed, password).await?
        };

        self.finish_with_session(&user, session_mgr, session_ttl)
            .await
    }

    /// Bind a server-side session for a proven account and issue the token
    /// that carries it: the shared tail of every session-bound sign-in.
    async fn finish_with_session<SM>(
        &self,
        user: &UserRecord,
        session_mgr: &SM,
        session_ttl: chrono::Duration,
    ) -> Result<(LoginResult, crate::rbac::session::Session<StringSubject>)>
    where
        SM: crate::rbac::session::SessionManager<StringSubject>,
    {
        let (roles, perm_names) = self
            .fetch_user_roles_and_perms(&user.id.to_string())
            .await?;

        let active_roles: HashSet<String> = roles.iter().cloned().collect();
        let subject = StringSubject::new(user.id.to_string());
        let session = session_mgr
            .create_session(&subject, active_roles, session_ttl)
            .await?;

        let session_id = session.id.to_string();
        let login = self
            .issue_login(user, roles, perm_names, Some(&session_id))
            .await?;
        Ok((login, session))
    }

    pub async fn logout<SM>(&self, _user_id: &str, session_id: Uuid, session_mgr: &SM) -> Result<()>
    where
        SM: crate::rbac::session::SessionManager<StringSubject>,
    {
        self.jwt.revoke_session(&session_id.to_string()).await;
        session_mgr.destroy_session(session_id).await
    }
}

/// Build an RBAC engine using the hierarchical `Permission` enum.
#[must_use]
pub fn build_default_engine() -> Shared<
    RbacEngine<
        StringSubject,
        crate::rbac::permission::Permission,
        InMemoryAssignmentStore<StringSubject, crate::rbac::permission::Permission>,
    >,
> {
    use crate::rbac::permission::Permission;

    let mut role_reg = StaticRoleRegistry::new();
    role_reg.register(SimpleRole::new(
        "admin",
        Permission::all().into_iter().collect(),
    ));
    role_reg.register(SimpleRole::new(
        "operator",
        Permission::all()
            .into_iter()
            .filter(|p: &Permission| p.domain() != "system" && p.domain() != "rbac")
            .collect(),
    ));
    role_reg.register(SimpleRole::new(
        "member",
        Permission::all()
            .into_iter()
            .filter(|p: &Permission| {
                matches!(
                    p.name(),
                    "provider.list"
                        | "provider.use"
                        | "mcp.list"
                        | "mcp.use"
                        | "agent.list"
                        | "agent.use"
                        | "channel.list"
                        | "channel.use"
                        | "workspace.list"
                        | "workspace.create"
                        | "device.list"
                        | "device.connect"
                )
            })
            .collect(),
    ));
    role_reg.register(SimpleRole::new(
        "viewer",
        Permission::all()
            .into_iter()
            .filter(|p| p.name().ends_with(".list") || p.name() == "deploy.read")
            .collect(),
    ));

    let perm_reg = StaticPermissionRegistry::new(Permission::all().into_iter().collect());
    let store = InMemoryAssignmentStore::new();

    Shared::new(RbacEngine::new(role_reg, perm_reg, store))
}

#[async_trait::async_trait]
pub trait UserDatabase: Send + Sync + Clone + 'static {
    async fn create_user(&self, user: &UserRecord) -> Result<()>;
    async fn find_by_username(&self, username: &str) -> Result<Option<UserRecord>>;
    async fn find_by_id(&self, id: &Uuid) -> Result<Option<UserRecord>>;
    async fn update_password(&self, id: &Uuid, new_hash: &str) -> Result<()>;
    async fn delete_user(&self, id: &Uuid) -> Result<bool>;
    async fn list_users(&self) -> Result<Vec<UserRecord>>;
    async fn count_users(&self) -> Result<u64>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_username_valid() {
        assert_eq!(validate_username("alice").unwrap(), "alice");
        assert_eq!(validate_username("bob_123").unwrap(), "bob_123");
        assert_eq!(validate_username("user.name").unwrap(), "user.name");
        assert_eq!(validate_username("a-b").unwrap(), "a-b");
    }

    #[test]
    fn test_validate_username_too_short() {
        assert!(validate_username("a").is_err());
        assert!(validate_username("").is_err());
    }

    #[test]
    fn test_validate_username_too_long() {
        let long = "a".repeat(65);
        assert!(validate_username(&long).is_err());
    }

    #[test]
    fn test_validate_username_exactly_max_length() {
        let max = "a".repeat(64);
        assert!(validate_username(&max).is_ok());
    }

    #[test]
    fn test_validate_username_invalid_chars() {
        assert!(validate_username("alice bob").is_err());
        assert!(validate_username("alice@domain").is_err());
        assert!(validate_username("用户").is_err());
        assert!(validate_username("user!name").is_err());
    }

    #[test]
    fn test_validate_username_whitespace_only() {
        assert!(validate_username("  ").is_err());
    }

    #[test]
    fn test_validate_username_trimmed() {
        assert_eq!(validate_username("  ab  ").unwrap(), "ab");
    }

    #[test]
    fn test_validate_password_valid() {
        assert!(validate_password("Password1!").is_ok());
        assert!(validate_password("Abcdefg1").is_ok());
        assert!(validate_password("HELLOworld123!").is_ok());
    }

    #[test]
    fn test_validate_password_too_short() {
        assert!(validate_password("Ab1!").is_err());
    }

    #[test]
    fn test_validate_password_exactly_8() {
        assert!(validate_password("Abcd123!").is_ok());
    }

    #[test]
    fn test_validate_password_too_long() {
        let long = "Aa1!".repeat(33);
        assert!(validate_password(&long).is_err());
    }

    #[test]
    fn test_validate_password_exactly_max() {
        let max = "A".repeat(96) + "a1!";
        assert!(validate_password(&max).is_ok());
    }

    #[test]
    fn test_validate_password_only_two_categories() {
        assert!(validate_password("abcdefgh").is_err());
        assert!(validate_password("ABCDEFGH").is_err());
        assert!(validate_password("12345678").is_err());
        assert!(validate_password("abcdABCD").is_err());
        assert!(validate_password("abcd1234").is_err());
        assert!(validate_password("ABCD1234").is_err());
    }

    #[test]
    fn test_validate_password_exactly_three_categories() {
        assert!(validate_password("ABCDefgh1").is_ok());
        assert!(validate_password("Abcd1234").is_ok());
        assert!(validate_password("abcd123!").is_ok());
    }

    #[test]
    fn test_validate_password_unicode_uppercase_lowercase() {
        assert!(
            validate_password("Élève1!").is_ok(),
            "French accented chars should work"
        );
        assert!(
            validate_password("ÜberCafé1!").is_ok(),
            "German umlauts should work"
        );
        assert!(
            validate_password("Niño123!").is_ok(),
            "Spanish tilde should work"
        );
        assert!(
            validate_password("中文密码A1!").is_ok(),
            "CJK + ascii uppercase + digit + special"
        );
    }

    #[test]
    fn test_validate_password_unicode_all_one_category() {
        assert!(
            validate_password("abcdefgh").is_err(),
            "only lowercase fails"
        );
        assert!(
            validate_password("ÉÉÉÉÉÉÉÉ").is_err(),
            "only unicode uppercase fails"
        );
        assert!(
            validate_password("汉字汉字汉字汉字").is_err(),
            "only CJK fails"
        );
    }

    #[test]
    fn test_validate_password_unicode_with_special() {
        assert!(
            validate_password("Passエンド1!").is_ok(),
            "mixed ascii + CJK + special"
        );
    }

    #[tokio::test]
    async fn test_rate_limiter_allows_under_max() {
        let limiter = LoginRateLimiter::new(3, 300, 900);
        assert!(limiter.check_and_record_failure("user").await.is_ok());
        assert!(limiter.check_and_record_failure("user").await.is_ok());
        assert!(limiter.check_and_record_failure("user").await.is_ok());
    }

    /// Audit kirino-R1-A1: the rate-limit KEY is case-normalized, so
    /// `Admin` and `admin` share one bucket — a consumer store that
    /// matches usernames case-insensitively cannot be turned into N
    /// per-variant lockout bypasses. (The account lookup itself stays
    /// exact-match; only the limiter bucket collapses.)
    #[tokio::test]
    async fn test_rate_limiter_keys_share_one_bucket_across_case() {
        let limiter = LoginRateLimiter::new(3, 300, 900);
        limiter.check_and_record_failure("Admin").await.unwrap();
        limiter.check_and_record_failure("ADMIN").await.unwrap();
        limiter.check_and_record_failure("admin").await.unwrap();
        assert!(
            limiter.check_and_record_failure("aDmin").await.is_err(),
            "case variants must share one lockout bucket"
        );
        assert!(
            limiter.check_and_record_failure(" admin ").await.is_err(),
            "whitespace-trimmed case variants share the bucket too"
        );
        // Audit R1 suggestion: the RESET path normalizes too — three
        // failures under one case, a success under another must still
        // clear the shared bucket.
        limiter.reset("ADMIN").await;
        assert!(
            limiter.check_and_record_failure("admin").await.is_ok(),
            "reset must clear the bucket regardless of key case"
        );
    }

    #[tokio::test]
    async fn test_rate_limiter_blocks_at_max() {
        let limiter = LoginRateLimiter::new(3, 300, 900);
        limiter.check_and_record_failure("user").await.unwrap();
        limiter.check_and_record_failure("user").await.unwrap();
        limiter.check_and_record_failure("user").await.unwrap();
        assert!(limiter.check_and_record_failure("user").await.is_err());
    }

    #[tokio::test]
    async fn test_rate_limiter_independent_keys() {
        let limiter = LoginRateLimiter::new(2, 300, 900);
        limiter.check_and_record_failure("user-a").await.unwrap();
        limiter.check_and_record_failure("user-a").await.unwrap();
        assert!(limiter.check_and_record_failure("user-a").await.is_err());
        assert!(limiter.check_and_record_failure("user-b").await.is_ok());
    }

    #[tokio::test]
    async fn test_rate_limiter_reset() {
        let limiter = LoginRateLimiter::new(2, 300, 900);
        limiter.check_and_record_failure("user").await.unwrap();
        limiter.check_and_record_failure("user").await.unwrap();
        limiter.reset("user").await;
        assert!(limiter.check_and_record_failure("user").await.is_ok());
        assert!(limiter.check_and_record_failure("user").await.is_ok());
        assert!(limiter.check_and_record_failure("user").await.is_err());
    }

    #[tokio::test]
    async fn test_rate_limiter_reset_nonexistent_key() {
        let limiter = LoginRateLimiter::new(2, 300, 900);
        limiter.reset("nonexistent").await;
        assert!(limiter
            .check_and_record_failure("nonexistent")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_rate_limiter_window_reset_below_max() {
        let limiter = LoginRateLimiter::new(5, 1, 60);
        limiter.check_and_record_failure("user").await.unwrap();
        limiter.check_and_record_failure("user").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(limiter.check_and_record_failure("user").await.is_ok());
    }

    #[tokio::test]
    async fn test_rate_limiter_lockout_persists_during_window() {
        let limiter = LoginRateLimiter::new(2, 60, 60);
        limiter.check_and_record_failure("user").await.unwrap();
        limiter.check_and_record_failure("user").await.unwrap();
        assert!(limiter.check_and_record_failure("user").await.is_err());
    }

    #[test]
    fn test_rate_limiter_default_policy_is_enabled() {
        // Default-keep: a limiter built without an explicit policy keeps
        // counting, exactly as before the policy existed.
        let limiter = LoginRateLimiter::new(3, 300, 900);
        assert_eq!(limiter.policy(), PasswordLoginPolicy::Enabled);
    }

    #[tokio::test]
    async fn test_rate_limiter_with_policy_disabled_records_nothing() {
        let limiter = LoginRateLimiter::new(2, 300, 900).with_policy(PasswordLoginPolicy::Disabled);
        assert_eq!(limiter.policy(), PasswordLoginPolicy::Disabled);

        // Far past max_attempts, yet every call succeeds: the Disabled path
        // neither blocks nor counts.
        for _ in 0..10 {
            assert!(limiter.check_and_record_failure("user").await.is_ok());
        }
        limiter.reset("user").await;

        // No bucket was ever created: Disabled means no bookkeeping at all.
        assert!(limiter.store.is_empty().await);
    }

    /// The limiter is a thin wrapper over its store: the call that reaches the
    /// limit is counted (`Ok`), the store then reports the block, and the next
    /// call surfaces the limiter's own message with the remaining time.
    #[tokio::test]
    async fn test_rate_limiter_is_its_store_under_the_limitters_message() {
        let limiter = LoginRateLimiter::new(2, 300, 900);
        let key = LockKey::account("alice");
        limiter.check_and_record_failure("alice").await.unwrap();
        limiter.check_and_record_failure("alice").await.unwrap();
        assert!(matches!(
            limiter.store.status(&key, Utc::now()).await.unwrap(),
            LockStatus::LockedUntil(_)
        ));
        let err = limiter
            .check_and_record_failure("alice")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("too many login attempts, try again in"),
            "{err}"
        );
        assert!(
            err.contains("1200 seconds") || err.contains("1199 seconds"),
            "the whole window plus lockout is what remains: {err}"
        );
        limiter.reset("ALICE").await;
        assert_eq!(
            limiter.store.status(&key, Utc::now()).await.unwrap(),
            LockStatus::Clear
        );
        assert!(limiter.check_and_record_failure("alice").await.is_ok());
    }

    #[cfg(all(feature = "auth-password", feature = "auth-jwt"))]
    mod password_login_policy {
        use super::*;
        use crate::{
            database::memory::InMemoryUserDatabase,
            rbac::{
                permission::Permission, session::InMemorySessionManager,
                store::memory::InMemoryAssignmentStore, subject::StringSubject,
            },
        };

        type Service = AuthService<
            InMemoryUserDatabase,
            Permission,
            InMemoryAssignmentStore<StringSubject, Permission>,
        >;

        fn make_auth() -> Service {
            AuthService::new(
                InMemoryUserDatabase::new(),
                "test-secret-that-is-at-least-32-bytes-long",
                24,
                build_default_engine(),
                "admin",
                "viewer",
            )
            .unwrap()
        }

        fn make_session_mgr() -> InMemorySessionManager<StringSubject, Permission> {
            InMemorySessionManager::new(InMemoryAssignmentStore::new())
        }

        #[tokio::test]
        async fn test_default_policy_keeps_password_login_enabled() {
            let auth = make_auth();
            assert_eq!(auth.password_login_policy(), PasswordLoginPolicy::Enabled);

            auth.register("alice", "Password123!", None).await.unwrap();
            let result = auth.login("alice", "Password123!").await.unwrap();
            assert_eq!(result.username, "alice");
        }

        #[test]
        fn test_builder_order_limiter_inherits_service_policy() {
            // R1 finding: with_rate_limiter AFTER with_password_login_policy
            // must not resurrect Enabled bookkeeping on the fresh limiter.
            let svc = make_auth()
                .with_password_login_policy(PasswordLoginPolicy::Disabled)
                .with_rate_limiter(LoginRateLimiter::new(5, 300, 900));
            assert_eq!(svc.rate_limiter.policy(), PasswordLoginPolicy::Disabled);
            // Reverse order: the policy setter stays authoritative.
            let svc2 = make_auth()
                .with_rate_limiter(LoginRateLimiter::new(5, 300, 900))
                .with_password_login_policy(PasswordLoginPolicy::Disabled);
            assert_eq!(svc2.rate_limiter.policy(), PasswordLoginPolicy::Disabled);
        }

        #[tokio::test]
        async fn test_disabled_policy_rejects_login_before_credentials() {
            let auth = make_auth().with_password_login_policy(PasswordLoginPolicy::Disabled);
            assert_eq!(auth.password_login_policy(), PasswordLoginPolicy::Disabled);

            auth.register("alice", "Password123!", None).await.unwrap();

            // Even the correct password is refused: the gate precedes any
            // credential lookup, hash or comparison.
            let err = auth.login("alice", "Password123!").await.unwrap_err();
            assert!(
                err.to_string().contains("password login is disabled"),
                "expected the policy refusal, got: {err}"
            );
        }

        #[tokio::test]
        async fn test_disabled_policy_performs_no_rate_limit_bookkeeping() {
            let auth = make_auth()
                .with_rate_limiter(LoginRateLimiter::new(2, 300, 900))
                .with_password_login_policy(PasswordLoginPolicy::Disabled);
            auth.register("alice", "Password123!", None).await.unwrap();

            // Way past the limiter's max_attempts, yet every attempt yields
            // the policy refusal, never "too many login attempts": the
            // password-attempt bookkeeping never runs.
            for _ in 0..6 {
                let err = auth.login("alice", "wrong").await.unwrap_err();
                assert!(
                    err.to_string().contains("password login is disabled"),
                    "expected the policy refusal, got: {err}"
                );
            }
        }

        #[tokio::test]
        async fn test_disabled_policy_rejects_login_with_session() {
            let auth = make_auth().with_password_login_policy(PasswordLoginPolicy::Disabled);
            auth.register("alice", "Password123!", None).await.unwrap();

            let mgr = make_session_mgr();
            let err = auth
                .login_with_session("alice", "Password123!", &mgr, chrono::Duration::hours(1))
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("password login is disabled"),
                "expected the policy refusal, got: {err}"
            );
        }

        #[tokio::test]
        async fn test_disabled_policy_keeps_registration_and_change_password() {
            let auth = make_auth().with_password_login_policy(PasswordLoginPolicy::Disabled);

            // The policy governs the login method, not the credential data:
            // registration still works...
            let user = auth.register("alice", "Password123!", None).await.unwrap();

            // ...and an account that holds a credential can still rotate it.
            auth.change_password(&user.id.to_string(), "Password123!", "NewPassword456!")
                .await
                .unwrap();
        }
    }

    #[cfg(all(feature = "auth-password", feature = "auth-jwt"))]
    mod complete_login {
        use super::*;
        use crate::{
            database::memory::InMemoryUserDatabase,
            rbac::{
                permission::Permission, session::InMemorySessionManager,
                store::memory::InMemoryAssignmentStore, subject::StringSubject,
            },
        };

        type Service = AuthService<
            InMemoryUserDatabase,
            Permission,
            InMemoryAssignmentStore<StringSubject, Permission>,
        >;

        fn make_auth() -> Service {
            AuthService::new(
                InMemoryUserDatabase::new(),
                "test-secret-that-is-at-least-32-bytes-long",
                24,
                build_default_engine(),
                "admin",
                "viewer",
            )
            .unwrap()
        }

        fn make_session_mgr() -> InMemorySessionManager<StringSubject, Permission> {
            InMemorySessionManager::new(InMemoryAssignmentStore::new())
        }

        #[tokio::test]
        async fn test_complete_login_issues_the_token_password_login_would() {
            let auth = make_auth();
            let user = auth.register("alice", "Password123!", None).await.unwrap();
            let via_password = auth.login("alice", "Password123!").await.unwrap();

            let method = AuthMethod::Oauth {
                provider: "example-idp".to_owned(),
            };
            let result = auth
                .complete_login(&user.id.to_string(), method.clone())
                .await
                .unwrap();

            // MUT:same-token-shape — externally proven sign-ins must carry the same
            // identity and roles the password path issues, only the method differs.
            assert_eq!(result.login.user_id, via_password.user_id);
            assert_eq!(result.login.username, via_password.username);
            assert_eq!(result.login.display_name, via_password.display_name);
            assert_eq!(result.login.roles, via_password.roles);
            assert_eq!(result.method, method);
            assert_eq!(result.login.session_id, None);

            // In this claim set `sub` is the username and the id rides `user_id`.
            let claims = auth.verify_token(&result.login.token).await.unwrap();
            assert_eq!(claims.sub, "alice");
            assert_eq!(claims.user_id, result.login.user_id);
        }

        #[tokio::test]
        async fn test_complete_login_ignores_the_password_switch() {
            // The password switch says nothing about sign-ins proven elsewhere;
            // a relay-only deployment (password refused) must still be able to
            // finish an externally proven sign-in.
            let auth = make_auth().with_password_login_policy(PasswordLoginPolicy::Disabled);
            let user = auth.register("alice", "Password123!", None).await.unwrap();
            assert!(auth.login("alice", "Password123!").await.is_err());

            let result = auth
                .complete_login(&user.id.to_string(), AuthMethod::Relay)
                .await
                .expect("externally proven sign-in is not subject to the password switch");
            assert_eq!(result.method, AuthMethod::Relay);
            assert_eq!(result.login.username, "alice");
        }

        #[tokio::test]
        async fn test_complete_login_ignores_the_rate_limiter() {
            // MUT:limiter-independent — once the limiter has locked the username,
            // the password path is refused and the external path is not.
            let auth = make_auth().with_rate_limiter(LoginRateLimiter::new(1, 300, 900));
            let user = auth.register("alice", "Password123!", None).await.unwrap();
            assert!(auth
                .rate_limiter
                .check_and_record_failure("alice")
                .await
                .is_ok());
            assert!(
                auth.rate_limiter
                    .check_and_record_failure("alice")
                    .await
                    .is_err(),
                "the limiter is now closed"
            );
            assert!(
                auth.login("alice", "Password123!").await.is_err(),
                "password path is locked out"
            );

            let result = auth
                .complete_login(&user.id.to_string(), AuthMethod::Relay)
                .await
                .expect("externally proven sign-in is not subject to the password limiter");
            assert_eq!(result.login.username, "alice");
        }

        #[tokio::test]
        async fn test_complete_login_refuses_malformed_unknown_and_inactive() {
            let auth = make_auth();
            auth.register("alice", "Password123!", None).await.unwrap();

            let malformed = auth
                .complete_login("not-a-uuid", AuthMethod::Relay)
                .await
                .unwrap_err();
            assert!(
                malformed.to_string().contains("invalid user_id"),
                "{malformed}"
            );

            let unknown = auth
                .complete_login(&Uuid::new_v4().to_string(), AuthMethod::Relay)
                .await
                .unwrap_err();
            assert!(unknown.to_string().contains("user not found"), "{unknown}");

            // MUT:inactive-refused — a deactivated account must not be signed in
            // through the external path any more than through the password path.
            let sleeper_id = Uuid::new_v4();
            let now = Utc::now();
            auth.db
                .create_user(&UserRecord {
                    id: sleeper_id,
                    username: "sleeper".to_owned(),
                    // A real hash, so the inactive account is refused for being
                    // inactive — not for lacking a password.
                    password_hash: hash_password("Password123!").expect("hash"),
                    display_name: None,
                    is_active: false,
                    identity: crate::models::identity::Identity::Basic {
                        id: sleeper_id,
                        created_at: now,
                    },
                    created_at: now,
                    updated_at: now,
                })
                .await
                .expect("create inactive account");
            let inactive = auth
                .complete_login(&sleeper_id.to_string(), AuthMethod::Passkey)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    inactive.downcast_ref::<KirinoError>(),
                    Some(KirinoError::AuthenticationFailed)
                ),
                "expected AuthenticationFailed, got {inactive}"
            );
        }

        #[tokio::test]
        async fn test_complete_login_with_session_binds_a_real_session() {
            let auth = make_auth();
            let user = auth.register("alice", "Password123!", None).await.unwrap();
            let sessions = make_session_mgr();

            let (result, session) = auth
                .complete_login_with_session(
                    &user.id.to_string(),
                    AuthMethod::Relay,
                    &sessions,
                    chrono::Duration::minutes(5),
                )
                .await
                .unwrap();

            assert_eq!(result.method, AuthMethod::Relay);
            assert_eq!(result.login.session_id, Some(session.id));
            let claims = auth.verify_token(&result.login.token).await.unwrap();
            assert_eq!(claims.session_id, Some(session.id.to_string()));
        }

        #[tokio::test]
        async fn a_no_password_login_pays_exactly_one_full_verification() {
            use crate::auth::passport::static_password::verify_probe;

            let auth = make_auth();
            let user = auth.register("alice", "Password123!", None).await.unwrap();
            auth.db
                .update_password(&user.id, NO_LOCAL_PASSWORD)
                .await
                .unwrap();
            let _ = verify_probe::take();

            let refused = auth.login("alice", "Password123!").await.unwrap_err();
            assert!(
                matches!(
                    refused.downcast_ref::<KirinoError>(),
                    Some(KirinoError::AuthenticationFailed)
                ),
                "expected AuthenticationFailed, got {refused}"
            );
            // MUT:refusal-pays-the-cost — the refusal must be the outcome of exactly
            // one verification, and that verification must be against the
            // full-cost dummy hash. An early return, a skipped verification or a
            // cheaper hash each break one of the two halves.
            assert_eq!(
                verify_probe::take(),
                vec![DUMMY_HASH.to_owned()],
                "exactly one verification, against the dummy hash"
            );
        }

        #[tokio::test]
        async fn a_wrong_password_on_a_real_account_is_verified_against_its_own_hash() {
            use crate::auth::passport::static_password::verify_probe;

            let auth = make_auth();
            auth.register("alice", "Password123!", None).await.unwrap();
            let _ = verify_probe::take();

            let refused = auth.login("alice", "wrong-password").await.unwrap_err();
            assert!(
                matches!(
                    refused.downcast_ref::<KirinoError>(),
                    Some(KirinoError::AuthenticationFailed)
                ),
                "expected AuthenticationFailed, got {refused}"
            );
            // MUT:real-accounts-keep-their-hash — a real account is verified against
            // its own stored hash, never against the dummy.
            let checked = verify_probe::take();
            assert_eq!(checked.len(), 1, "exactly one verification");
            assert!(
                checked[0].starts_with("$argon2id$"),
                "a real Argon2id hash: {}",
                checked[0]
            );
            assert_ne!(checked[0], DUMMY_HASH);
        }

        #[tokio::test]
        async fn a_no_password_change_pays_exactly_one_full_verification() {
            use crate::auth::passport::static_password::verify_probe;

            let auth = make_auth();
            let user = auth.register("alice", "Password123!", None).await.unwrap();
            auth.db
                .update_password(&user.id, NO_LOCAL_PASSWORD)
                .await
                .unwrap();
            let _ = verify_probe::take();

            let refused = auth
                .change_password(&user.id.to_string(), "Password123!", "NewPassword456!")
                .await
                .unwrap_err();
            assert!(
                matches!(
                    refused.downcast_ref::<KirinoError>(),
                    Some(KirinoError::AuthenticationFailed)
                ),
                "expected AuthenticationFailed, got {refused}"
            );
            assert_eq!(verify_probe::take(), vec![DUMMY_HASH.to_owned()]);
        }

        #[tokio::test]
        async fn test_account_without_a_local_password_cannot_change_a_password() {
            let auth = make_auth();
            let user = auth.register("alice", "Password123!", None).await.unwrap();
            auth.db
                .update_password(&user.id, NO_LOCAL_PASSWORD)
                .await
                .unwrap();

            // MUT:sentinel-change-refused-cleanly — the credential-change path must
            // refuse a no-password account as a failed verification, not as an
            // internal hash-format error.
            let refused = auth
                .change_password(&user.id.to_string(), "Password123!", "NewPassword456!")
                .await
                .unwrap_err();
            assert!(
                matches!(
                    refused.downcast_ref::<KirinoError>(),
                    Some(KirinoError::AuthenticationFailed)
                ),
                "expected AuthenticationFailed, got {refused}"
            );
            // The stored sentinel is untouched.
            assert!(!auth
                .db
                .find_by_id(&user.id)
                .await
                .unwrap()
                .unwrap()
                .has_usable_password());
        }

        #[tokio::test]
        async fn test_account_without_a_local_password_cannot_password_login() {
            let auth = make_auth();
            let user = auth.register("alice", "Password123!", None).await.unwrap();
            assert!(
                auth.db
                    .find_by_id(&user.id)
                    .await
                    .unwrap()
                    .unwrap()
                    .has_usable_password(),
                "a registered account has a password"
            );

            // Turn the account into an externally-provisioned one: no hash.
            auth.db
                .update_password(&user.id, NO_LOCAL_PASSWORD)
                .await
                .unwrap();
            let stored = auth.db.find_by_id(&user.id).await.unwrap().unwrap();
            assert!(!stored.has_usable_password());

            // MUT:sentinel-refused-cleanly — the password path must refuse the
            // account as a failed sign-in, not as an internal "invalid hash" error.
            let refused = auth.login("alice", "Password123!").await.unwrap_err();
            assert!(
                matches!(
                    refused.downcast_ref::<KirinoError>(),
                    Some(KirinoError::AuthenticationFailed)
                ),
                "expected AuthenticationFailed, got {refused}"
            );
            let refused_ws = auth
                .login_with_session(
                    "alice",
                    "Password123!",
                    &make_session_mgr(),
                    chrono::Duration::minutes(1),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    refused_ws.downcast_ref::<KirinoError>(),
                    Some(KirinoError::AuthenticationFailed)
                ),
                "expected AuthenticationFailed, got {refused_ws}"
            );

            // The external path is exactly how such an account signs in.
            let result = auth
                .complete_login(
                    &user.id.to_string(),
                    AuthMethod::Oauth {
                        provider: "example-idp".to_owned(),
                    },
                )
                .await
                .unwrap();
            assert_eq!(result.login.user_id, user.id.to_string());
        }
    }

    /// The service's own login path runs through the pipeline: the three
    /// answers of `login_step`, the typed errors `login` raises for them, the
    /// parked sign-in finished, and the password state written by a change.
    #[cfg(all(
        feature = "login-pipeline",
        feature = "auth-password",
        feature = "auth-jwt"
    ))]
    mod login_pipeline {
        use crate::{
            database::memory::InMemoryUserDatabase,
            rbac::{
                permission::Permission,
                policy::{
                    InMemoryPasswordStateStore, PasswordChangeReason, PasswordPolicy,
                    PasswordState, PasswordStateStore,
                },
                session::InMemorySessionManager,
                store::memory::InMemoryAssignmentStore,
                subject::StringSubject,
            },
            service::login::pipeline::{Factor, MfaRequirement, Policy, Presented},
        };

        use super::*;

        const PASSWORD: &str = "Password123!";
        const TOTP: &str = "123456";

        type Service = AuthService<
            InMemoryUserDatabase,
            Permission,
            InMemoryAssignmentStore<StringSubject, Permission>,
        >;

        fn make_auth() -> Service {
            AuthService::new(
                InMemoryUserDatabase::new(),
                "test-secret-that-is-at-least-32-bytes-long",
                24,
                build_default_engine(),
                "admin",
                "viewer",
            )
            .unwrap()
        }

        /// The host's `mfa_factors` table and TOTP verifier: one account, one code.
        struct Totp;

        #[async_trait::async_trait]
        impl pipeline::FactorSource for Totp {
            async fn enabled_factors(&self, account: &str) -> Result<Vec<Factor>> {
                Ok(match account {
                    "alice" => vec![Factor::Otp],
                    _ => Vec::new(),
                })
            }
            async fn verify_factor(
                &self,
                _account: &str,
                factor: &Presented,
                proof: &str,
            ) -> Result<bool> {
                Ok(matches!(factor, Presented::Otp) && proof == TOTP)
            }
        }

        fn two_factor() -> (MfaRequirement, Arc<dyn pipeline::FactorSource>) {
            (
                MfaRequirement::Required(Policy::all([Factor::Password, Factor::Otp]).unwrap()),
                Arc::new(Totp),
            )
        }

        fn pending() -> Arc<dyn ConsumableStore<JourneyRecord>> {
            Arc::new(crate::auth::store::MemoryConsumableStore::new())
        }

        /// The three answers of `login_step`, one per branch: a plain account
        /// completes; an account under a second-factor policy parks; an
        /// account with a stale or bootstrap password is told to change it.
        #[tokio::test]
        async fn login_step_reports_the_three_branches() {
            // Complete.
            let auth = make_auth();
            let user = auth.register("alice", PASSWORD, None).await.unwrap();
            let LoginStep::Complete(result) = auth.login_step("alice", PASSWORD).await.unwrap()
            else {
                panic!("a plain account completes");
            };
            assert_eq!(result.user_id, user.id.to_string());

            // NeedsFactor.
            let (requirement, factors) = two_factor();
            let auth = make_auth().with_mfa(requirement, factors, pending());
            auth.register("alice", PASSWORD, None).await.unwrap();
            let step = auth.login_step("alice", PASSWORD).await.unwrap();
            let LoginStep::NeedsFactor { missing, .. } = &step else {
                panic!("an account with an enabled factor parks: {step:?}");
            };
            assert_eq!(*missing, vec![Factor::Otp]);

            // PasswordChangeRequired.
            let states = Arc::new(InMemoryPasswordStateStore::new());
            let auth = make_auth()
                .with_password_policy(PasswordPolicy::default())
                .with_password_state_store(states.clone());
            let user = auth.register("alice", PASSWORD, None).await.unwrap();
            states
                .put(&user.username, PasswordState::initial(Utc::now()))
                .await
                .unwrap();
            assert!(matches!(
                auth.login_step("alice", PASSWORD).await.unwrap(),
                LoginStep::PasswordChangeRequired {
                    reason: PasswordChangeReason::InitialPassword,
                }
            ));
        }

        /// `login` keeps its contract — one finished result or an error — and
        /// the error is typed, so a caller can tell a stop from a refusal.
        #[tokio::test]
        async fn login_refuses_with_a_typed_error_when_a_step_is_required() {
            let (requirement, factors) = two_factor();
            let auth = make_auth().with_mfa(requirement, factors, pending());
            auth.register("alice", PASSWORD, None).await.unwrap();

            let err = auth.login("alice", PASSWORD).await.unwrap_err();
            let Some(LoginStepRequired::NeedsFactor { missing, .. }) =
                err.downcast_ref::<LoginStepRequired>()
            else {
                panic!("expected a typed NeedsFactor, got {err}");
            };
            assert_eq!(missing.clone(), vec![Factor::Otp]);
            assert!(
                !err.to_string().contains("pending"),
                "the token is not in the error's Display: {err}"
            );

            let states = Arc::new(InMemoryPasswordStateStore::new());
            let auth = make_auth()
                .with_password_policy(PasswordPolicy::new(false, Some(30)))
                .with_password_state_store(states.clone());
            let user = auth.register("bob", PASSWORD, None).await.unwrap();
            states
                .put(
                    &user.username,
                    PasswordState::rotated(Utc::now() - chrono::Duration::days(31)),
                )
                .await
                .unwrap();
            let err = auth.login("bob", PASSWORD).await.unwrap_err();
            assert!(matches!(
                err.downcast_ref::<LoginStepRequired>(),
                Some(LoginStepRequired::PasswordChangeRequired {
                    reason: PasswordChangeReason::Expired {
                        age_days: 31,
                        max_age_days: 30
                    }
                })
            ));
            // And a wrong password is still the historical refusal, not a stop.
            let err = auth.login("bob", "wrong").await.unwrap_err();
            assert!(matches!(
                err.downcast_ref::<KirinoError>(),
                Some(KirinoError::AuthenticationFailed)
            ));
        }

        /// A parked sign-in is finished through `continue_login`, with the
        /// token single-use, and a wrong proof leaves it parked.
        #[tokio::test]
        async fn continue_login_finishes_a_parked_sign_in() {
            let (requirement, factors) = two_factor();
            let auth = make_auth().with_mfa(requirement, factors, pending());
            let user = auth.register("alice", PASSWORD, None).await.unwrap();

            let LoginStep::NeedsFactor { pending_token, .. } =
                auth.login_step("alice", PASSWORD).await.unwrap()
            else {
                panic!("alice has an enabled factor");
            };
            let wrong = auth
                .continue_login(&pending_token, &Presented::Otp, "000000", None)
                .await
                .unwrap_err();
            // A wrong proof is its own stop now: the token is spent and a
            // fresh one comes back while attempts remain.
            let LoginStepRequired::FactorRejected {
                attempts_left,
                pending_token: Some(ref fresh),
            } = *wrong
                .downcast_ref::<LoginStepRequired>()
                .expect("typed stop")
            else {
                panic!("a wrong proof reports the retry shape, got {wrong:?}");
            };
            assert_eq!(
                attempts_left,
                crate::service::login::pipeline::MAX_PENDING_ATTEMPTS - 1
            );
            assert_ne!(fresh, &pending_token, "the refused token is spent");
            let LoginStep::Complete(result) = auth
                .continue_login(fresh, &Presented::Otp, TOTP, None)
                .await
                .unwrap()
            else {
                panic!("the right code completes the journey");
            };
            assert_eq!(result.user_id, user.id.to_string());
            assert!(!result.token.is_empty());
            let claims = auth.verify_token(&result.token).await.unwrap();
            assert_eq!(claims.user_id, user.id.to_string());

            // The token is spent.
            let replay = auth
                .continue_login(&pending_token, &Presented::Otp, TOTP, None)
                .await
                .unwrap_err();
            assert!(matches!(
                replay.downcast_ref::<KirinoError>(),
                Some(KirinoError::AuthenticationFailed)
            ));
        }

        /// An account that cannot meet a `Required` policy is an error for the
        /// host to resolve, not a step for the client.
        #[tokio::test]
        async fn an_uncharted_account_under_a_required_policy_is_a_typed_error() {
            let (requirement, factors) = two_factor();
            let auth = make_auth().with_mfa(requirement, factors, pending());
            auth.register("bob", PASSWORD, None).await.unwrap(); // no factor for bob
            let err = auth.login_step("bob", PASSWORD).await.unwrap_err();
            assert!(matches!(
                err.downcast_ref::<LoginStepRequired>(),
                Some(LoginStepRequired::NeedsEnrollment { missing }) if *missing == vec![Factor::Otp]
            ));
        }

        /// `change_password` goes through the pipeline too: it records the
        /// rotated state (what an expiry policy measures from), retires the
        /// old password at once, and is gated by the lockout.
        #[tokio::test]
        async fn change_password_records_a_rotated_state_and_is_gated_by_the_lockout() {
            let states = Arc::new(InMemoryPasswordStateStore::new());
            let auth = make_auth().with_password_state_store(states.clone());
            let user = auth.register("alice", PASSWORD, None).await.unwrap();
            states
                .put(&user.username, PasswordState::initial(Utc::now()))
                .await
                .unwrap();

            auth.change_password(&user.id.to_string(), PASSWORD, "NewPassword456!")
                .await
                .unwrap();
            let after = states.get(&user.username).await.unwrap().unwrap();
            assert!(!after.is_initial(), "{after:?}");
            assert!(auth.login("alice", PASSWORD).await.is_err());
            assert!(auth.login("alice", "NewPassword456!").await.is_ok());

            // Lockout: a wrong current password counts, and once the budget is
            // spent even the right one is refused by the lock.
            let auth = make_auth()
                .with_password_state_store(states.clone())
                .with_rate_limiter(LoginRateLimiter::new(2, 300, 900));
            let user = auth.register("carol", PASSWORD, None).await.unwrap();
            for _ in 0..2 {
                let _ = auth
                    .change_password(&user.id.to_string(), "wrong", "NewPassword456!")
                    .await;
            }
            let err = auth
                .change_password(&user.id.to_string(), PASSWORD, "NewPassword456!")
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("too many login attempts"), "{err}");
        }

        /// Two services over one lockout store are two replicas: a lock earned
        /// through one is seen by the other.
        #[tokio::test]
        async fn a_lockout_travels_between_services_sharing_a_store() {
            let shared: Arc<dyn pipeline::LockoutStore> =
                Arc::new(pipeline::InMemoryLockoutStore::new());
            let a = make_auth().with_lockout_store(Arc::clone(&shared));
            let b = make_auth().with_lockout_store(Arc::clone(&shared));
            a.register("alice", PASSWORD, None).await.unwrap();
            for _ in 0..5 {
                assert!(a.login("alice", "wrong").await.is_err());
            }
            let err = b.login("alice", PASSWORD).await.unwrap_err().to_string();
            assert!(err.contains("too many login attempts"), "{err}");
        }

        /// A registration records the rotated state, so an expiry policy
        /// measures from the day the password was chosen.
        #[tokio::test]
        async fn registration_records_a_rotated_password_state() {
            let states = Arc::new(InMemoryPasswordStateStore::new());
            let auth = make_auth().with_password_state_store(states.clone());
            let user = auth.register("alice", PASSWORD, None).await.unwrap();
            let state = states.get(&user.username).await.unwrap().expect("recorded");
            assert!(!state.is_initial());
            assert_eq!(state.age_days(Utc::now()), 0);
        }

        /// `login_with_session` runs the same pipeline: a second-factor
        /// account is refused with the typed error, never handed a session.
        #[tokio::test]
        async fn login_with_session_refuses_a_parked_sign_in() {
            let (requirement, factors) = two_factor();
            let auth = make_auth().with_mfa(requirement, factors, pending());
            auth.register("alice", PASSWORD, None).await.unwrap();
            let mgr: InMemorySessionManager<StringSubject, Permission> =
                InMemorySessionManager::new(InMemoryAssignmentStore::new());
            let err = auth
                .login_with_session("alice", PASSWORD, &mgr, chrono::Duration::minutes(1))
                .await
                .unwrap_err();
            assert!(matches!(
                err.downcast_ref::<LoginStepRequired>(),
                Some(LoginStepRequired::NeedsFactor { .. })
            ));
        }
    }

    #[test]
    fn test_build_default_engine_roles() {
        let engine = build_default_engine();
        let reg = engine.role_registry();
        assert!(reg.get_role_permissions("admin").is_some());
        assert!(reg.get_role_permissions("operator").is_some());
        assert!(reg.get_role_permissions("viewer").is_some());
        assert!(reg.get_role_permissions("member").is_some());
        assert!(reg.get_role_permissions("nonexistent").is_none());
    }

    #[test]
    fn test_build_default_engine_admin_has_all_perms() {
        let engine = build_default_engine();
        let admin = engine
            .role_registry()
            .get_role_permissions("admin")
            .unwrap();
        assert_eq!(
            admin.len(),
            crate::rbac::permission::Permission::all().len()
        );
    }

    #[test]
    fn test_build_default_engine_viewer_is_list_read_only() {
        let engine = build_default_engine();
        let viewer = engine
            .role_registry()
            .get_role_permissions("viewer")
            .unwrap();
        for perm in &viewer {
            let n = perm.name();
            assert!(
                n.ends_with(".list") || n == "deploy.read",
                "viewer should only have .list or deploy.read, got {}",
                n
            );
        }
    }

    #[test]
    fn test_permission_all_count() {
        // 37 points through kirino 0.7.7; +4 plugin.* fabric points (A2);
        // +2 security-label leaves (workspace.grant, provider.api_key) so the
        // marked table could name the decision's own objects.
        assert_eq!(crate::rbac::permission::Permission::all().len(), 43);
    }

    #[test]
    fn test_permission_domains() {
        use crate::rbac::permission::Permission;
        let p = Permission::from_path("agent.read").unwrap();
        assert_eq!(p.domain(), "agent");
        let p = Permission::from_path("config.write").unwrap();
        assert_eq!(p.domain(), "config");
        let p = Permission::from_path("system.read").unwrap();
        assert_eq!(p.domain(), "system");
        let p = Permission::from_path("deploy.execute").unwrap();
        assert_eq!(p.domain(), "deploy");
    }

    #[test]
    fn test_user_record_to_public() {
        let id = Uuid::now_v7();
        let now = Utc::now();
        let record = UserRecord {
            id,
            username: "alice".to_string(),
            password_hash: "hash".to_string(),
            display_name: Some("Alice".to_string()),
            is_active: true,
            identity: Identity::Basic {
                id,
                created_at: now,
            },
            created_at: now,
            updated_at: now,
        };
        let info = record.to_public();
        assert_eq!(info.id, id);
        assert_eq!(info.username, "alice");
        assert_eq!(info.display_name, Some("Alice".to_string()));
        assert!(info.is_active);
    }
}
