//! A5: OAuth RP orchestration.
//!
//! The ceremony is upstream (`kirino::auth::passport::oauth`): the provider
//! table, PKCE, the token exchange, the identity extraction, and the
//! one-shot attempt store. What every downstream re-implemented is the
//! ORCHESTRATION around it:
//!
//! * the **browser binding** a federated attempt carries (a cookie value
//!   the callback must present — the CSRF defence for a redirect flow),
//! * the **callback refusal** vocabulary (`CallbackProblem` → the shared
//!   refusal codes, so a client sees one error shape),
//! * and the **bridge to a session**: a verified identity becomes a grant
//!   the host mints, with the return path kept aside.
//!
//! Framework-free: the routes ride a later slice; this module owns the
//! policy and the mappings.

use kirino::auth::passport::oauth::{
    begin_with_binding, CallbackProblem, LoginAttempt, LoginAttemptStore, RelayLogin,
};

use crate::error::{AuthError, AuthErrorCode};

/// The cookie the federated flow binds an attempt to.
///
/// A redirect flow leaves the browser for the provider and comes back with
/// whatever the provider was told to carry, so the only thing that proves
/// the callback belongs to THIS browser is a value only this browser holds.
/// The name is the family's (chest serves the same flow).
pub const BINDING_COOKIE: &str = "kirino_oauth_binding";

/// Start a federated attempt bound to `binding` (a value the caller keeps
/// in [`BINDING_COOKIE`]).
///
/// The binding is the CSRFs answer for a redirect flow: an attacker who
/// learns a `state` still cannot complete the callback in a browser that
/// does not hold the matching value.
pub async fn begin(
    store: &dyn LoginAttemptStore,
    provider: &str,
    return_to: Option<String>,
    binding: &str,
    ttl: chrono::TimeDelta,
) -> Result<LoginAttempt, AuthError> {
    // An EMPTY binding is refused here, never forwarded: the upstream
    // `begin_with_binding` filters empty to `None`, and `finish` then
    // skips the comparison entirely, so forwarding a blank would mint an
    // UNBOUND attempt and reopen the login-CSRF hole this API exists to
    // close. MUT:oauth-begin-binds catches a regression to forwarding.
    if binding.trim().is_empty() {
        return Err(AuthError::new(
            AuthErrorCode::OauthFailed,
            "a federated attempt needs a browser binding",
        ));
    }
    begin_with_binding(store, provider, return_to, Some(binding.to_owned()), ttl)
        .await
        .map_err(|_| {
            AuthError::new(
                AuthErrorCode::AuthFacilityUnavailable,
                "the OAuth attempt store is unavailable",
            )
        })
}

/// What the callback answers with on success: the identity to sign in as,
/// and where to send the browser next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedGrant {
    /// The provider the identity came from (`github`, `google`, …).
    pub provider: String,
    /// The issuer the provider asserted, when it reported one (an
    /// identity provider that federates may name its own; `None` means
    /// "the provider itself").
    pub issuer: Option<String>,
    /// The provider's subject for this identity — a JOIN KEY only
    /// together with `provider` and `issuer`: two providers can mint the
    /// same subject, so the triple is what identifies an account
    /// (`kirino_session::relay_session::stable_subject_key` builds the
    /// exact key the session layer uses).
    pub subject: String,
    /// The address the provider asserted (may be absent for some
    /// providers).
    pub address: Option<String>,
    /// Where the flow started, when the caller asked for a place to return.
    pub return_to: Option<String>,
}

impl FederatedGrant {
    /// The grant a verified relay login implies.
    pub fn from_relay(relay: RelayLogin) -> Self {
        Self {
            provider: relay.identity.provider.clone(),
            issuer: relay.identity.issuer.clone(),
            subject: relay.identity.subject.clone(),
            address: relay.profile.email.clone(),
            return_to: relay.return_to.clone(),
        }
    }
}

/// Map a callback refusal to the shared vocabulary.
///
/// Every variant answers a member: a colliding `state`, a binding that does
/// not match this browser, and a provider that says no are all
/// [`AuthErrorCode::OauthFailed`] on the wire — the DISTINCTION is for the
/// audit sink, not for the browser (the same opacity law the password pair
/// follows), except a provider denial, which is a deliberate refusal the
/// visitor caused and answers its own code.
pub fn callback_error(problem: &CallbackProblem) -> AuthError {
    let (code, prose) = match problem {
        CallbackProblem::ProviderDenied { .. } => (
            AuthErrorCode::OauthProviderDenied,
            "the provider declined the sign-in",
        ),
        CallbackProblem::MissingState | CallbackProblem::MissingCode => (
            AuthErrorCode::OauthFailed,
            "the provider's answer is incomplete",
        ),
        CallbackProblem::UnknownState | CallbackProblem::BindingMismatch => (
            AuthErrorCode::OauthFailed,
            "this sign-in attempt is no longer valid",
        ),
        CallbackProblem::ProviderMismatch => (
            AuthErrorCode::OauthFailed,
            "this sign-in attempt belongs to another provider",
        ),
        CallbackProblem::TokenInvalid(_)
        | CallbackProblem::IdTokenInvalid(_)
        | CallbackProblem::Transport(_) => (
            AuthErrorCode::OauthFailed,
            "the provider's answer is not trustworthy",
        ),
        CallbackProblem::IdentityEmpty => (
            AuthErrorCode::OauthFailed,
            "the provider did not identify the account",
        ),
    };
    AuthError::new(code, prose)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    /// MUT:oauth-begin-binds — a federated attempt carries the binding the
    /// caller gave it, so the callback can prove the browser (R1-a5).
    #[tokio::test]
    async fn begin_parks_the_binding() {
        let store = kirino::auth::passport::oauth::InMemoryLoginAttemptStore::new();
        let attempt = begin(
            &store,
            "github",
            Some("/mail".to_owned()),
            "browser-1",
            TimeDelta::seconds(300),
        )
        .await
        .expect("begin");
        assert_eq!(attempt.browser_binding.as_deref(), Some("browser-1"));

        // An EMPTY binding is refused rather than forwarded: forwarding it
        // would park an UNBOUND attempt and silently drop the CSRF check
        // (R1-a5-a S1).
        let unbound = begin(&store, "github", None, "   ", TimeDelta::seconds(300)).await;
        assert_eq!(
            unbound.expect_err("an empty binding is refused").code_path,
            "Auth.OAuthFailed"
        );
        assert_eq!(attempt.provider, "github");
        assert_eq!(attempt.return_to.as_deref(), Some("/mail"));
        // The state is single-use: the first take answers it, the second
        // does not.
        let taken = store.take(&attempt.state).await.expect("take");
        assert!(taken.is_some(), "the first take claims the attempt");
        let again = store.take(&attempt.state).await.expect("take");
        assert!(again.is_none(), "a replayed callback finds nothing");
    }

    /// MUT:oauth-binding-cookie — the cookie name is a cross-service
    /// contract (a deployment's proxy and its client both spell it), so a
    /// rename must not pass unnoticed.
    #[test]
    fn the_binding_cookie_name_is_pinned() {
        assert_eq!(BINDING_COOKIE, "kirino_oauth_binding");
    }

    /// MUT:oauth-grant-projected — the grant carries provider, issuer,
    /// subject, address and return path from the relay answer, field for
    /// field (R1-a5-b: the whole projection shipped unasserted, so a
    /// subject←email swap would have keyed accounts on an address).
    #[test]
    fn the_grant_projects_every_field() {
        let relay = kirino::auth::passport::oauth::RelayLogin {
            identity: kirino::auth::identity::external::ExternalIdentity {
                provider: "gitlab-self-hosted".to_owned(),
                issuer: Some("https://github.com".to_owned()),
                subject: "gh-12345".to_owned(),
            },
            profile: kirino::auth::passport::oauth::ProviderIdentity {
                subject: "profile-side".to_owned(),
                username: Some("octocat".to_owned()),
                email: Some("octo@example.test".to_owned()),
                email_verified: Some(true),
                display_name: None,
                issuer: None,
                claims: serde_json::Value::Null,
            },
            return_to: Some("/mail".to_owned()),
        };
        let grant = FederatedGrant::from_relay(relay);
        // The three identity fields are mutually distinct in this fixture,
        // so a field swap cannot collide on a shared prefix (R2-a5 S1:
        // `"github"` and `"octocat"` shared one and a constant survived).
        assert_eq!(grant.provider, "gitlab-self-hosted");
        assert_ne!(grant.provider, grant.subject);
        assert_ne!(grant.subject, grant.address.clone().unwrap_or_default());

        // And a SECOND provider through the same projection: a hardcoded
        // provider satisfies one run but not both (R2-a5 S1).
        let other = FederatedGrant::from_relay(relay_with("google", "sub-9", None));
        assert_eq!(other.provider, "google");
        assert_ne!(grant.provider, other.provider, "the provider is carried");

        fn relay_with(
            provider: &str,
            subject: &str,
            return_to: Option<&str>,
        ) -> kirino::auth::passport::oauth::RelayLogin {
            kirino::auth::passport::oauth::RelayLogin {
                identity: kirino::auth::identity::external::ExternalIdentity {
                    provider: provider.to_owned(),
                    issuer: None,
                    subject: subject.to_owned(),
                },
                profile: kirino::auth::passport::oauth::ProviderIdentity {
                    subject: "profile-side".to_owned(),
                    username: None,
                    email: None,
                    email_verified: None,
                    display_name: None,
                    issuer: None,
                    claims: serde_json::Value::Null,
                },
                return_to: return_to.map(str::to_owned),
            }
        }
        assert_eq!(grant.issuer.as_deref(), Some("https://github.com"));
        // The JOIN KEY is the identity's subject, never the profile's and
        // never the address.
        assert_eq!(grant.subject, "gh-12345");
        assert_eq!(grant.address.as_deref(), Some("octo@example.test"));
        assert_eq!(grant.return_to.as_deref(), Some("/mail"));
    }

    /// MUT:oauth-store-outage — a failing attempt store answers a FACILITY
    /// fault (503), never a provider denial (403): the browser must not be
    /// told the provider declined when our store was down (R1-a5-b).
    #[tokio::test]
    async fn a_store_outage_is_a_facility_fault() {
        struct Broken;
        #[async_trait::async_trait]
        impl LoginAttemptStore for Broken {
            async fn put(
                &self,
                _attempt: kirino::auth::passport::oauth::LoginAttempt,
            ) -> anyhow::Result<()> {
                Err(anyhow::anyhow!("store down"))
            }
            async fn take(
                &self,
                _state: &str,
            ) -> anyhow::Result<Option<kirino::auth::passport::oauth::LoginAttempt>> {
                Err(anyhow::anyhow!("store down"))
            }
        }
        let err = begin(
            &Broken,
            "github",
            None,
            "browser-1",
            TimeDelta::seconds(300),
        )
        .await
        .expect_err("a broken store refuses");
        assert_eq!(err.code_path, "Auth.AuthFacilityUnavailable");
        assert_eq!(err.http_status, 503);
    }

    /// MUT:oauth-callback-mapped — every callback refusal answers a member,
    /// and the deliberate denial is not conflated with an attack.
    #[test]
    fn every_callback_problem_maps() {
        let denial = callback_error(&CallbackProblem::ProviderDenied {
            error: "access_denied".to_owned(),
            description: None,
        });
        assert_eq!(denial.code_path, "Auth.OAuthProviderDenied");
        assert!(
            denial.http_status >= 400,
            "a refusal is a refusal: {}",
            denial.http_status
        );

        for problem in [
            CallbackProblem::MissingState,
            CallbackProblem::MissingCode,
            CallbackProblem::UnknownState,
            CallbackProblem::BindingMismatch,
            CallbackProblem::ProviderMismatch,
            CallbackProblem::TokenInvalid("bad".to_owned()),
            CallbackProblem::IdentityEmpty,
        ] {
            let mapped = callback_error(&problem);
            assert_eq!(mapped.code_path, "Auth.OAuthFailed", "{problem:?}");
            assert!(!mapped.prose.is_empty(), "{problem:?}");
        }
    }
}
