//! A7: registration — the invitation gate.
//!
//! The invitation machinery lives upstream (`kirino::invitation`): the
//! store, the token codec, the modes, the open/accept lifecycle. What was
//! missing is the RULE the README promises and nothing enforced:
//!
//! > registration is invitation-only, except the first account on an
//! > empty installation.
//!
//! That rule is the whole of this module: a decision, taken from stated
//! facts, that a registration attempt may proceed. The account creation
//! itself stays with the host — this layer answers "may this proceed, and
//! under which invitation", never "create the account".
//!
//! ⚠️ R1-a7 review point: the decision is only as good as the facts the
//! caller feeds it. `installation_empty` must come from the host's own
//! account store (a count), not from the request; `invitation` must be the
//! store's answer for the token the request carried, not the request's
//! claim about it.

use kirino::invitation::types::{AcceptInvitationParams, Invitation, InvitationStatus};

use crate::error::{AuthError, AuthErrorCode};

/// How registration is configured for this deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegistrationPolicy {
    /// The README's rule: invitation-only, with the empty-installation
    /// exception. The default, and the one a public instance wants.
    #[default]
    InvitationOnlyWithFirstAccount,
    /// Invitation-only with NO exception — a deployment that seeds its
    /// first account out of band (a migration, a CLI) rather than through
    /// the public surface.
    InvitationOnly,
    /// Open registration. A deployment chooses this deliberately; it is
    /// never the default.
    Open,
}

/// What an empty installation means for THIS deployment.
///
/// A bare `installation_empty: bool` cannot tell "fresh, nobody has signed
/// up yet" from "seeded out of band, the public surface must stay closed"
/// — so the `RegistrationClosed` arm was unreachable (R1-a7-a/c S1). The
/// state is named instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installation {
    /// At least one account exists.
    Populated,
    /// No accounts yet, and this deployment grants the README's
    /// first-account exception through the public surface.
    EmptyFirstAccountAllowed,
    /// No accounts yet, and the first account is created OUT OF BAND (a
    /// migration, a CLI, an operator) — the public surface stays closed
    /// even while empty.
    EmptySeededOutOfBand,
}

impl Installation {
    /// Whether the installation holds no accounts at all.
    pub fn is_empty(&self) -> bool {
        !matches!(self, Self::Populated)
    }
}

/// The facts a registration decision needs.
#[derive(Debug, Clone)]
pub struct RegistrationRequest {
    /// The installation's state — from the host's account store and its own
    /// seeding configuration, never from the request.
    pub installation: Installation,
    /// The invitation the request's token resolved to, if it carried one.
    pub invitation: Option<Invitation>,
}

/// What a permitted registration proceeds AS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// The first account on an empty installation — no invitation involved.
    FirstAccount,
    /// An invitation-backed registration; the invitation is consumed by
    /// [`AcceptInvitationParams`] in the host's store.
    Invited,
}

/// Decide whether a registration may proceed.
///
/// The invitation must be `Pending` and already OPENED (the store records
/// that a visitor opened the link); a link nobody opened is not a
/// registration entitlement, and a revoked/used/expired one is nobody's.
pub fn admit(
    policy: RegistrationPolicy,
    request: &RegistrationRequest,
) -> Result<Admission, AuthError> {
    let refuse = |code: AuthErrorCode, prose: &str| AuthError::new(code, prose.to_owned());

    // The first-account question comes FIRST and only where the policy and
    // the deployment's own seeding posture both grant it: an installation
    // with no accounts cannot be invitation-gated (nobody exists to issue
    // an invitation), unless it seeds that account out of band — in which
    // case the public surface stays closed and the refusal is REACHABLE,
    // because the state names itself (R1-a7-a/c S1).
    if request.installation.is_empty() {
        let permitted = policy != RegistrationPolicy::InvitationOnly
            && request.installation == Installation::EmptyFirstAccountAllowed;
        return if permitted {
            Ok(Admission::FirstAccount)
        } else {
            Err(refuse(
                AuthErrorCode::RegistrationClosed,
                "this installation seeds its first account out of band",
            ))
        };
    }

    if policy == RegistrationPolicy::Open {
        return Ok(Admission::Invited);
    }

    let invitation = request.invitation.as_ref().ok_or_else(|| {
        refuse(
            AuthErrorCode::InvitationRequired,
            "registration requires an invitation",
        )
    })?;

    match invitation.status {
        // Both admissible: `Pending` is an invitation nobody has opened yet
        // (an Approval-mode link can be accepted without a browser visit),
        // and `Opened` is the state the store REQUIRES after `open()` — the
        // 5-minute clock and the IP binding are recorded against it. An
        // earlier revision refused `Opened`, i.e. refused exactly the
        // documented flow (R1-a7-a S1).
        InvitationStatus::Pending | InvitationStatus::Opened => Ok(Admission::Invited),
        InvitationStatus::Accepted => Err(refuse(
            AuthErrorCode::InvitationInvalid,
            "this invitation has already been accepted",
        )),
        InvitationStatus::Exhausted => Err(refuse(
            AuthErrorCode::InvitationInvalid,
            "this invitation has no uses left",
        )),
        InvitationStatus::Revoked => Err(refuse(
            AuthErrorCode::InvitationInvalid,
            "this invitation was revoked",
        )),
        InvitationStatus::Expired => Err(refuse(
            AuthErrorCode::InvitationInvalid,
            "this invitation has expired",
        )),
    }
    // NO wildcard arm: `InvitationStatus` is not `#[non_exhaustive]`
    // (R1-a7-a S2), so every variant is named above and a future one fails
    // to compile here. The earlier wildcard hid exactly that check and
    // swallowed `Opened` into it.
}

/// The account-creation parameters an admitted registration carries.
///
/// A first account has no invitation token; an invited one does. Keeping
/// the two shapes one type means the host has a single creation path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationParams {
    /// How the registration was admitted.
    pub admission: Admission,
    /// The username the visitor chose.
    pub username: String,
    /// The password the visitor chose (hashed by the host, never here).
    pub password: String,
    /// The invited email, when an invitation carried one.
    pub email: Option<String>,
}

impl RegistrationParams {
    /// The store call an invited registration makes, when it is admitted by
    /// an invitation.
    pub fn accept_params(
        &self,
        token: &str,
        client_ip: Option<&str>,
        client_ua: Option<&str>,
    ) -> Option<AcceptInvitationParams> {
        match self.admission {
            // An `Open` deployment admits without an invitation, but its
            // caller has no store call to make: a blank token means "no
            // invitation to consume", never "consume an empty one"
            // (R1-a7-a S2).
            Admission::Invited if token.is_empty() => None,
            Admission::Invited => Some(AcceptInvitationParams {
                token: token.to_owned(),
                username: self.username.clone(),
                password: self.password.clone(),
                email: self.email.clone(),
                client_ip: client_ip.map(str::to_owned),
                client_ua: client_ua.map(str::to_owned),
            }),
            Admission::FirstAccount => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn invitation(status: InvitationStatus) -> Invitation {
        Invitation {
            id: uuid::Uuid::nil(),
            token: "tok".to_owned(),
            group_id: uuid::Uuid::nil(),
            invited_by: uuid::Uuid::nil(),
            mode: kirino::invitation::types::InvitationMode::Direct,
            invitee_email: Some("alice@example.test".to_owned()),
            role: "member".to_owned(),
            max_uses: 1,
            use_count: 0,
            allow_multi_ip: false,
            status,
            created_at: Utc::now(),
            expires_at: Utc::now(),
            opened_at: None,
            opened_ip: None,
            opened_ua: None,
            accepted_at: None,
            accepted_by: None,
        }
    }

    fn req(empty: bool, inv: Option<InvitationStatus>) -> RegistrationRequest {
        RegistrationRequest {
            installation: if empty {
                Installation::EmptyFirstAccountAllowed
            } else {
                Installation::Populated
            },
            invitation: inv.map(invitation),
        }
    }

    fn seeded() -> RegistrationRequest {
        RegistrationRequest {
            installation: Installation::EmptySeededOutOfBand,
            invitation: None,
        }
    }

    /// MUT:registration-first-account — an empty installation admits the
    /// first account under the README's rule, and NOTHING admits it under
    /// the out-of-band policy.
    #[test]
    fn the_first_account_rule() {
        let policy = RegistrationPolicy::InvitationOnlyWithFirstAccount;
        assert_eq!(admit(policy, &req(true, None)), Ok(Admission::FirstAccount));
        assert_eq!(
            admit(RegistrationPolicy::InvitationOnly, &req(true, None))
                .expect_err("no exception under this policy")
                .code_path,
            "Auth.RegistrationClosed"
        );
        // A deployment that seeds its first account out of band closes the
        // public surface EVEN WHILE EMPTY — the arm the bare bool could not
        // reach (R1-a7-a/c S1).
        for policy in [
            RegistrationPolicy::InvitationOnlyWithFirstAccount,
            RegistrationPolicy::InvitationOnly,
            RegistrationPolicy::Open,
        ] {
            assert_eq!(
                admit(policy, &seeded())
                    .expect_err("seeded out of band")
                    .code_path,
                "Auth.RegistrationClosed",
                "{policy:?}"
            );
        }
        assert_eq!(
            admit(RegistrationPolicy::Open, &req(true, None)),
            Ok(Admission::FirstAccount)
        );
    }

    /// MUT:registration-invitation-gate — a non-empty installation refuses
    /// without an invitation, and each bad invitation state answers.
    #[test]
    fn the_invitation_gate() {
        let policy = RegistrationPolicy::InvitationOnlyWithFirstAccount;
        assert_eq!(
            admit(policy, &req(false, None))
                .expect_err("no invitation")
                .code_path,
            "Auth.InvitationRequired"
        );
        assert_eq!(
            admit(policy, &req(false, Some(InvitationStatus::Pending))),
            Ok(Admission::Invited)
        );
        // The store's OWN required state after `open()` must be admitted —
        // refusing it refused the documented flow (R1-a7-a S1).
        assert_eq!(
            admit(policy, &req(false, Some(InvitationStatus::Opened))),
            Ok(Admission::Invited)
        );
        for bad in [
            InvitationStatus::Accepted,
            InvitationStatus::Exhausted,
            InvitationStatus::Revoked,
            InvitationStatus::Expired,
        ] {
            assert_eq!(
                admit(policy, &req(false, Some(bad)))
                    .expect_err("a dead invitation")
                    .code_path,
                "Auth.InvitationInvalid",
                "{bad:?}"
            );
        }
        // Open registration needs no invitation.
        assert_eq!(
            admit(RegistrationPolicy::Open, &req(false, None)),
            Ok(Admission::Invited)
        );
    }

    /// MUT:registration-params — the store call exists only for an invited
    /// registration, and it carries what the store's accept expects.
    #[test]
    fn the_accept_params_are_invited_only() {
        let invited = RegistrationParams {
            admission: Admission::Invited,
            username: "alice".to_owned(),
            password: "secret".to_owned(),
            email: Some("alice@example.test".to_owned()),
        };
        let params = invited
            .accept_params("tok", Some("203.0.113.7"), Some("test-ua"))
            .expect("invited");
        assert_eq!(params.token, "tok");
        assert_eq!(params.username, "alice");
        // The password is the ONE field this path carries that the host
        // cannot recover elsewhere: blanking it created every account with
        // an empty password while the suite stayed green (R2-a7-b S1).
        assert_eq!(params.password, "secret");
        assert_eq!(params.email.as_deref(), Some("alice@example.test"));
        assert_eq!(params.client_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(params.client_ua.as_deref(), Some("test-ua"));

        let first = RegistrationParams {
            admission: Admission::FirstAccount,
            ..invited.clone()
        };
        assert!(first.accept_params("tok", None, None).is_none());

        // An `Open`-policy registration has no invitation to consume, so a
        // blank token must NOT produce a store call (R1-a7-a S2).
        assert!(invited.accept_params("", None, None).is_none());
    }
}
