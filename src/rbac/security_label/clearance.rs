//! Deriving a subject's clearance from its role and its session's login proof.
//!
//! A clearance is the *derived* side of the binding: nothing is stored, so
//! there is no row to go stale and no migration in any host service. Two
//! inputs, and each is consulted for exactly one reason:
//!
//! - the **role** decides the data axis: which role a subject holds is what
//!   the platform already knows about how much it trusts the subject's
//!   *reading*;
//! - the **login proof** (`amr`, plus whether the session is in the
//!   change-password-only state) decides the capability axis: how strongly the
//!   subject proved itself is what a management route needs.

use crate::rbac::traits::{SystemRole, WorkspaceRole};

use super::model::{CapabilityTier, Clearance, DataLabel};

/// The data label a system role reads up to.
///
/// [`SystemRole::Admin`] reads everything, which reads like a bypass — and is
/// not one: it says nothing about the capability axis, so an administrator
/// whose session is password-only still cannot write a key
/// ([`CapabilityTier::for_amr`] never looks at the role). That asymmetry is
/// the whole point of two axes, and it is what makes the mandatory gate
/// orthogonal to the discretionary one: the scoped resolver's `AdminBypass`
/// fires on a role, and a role cannot buy a login proof.
///
/// An unrecognised role string is not modelled: [`SystemRole`] is closed, so
/// there is no permissive default to fall back to.
#[must_use]
pub fn role_data_ceiling(role: SystemRole) -> DataLabel {
    match role {
        SystemRole::Admin => DataLabel::Secret,
        SystemRole::Operator => DataLabel::Restricted,
        SystemRole::Member => DataLabel::Internal,
        SystemRole::Viewer => DataLabel::Public,
    }
}

/// The data label a workspace role reads up to.
///
/// A workspace role is never wider than [`SystemRole::Operator`]: owning a
/// workspace is authority over that workspace, not clearance over the
/// platform's restricted material. A subject with several workspace roles
/// takes the maximum across them, which is the same join a caller would apply
/// to its own role list.
#[must_use]
pub fn workspace_data_ceiling(role: WorkspaceRole) -> DataLabel {
    match role {
        WorkspaceRole::Owner => DataLabel::Restricted,
        WorkspaceRole::Operator => DataLabel::Internal,
        WorkspaceRole::Viewer => DataLabel::Public,
    }
}

/// Derive the clearance of a subject.
///
/// # Inputs
///
/// - `role`: the system role from the request's
///   [`PermissionContext`](crate::rbac::traits::PermissionContext).
/// - `workspace_role`: the role inside the workspace the request is scoped to,
///   if any. The data axis takes the stronger of the two — a workspace owner
///   reads no less than their system role allows, and a system `Member` who
///   owns a workspace reads what ownership implies.
/// - `amr`: the session's proof list, as
///   [`LoginOutcome::Granted`](crate::service::login::pipeline::LoginOutcome)
///   wrote it. An empty list is an ordinary password session.
/// - `change_required`: whether the session is the change-password-only state
///   ([`LoginOutcome::PasswordChangeRequired`](crate::service::login::pipeline::LoginOutcome)).
///   Such a session proved a password and nothing else may be assumed, and it
///   is restricted to the change endpoint — so its capability is the floor.
///
/// # The `change_required` cap
///
/// A change-only session is exactly the session an attacker with a guessed
/// password holds. Capping it at [`CapabilityTier::Anonymous`] means the gate
/// charges it for both axes: it cannot read restricted material and cannot
/// attempt a management write, whatever its role. The cap is a *cap*, not a
/// floor — it lowers the capability and leaves the data axis alone, because a
/// host may legitimately use the data axis to show the subject their own
/// account context while they rotate the password.
///
/// # An empty `amr` list
///
/// Treated as a password session ([`CapabilityTier::Password`]), never as
/// [`CapabilityTier::Anonymous`]. A related shape - a `client_credentials`
/// token has **no `amr` field at all**, *because nothing was authenticated in
/// the user sense* (`src/auth/provider/client_auth.rs`) - is close but not the
/// same: this function takes `&[String]`, so a token with no field has nothing
/// to pass and cannot see this shape; what reaches it is an empty list,
/// and an empty list is read as a password session.
///
/// The tension is kept, deliberately, for soft landing: the common case for an
/// empty list is a pipeline that did not write `amr` (not observed in this
/// repo, where every login path writes it), and reading it as anonymous would
/// deny every management route the day this lands. It is safe by construction here - `clearance_for` takes `&[String]`,
/// and a token with no field has nothing to pass - but not by policy. Slice C
/// must decide before the gate can refuse, and the options are ordered: a
/// token with no `amr` field is `client_credentials`; an empty list is a
/// host that predates the claim; the pipeline writing `amr` on every path
/// would collapse the second into the first. Until then observation mode
/// makes the choice harmless, and this note keeps it from reading as settled.
#[must_use]
pub fn clearance_for(
    role: SystemRole,
    workspace_role: Option<WorkspaceRole>,
    amr: &[String],
    change_required: bool,
) -> Clearance {
    let data = workspace_role.map_or(role_data_ceiling(role), |workspace| {
        role_data_ceiling(role).max(workspace_data_ceiling(workspace))
    });

    let proven = CapabilityTier::for_amr(amr);
    let capability = if change_required {
        CapabilityTier::Anonymous
    } else {
        proven
    };

    Clearance::new(data, capability)
}
