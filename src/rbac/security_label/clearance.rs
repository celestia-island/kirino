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
//!
//! The third side — the compartments ([`Clearance::cats`]) — is decided by
//! **neither**, and is empty on every clearance this module derives. That is the
//! honest state: the platform holds no grant that would say "this subject
//! belongs to the audit compartment", so a derivation that invented one would
//! be inventing an entitlement. A host that does hold such a grant replaces the
//! empty set with it through [`Clearance::with_cats`] after calling
//! [`clearance_for`] — the same post-step a host already applies for its own
//! extensions — and until then the category rule cannot refuse anything.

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
/// [`CapabilityTier::Anonymous`].
///
/// The pipeline guarantees the claim is non-empty on every grant (user
/// decision, 2026-12-07): the journey folds every presented factor through
/// `amr_of`, and the machine grant writes `client_credentials`. So an empty list here is **not** a design state — it
/// is a host that did not call the pipeline, or one that built the session from
/// a claim it wrote itself. Reading it as a password session is the soft
/// landing for that host, and it is safe for a subtle reason: a machine
/// credential does **not** reach this branch. It carries the name
/// `client_credentials`, which [`CapabilityTier::for_amr`] lowers to
/// [`CapabilityTier::Anonymous`] explicitly — the machine case is a stated
/// value, not an absent one. The two shapes therefore stay distinguishable, and
/// only the unstated (host) shape is read leniently.
///
/// A host that wants the strict reading for its own legacy sessions should
/// write the claim rather than rely on this default; enforcement is at the
/// call site, and this note is the reason the observation-mode default cannot
/// be mistaken for a policy about machines.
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
