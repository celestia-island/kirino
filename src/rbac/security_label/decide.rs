//! The judgment: does a clearance cover an object's label, for this operation?
//!
//! One function ([`can_access`]) and one predicate ([`may_label`]). Nothing
//! here reads a grant row, a role default or a deny set — that is deliberate,
//! and it is the module's central constraint.
//!
//! # The relation to RBAC, written once
//!
//! ```text
//! allowed = RBAC granted (permission)  AND  label covered (clearance, object, op)
//!           \______ the host's ______/      \______ this module ______/
//! ```
//!
//! This module implements the right-hand term only. `permission` is an *input
//! that the host has already granted*; the function never re-derives it. Three
//! properties follow, each of which was a reason the gate could not live inside
//! `rbac::scope`:
//!
//! 1. **`AdminBypass` cannot reach it.** The scoped resolver returns at its
//!    admin branch before consulting the deny set; a gate hung there would let
//!    an administrator through every mark, and a demonstration of the gate would
//!    instead demonstrate its absence (see [`can_access`]'s worked example).
//! 2. **Deny semantics in the host folds cannot leak in.** The three services
//!    fold grant rows differently (same-tier deny stickiness differs, and one
//!    service's global deny cannot retract a group default), so a gate reading
//!    those rows would inherit three different meanings of "denied".
//! 3. **It is testable without a database.** The input is a value.

use std::collections::BTreeSet;

use super::{
    catalog::label_of,
    model::{CapabilityTier, Category, Clearance, DataLabel, Denial, MacVerdict, ObjectLabel, Op},
};
use crate::rbac::permission::Permission;

/// Judge one request.
///
/// # The stricter-of-two rule
///
/// The operation decides which axes are consulted, and an object declared on
/// both axes is judged on both:
///
/// - [`Op::Read`] consults the **data** axis — read rights follow clearance,
///   the credential-style reading of the standard;
/// - [`Op::Write`] and [`Op::Admin`] consult the **capability** axis —
///   modification follows login proof, the capability-style reading that the
///   platform's high-risk surface needs;
/// - **and both whenever the object is marked on both axes.** That is what
///   makes the key-material object strict in both directions: its write is key
///   material (`HardwareKey`), so the object's capability axis is above the
///   floor, and therefore a *read* of it is judged against the capability as
///   well as against the data label. Written as a rule rather than as a
///   special case: a capability-bound object is capability-bound for every
///   operation, not only for the ones that happen to write.
///
/// The rule is conjunctive throughout: `Allow` needs *every* consulted axis
/// covered. There is no axis whose failure can be outweighed by another axis'
/// over-achievement — a `Secret`-cleared subject with a password-only session
/// is refused a key write, and a hardware-key session with `Public` clearance
/// is refused a restricted read.
///
/// # The third rule: compartments
///
/// An object that belongs to any compartment is reachable only by a clearance
/// holding **all** of them — `object.cats ⊆ clearance.cats`, which is
/// [`BTreeSet::is_subset`]. Two properties make this additive rather than a
/// behaviour change:
///
/// - every compartment an object does *not* name is trivially satisfied, so an
///   object in no compartment is judged exactly as before this rule existed;
/// - the empty set is a subset of everything, so a clearance in no compartment
///   that meets an object in no compartment is allowed — the regression the
///   empty-set pin in the tests holds.
///
/// Unlike the two scales this is **not** operation-shaped: membership answers
/// "is this object one of mine", which a read and a write ask identically, so
/// the rule runs for every [`Op`] on a compartmented object and is skipped on
/// an uncompartmented one.
///
/// # Why the order is data, then category, then capability
///
/// The order decides which refusal is *reported* when several would fire, so it
/// must match the order in which an operator resolves them:
///
/// 1. **data** — a grant: the subject is not cleared *at all*; a compartment
///    grant would be premature while an object is still out of reach.
/// 2. **category** — a grant to a specific subject: once it is cleared to the
///    right level, "it is not in the audit compartment" is the remaining
///    statement, and an administrator fixes it by granting that one compartment.
/// 3. **capability** — the subject's own action: a stronger login is the one
///    remedy that needs no administrator. It is reported last because the two
///    reasons above name what an administrator must arrange; only once neither
///    stands does "prove more" become the thing a prompt should offer.
///
/// The order is also the safe one against a mistake: a state where the subject
/// is missing every side reports the *coarsest* reason (data), and a monitor
/// counting "category denials" counts only requests an administrator has
/// already cleared on the data axis — so the count is actionable rather than
/// a mixture of unrelated causes.
///
/// # Worked examples
///
/// | subject | object | op | verdict |
/// |---|---|---|---|
/// | `Admin` role, password-only `amr` | `rbac.manage` | `Write` | `WouldDeny` (capability) |
/// | `Admin` role, `fido` `amr` | `rbac.manage` | `Write` | `Allow` |
/// | `Member` role, `fido` `amr` | `rbac.manage` | `Write` | `WouldDeny` (data: the route reads `Restricted`) |
/// | `Operator`, `otp` | `provider.api_key` | `Read` | `WouldDeny` (capability: `HardwareKey`) |
/// | `Secret` clearance, no `audit` compartment | an `Audit` object | `Read` | `WouldDeny` (category: `[audit]`) |
///
/// The first row is the orthogonality pin: the administrator's role buys the
/// data axis and buys nothing on the capability axis. The last row is the
/// compartment pin: the strongest *rank* does not grant a compartment.
///
/// # Observation mode
///
/// The return value is pure data. Nothing panics, nothing returns `Err`, and no
/// port is consulted — a host in observation mode files `WouldDeny` and carries
/// on, and the flip to enforcement (slice C) is a change at the call site, not
/// here.
///
/// # `Unclassified`
///
/// An object whose label cannot be established yields
/// [`MacVerdict::Unclassified`], which permits nothing: a gate that cannot
/// judge does not allow. [`can_access`] itself never returns it - its input is
/// a [`Permission`] from the closed vocabulary; the arm exists for
/// [`can_access_path`], where the object is named by string. With
/// [`Permission`] as the input the label is always establishable (see
/// [`super::catalog::label_of_path`] for the string form that is not).
#[must_use]
pub fn can_access(
    clearance: Clearance,
    permission: Permission,
    resource: Option<&str>,
    op: Op,
) -> MacVerdict {
    judge(clearance, label_of(permission, resource), op)
}

/// Judge against a label the caller already holds.
///
/// The half of [`can_access`] that takes the object's mark as a value, so a host
/// that resolved the mark once (and has its own reason to treat an
/// unresolvable mark as unclassified) can reuse the same coverage rule.
#[must_use]
pub fn judge(clearance: Clearance, object: ObjectLabel, op: Op) -> MacVerdict {
    // The data axis: consulted by every operation, because a capability-bound
    // object is capability-bound for reads too.
    if clearance.data < object.data {
        return MacVerdict::WouldDeny(Denial::data(object.data, clearance.data));
    }

    // The compartment side: every operation, and vacuous when either side names
    // no compartment (the empty set is a subset of everything, and an object
    // in no compartment demands nothing). The difference is computed once,
    // here, so the denial reports exactly what the subset test refused on.
    if !object.cats.is_subset(&clearance.cats) {
        let missing: BTreeSet<Category> =
            object.cats.difference(&clearance.cats).copied().collect();
        return MacVerdict::WouldDeny(Denial::category(missing));
    }

    // The capability axis: consulted by writes and administration always, and
    // by any operation on an object that is capability-bound in its own right.
    let capability_bound =
        op.is_capability_bound() || object.capability > CapabilityTier::Anonymous;
    if capability_bound && clearance.capability < object.capability {
        return MacVerdict::WouldDeny(Denial::capability(object.capability, clearance.capability));
    }

    MacVerdict::Allow
}

/// The verdict for an object named by string.
///
/// The string-keyed entry point: a name outside the permission vocabulary is
/// [`MacVerdict::Unclassified`], never an unmarked `Allow`. A host whose routes
/// are keyed by `&str` should call this one, so a mistyped route fails to judge
/// instead of passing unmarked.
#[must_use]
pub fn can_access_path(clearance: Clearance, path: &str, op: Op) -> MacVerdict {
    match super::catalog::label_of_path(path) {
        Ok(object) => judge(clearance, object, op),
        Err(_) => MacVerdict::Unclassified,
    }
}

/// Whether a subject may **write a security mark** — 8.1.5.3's "security
/// administrator sets labels through a dedicated interface".
///
/// Separate from [`can_access`] because it answers a different question. That
/// one asks "may this subject reach this object"; this one asks "may this
/// subject decide what an object's mark *is*" — the authority to change the
/// table, not to use it. A subject granted the right to reach a marked object
/// must not thereby be able to lower its mark.
///
/// The rule is the capability axis at its top ([`CapabilityTier::HardwareKey`])
/// **and** the data axis at [`DataLabel::Secret`]. Both, because the two
/// failures are different: a hardware-key session held by a `Member` should not
/// re-mark a restricted object (an insider with a key), and a `Secret`-cleared
/// administrator with a password-only session should not either (a stolen
/// password). This is a deliberately narrow policy — a host that decides the
/// security administrator is a dedicated role passes that role's clearance and
/// gets the same answer, and a host that wants it narrower wraps this function
/// rather than reimplementing the axes.
///
/// Which role *is* the security administrator is an open decision (8.1.5.3 and
/// the separation-of-duties work); this function deliberately does not read a
/// role at all, so that decision changes a caller, not the gate.
#[must_use]
pub fn may_label(clearance: Clearance) -> bool {
    clearance.data == DataLabel::Secret && clearance.capability == CapabilityTier::HardwareKey
}
