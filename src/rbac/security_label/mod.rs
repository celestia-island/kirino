//! Security labels and mandatory access control — the pure model, in observation
//! mode.
//!
//! GB/T 22239-2019 (第三级) 8.1.4.2 g asks the platform to mark **important**
//! subjects and objects and to control subject access to marked resources;
//! 8.1.5.3 asks that a security administrator configure the marks through a
//! dedicated interface. This module is the model behind that, and nothing else:
//! types, one coverage predicate, and a closed table. It has **no caller** in
//! kirino — a host decides where the gate goes.
//!
//! # Orthogonal to RBAC, by construction
//!
//! ```text
//! allowed = RBAC granted (permission)  AND  label covered (clearance, object, op)
//! ```
//!
//! The discretionary half is the host's and is an *input*; this module never
//! reads a grant row, a role default or a deny set. The mandatory half is
//! computed here from two independent scales and one membership side:
//!
//! | side | subject side | object side | consulted for |
//! |---|---|---|---|
//! | data | [`Clearance::data`] — from the role | [`ObjectLabel::data`] | reads, and every operation on a capability-bound object |
//! | category | [`Clearance::cats`] — never derived; a host grants compartments | [`ObjectLabel::cats`] | every operation on a compartmented object |
//! | capability | [`Clearance::capability`] — from `amr` / change-only state | [`ObjectLabel::capability`] | writes and administration, and every operation on a capability-bound object |
//!
//! Two axes rather than one ordered lattice, because the platform's two
//! questions are differently shaped: "how much may this subject *read*" follows
//! the role (credential style), and "what may this subject *modify*" follows how
//! strongly it proved itself (capability style). One axis could only answer one
//! of them, and the plan that this replaces — marking management routes by
//! clearance alone — produced the perverse rule that a password-only member
//! cannot touch their own group while a FIDO user can.
//!
//! The third side is not a third ladder: a compartment ([`Category`]) is a
//! *membership*, compared by set containment (`object.cats ⊆ clearance.cats`),
//! so it can be granted and withheld one object at a time without disturbing
//! either order. Both sides empty — which is every row of the table and every
//! derivation today — is vacuously satisfied, so the rule adds a decision
//! without changing one.
//!
//! # Why a separate module and not `rbac::scope`
//!
//! Three reasons, each sufficient on its own, and the first is the one a
//! demonstration would fail on:
//!
//! 1. **`AdminBypass` returns before the deny set.** A gate hung on the scoped
//!    resolver would let every administrator through every mark. Here, an
//!    administrator's role buys the data axis and buys *nothing* on the
//!    capability axis — a password-only administrator is refused a key write
//!    ([`can_access`] has the worked example, and a test pins it).
//! 2. **The three services fold deny differently** (same-tier deny stickiness
//!    differs between kirino and one service's clone). A gate reading grant rows
//!    would inherit three meanings of "denied".
//! 3. **No new storage.** Marks live in code ([`catalog::CLOSED_TABLE`]) and
//!    clearances are derived per request, so no service needs a column, a
//!    migration or a sync job.
//!
//! # Observation mode
//!
//! [`can_access`] answers [`MacVerdict::Allow`] / [`MacVerdict::WouldDeny`] /
//! [`MacVerdict::Unclassified`] and does nothing else: no panic, no `Err`, no
//! port. A host in observation mode records the `WouldDeny` verdicts and carries
//! on; the flip to enforcement is at the call site.
//!
//! # Not a permission
//!
//! A label is deliberately not another variant of
//! [`Permission`](crate::rbac::permission::Permission): putting the mandatory
//! gate inside the discretionary vocabulary would make a mark something a grant
//! could confer.
//!
//! # What a host supplies
//!
//! Everything: the `Permission` it already granted, the object identifier, the
//! session's `amr`, and the change-only flag from its login outcome. The
//! [login pipeline](crate::service::login::pipeline) already produces the last
//! two.

pub mod catalog;
pub mod clearance;
pub mod decide;
pub mod model;

#[cfg(test)]
mod tests;

pub use self::{
    catalog::{
        important_objects, label_of, label_of_path, label_of_permission, unmarked_controls,
        CatalogEntry, CLOSED_TABLE,
    },
    clearance::{clearance_for, role_data_ceiling, workspace_data_ceiling},
    decide::{can_access, can_access_path, judge, may_label},
    model::{
        AuditFields, Axis, CapabilityTier, Category, Clearance, DataLabel, Denial, MacVerdict,
        ObjectLabel, Op,
    },
};
