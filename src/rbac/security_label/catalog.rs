//! The closed table: which permission is an "important object", and at what
//! label.
//!
//! GB/T 22239-2019 8.1.4.2 g asks the platform to mark **重要** objects, not
//! every object — marking everything is indistinguishable from marking nothing
//! (every route would need `Secret` and the demonstration would show a wall).
//! So the table is deliberately a short *closed* list written in code:
//!
//! - it does not live in a database, so there is no column to add in four
//!   services, no migration, and no way for a row to disagree with the code
//!   that judges it;
//! - it is closed in the sense that matters: **a permission the list does not
//!   name is unmarked**, not error, not unknown.
//!
//! # The two "missing" cases, and why they are not the same
//!
//! The design spike says two things that read like a contradiction: "an
//! unlisted permission defaults to `Public`" and "a missing table entry is not
//! `Allow`". They are about different table entries, and the resolution is:
//!
//! | case | what is missing | verdict |
//! |---|---|---|
//! | the permission is in the closed vocabulary but not in this table | its *marking* | unmarked → both axes at the floor → [`MacVerdict::Allow`](super::model::MacVerdict::Allow) |
//! | the object's label cannot be established at all | the *entry itself* | [`MacVerdict::Unclassified`](super::model::MacVerdict::Unclassified) |
//!
//! "Missing is not `Allow`" is a rule about **failing to judge**, not about
//! **failing to find a row**: an unmarked object is a judged `Allow` (its
//! mark is "none"), whereas an object whose mark cannot be read is an
//! unjudged `Unclassified`. The practical difference is which side errors:
//! the first is the designed default and must never deny a route the platform
//! has not marked, and the second is a defect and must never permit one.
//!
//! # Each row is the decision's own name
//!
//! The three objects are marked under the names the decision gave them, and
//! each of those names is a leaf of the closed vocabulary (`Permission` in
//! `permission.rs`):
//!
//! | decision's object | row |
//! |---|---|---|
//! | the role-granting write | `rbac.manage` |
//! | the business-group role write | `workspace.grant` |
//! | the `provider.api_key` write | `provider.api_key` |
//!
//! `workspace.grant` and `provider.api_key` are newer leaves than the table
//! that marks them: the domains used to expose no leaf named for either
//! object, and the two rows stood in with the nearest neighbouring leaf
//! (`workspace.manage`, the membership write, and `provider.update`, the
//! provider-management write) until the leaves existed. Nothing about the
//! labels changed when the rows moved - the label values were always the
//! decision's. The names are now the decision's too, which is what lets a host
//! spell the route the way the decision does and have [`label_of_path`]
//! resolve it instead of rejecting it.
//!
//! Through [`label_of`] `Unclassified` is unreachable: the enum is the
//! vocabulary, and every variant has a row or the unmarked default. Through
//! [`label_of_path`] it is reachable with any name outside the vocabulary -
//! and that is the intended behaviour for a mis-keyed route, not a hole.
//! `Unclassified` is not a dead arm here: it is what a route the table cannot
//! name gets, and it must never be read as "unmarked therefore open".

use std::sync::LazyLock;

use crate::rbac::permission::Permission;

use super::model::{CapabilityTier, DataLabel, ObjectLabel};

/// Resolve a catalog path into its permission point.
///
/// # Why a path and not the nested variant
///
/// `hierarchical_permission!` declares the leaf enums in a private
/// `__permission_inner` module, so a point outside `permission.rs` can only be
/// reached through [`Permission::from_path`] — there is no public constructor
/// for `Permission::Rbac(Rbac::Manage)`. Naming the point by **row key**
/// (`"rbac.manage"`) rather than by a resolved value is also the right shape
/// for a table of routes: the row says which route it is about, and
/// one resolver turns into a value once.
///
/// # Why resolution is checked, not unwrapped
///
/// A path that stopped resolving (a rename upstream) must not silently become
/// "not in the table" — that would unmark an important object in silence, which
/// is the single worst failure this table can have. The constructor therefore
/// panics with the offending path: it runs once per process, on a path literal
/// a reviewer can read against `permission.rs`, and a panic there is a startup
/// failure rather than a quiet loosening of the gate. (Panicking is not
/// *runtime* behaviour of the gate — [`can_access`](super::decide::can_access)
/// never panics; this is process initialisation of a static.)
/// Resolve one catalog path, failing loudly if the vocabulary no longer has it.
fn resolve(path: &'static str) -> Permission {
    Permission::from_path(path).unwrap_or_else(|| {
        panic!("the security-label table names `{path}`, which the permission catalog no longer defines")
    })
}

/// One row of the closed table.
///
/// A row is public so a report can enumerate the table ([`CLOSED_TABLE`]) —
/// "which objects are marked" is itself a compliance artifact. The fields are
/// not a constructor: [`label_of`] is the only way a request gets its label.
///
/// The row's compartments come from [`ObjectLabel`] itself rather than from a
/// fourth column: the third side is part of the mark, and a per-row
/// compartment list would be a second place for it to disagree with the label
/// the judgement reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    /// The permission point the object belongs to.
    pub permission: Permission,
    /// The object's mark on every side.
    pub label: ObjectLabel,
    /// The external (Chinese) name of the object, for a report or a marker on
    /// an operator console. Never parsed.
    pub name_zh: &'static str,
}

/// A password-or-lower subject may touch no management route: management
/// routes need at least [`CapabilityTier::SecondFactor`].
const MANAGED_BY: CapabilityTier = CapabilityTier::SecondFactor;

/// Key material is the one object that is both read- and write-sensitive, so
/// it carries a higher tier than an ordinary management route.
const KEY_MATERIAL: CapabilityTier = CapabilityTier::HardwareKey;

/// The three important objects the decision named, in order, each with the
/// reason it is important.
///
/// Node side, a row is `(permission path, data label, capability tier)`; the
/// row's compartments live inside that label.
///
/// # No row names a compartment — deliberately
///
/// Every row is built through `ObjectLabel::new`, which leaves the compartment
/// set empty, so the category rule is vacuously true for every row and the
/// table's behaviour before compartments landed is preserved exactly (a test
/// pins the empty set row by row). Marking an object `Audit` is a decision no
/// body has taken yet: it belongs to whichever host starts filing its trail
/// under the gate, and it is one of [[`ObjectLabel::in_category`]] on a row
/// plus a `Clearance` carrying the same compartment — never a change here by
/// itself, because a compartmented row with no compartmented subject would
/// refuse the auditors.
const IMPORTANT_ROWS: [(&str, DataLabel, CapabilityTier, &str); 3] = [
    (
        // Granting a role is granting authority itself: the highest-leverage
        // write in the RBAC surface, and the one an escalation goes through.
        "rbac.manage",
        DataLabel::Restricted,
        MANAGED_BY,
        "角色授权管理",
    ),
    (
        // Giving a business group's member a role is handing out authority
        // inside that group - the decision's own leaf for the write, not a
        // neighbouring management route.
        "workspace.grant",
        DataLabel::Restricted,
        MANAGED_BY,
        "业务组成员的角色授出",
    ),
    (
        // The one object that is both: an API key is data whose disclosure is
        // a credential leak (data axis) and an authority the platform holds on
        // its users' behalf (capability axis). Marked on both axes, which is
        // exactly what makes a *read* of it consult the capability axis too —
        // the stricter-of-two rule, expressed as data.
        "provider.api_key",
        DataLabel::Restricted,
        KEY_MATERIAL,
        "模型提供方密钥写入",
    ),
];

/// The routes the two decision objects USED to be substitutes for, kept
/// marked while any host still spells them by these names. Slice E
/// moves the hosts' gates onto `workspace.grant` / `provider.api_key`; when
/// every host has moved, these rows go (and with them the reason this table
/// carries five marked rows for three objects).
///
/// The labels are the same as the rows they replaced before the rename: the
/// migration moves the NAME, never the label that changes.
const MIGRATION_ROWS: [(&str, DataLabel, CapabilityTier, &str); 2] = [
    (
        // Keeps this key in the table while hosts still spell it: dropping the
        // row would let `label_of_path` answer unmarked for a name the
        // security-label model still tracks.
        "workspace.manage",
        DataLabel::Restricted,
        MANAGED_BY,
        "迁移期：组成员管理（原替代叶）",
    ),
    (
        // Same: keeps the key in the table while hosts still spell it.
        "provider.update",
        DataLabel::Restricted,
        KEY_MATERIAL,
        "迁移期：提供方管理（原替代行）",
    ),
];

/// The `Public` controls: objects that are deliberately *unmarked*.
///
/// They exist so the table has a contrast row — a reader (and the assessment
/// team) can see what "not important" looks like next to what "important"
/// looks like, and so a test can prove the default is real rather than a
/// consequence of an empty table. They are `Public` on both axes, i.e. the
/// same value [`ObjectLabel::unmarked`] yields for a permission the table does
/// not name at all; listing them is a statement of intent, not a distinction
/// in behaviour.
const CONTROL_ROWS: [(&str, DataLabel, CapabilityTier, &str); 2] = [
    (
        // Reading configuration is ordinary internal material. Unlisted on the
        // marked side by design: the platform's config read path is not a
        // marked object, and marking it `Restricted` would be the "mark
        // everything" failure the standard's word 重要 exists to avoid.
        "config.read",
        DataLabel::Public,
        CapabilityTier::Anonymous,
        "配置读取",
    ),
    (
        // Browsing the plugin catalog: readable, not writable here, and it is
        // what most members hit first — a marked default would put the wall in
        // front of the landing page.
        "plugin.read",
        DataLabel::Public,
        CapabilityTier::Anonymous,
        "插件目录浏览",
    ),
];

/// The whole table: the important objects, then the `Public` controls,
/// resolved once on first use.
///
/// Every row is a permission point and no permission repeats, which is what
/// makes "the first row that matches" a well-defined answer in [`label_of`]. A
/// path that no longer resolves panics here rather than turning into a silently
/// unmarked object — see the module docs on `resolve`.
pub static CLOSED_TABLE: LazyLock<Vec<CatalogEntry>> = LazyLock::new(|| {
    IMPORTANT_ROWS
        .iter()
        .chain(MIGRATION_ROWS.iter())
        .chain(CONTROL_ROWS.iter())
        .map(|(path, data, capability, name_zh)| CatalogEntry {
            permission: resolve(path),
            label: ObjectLabel::new(*data, *capability),
            name_zh,
        })
        .collect()
});

/// The label of one object.
///
/// # Resolution order
///
/// 1. A row of [`CLOSED_TABLE`] — its label.
/// 2. Any other permission in the vocabulary — [`ObjectLabel::unmarked`]
///    (`Public`, lowest tier). This is the designed default, not a failure:
///    see the module docs for why an unmarked object is `Allow` and an
///    unjudgeable one is `Unclassified`.
///
/// The `resource` argument is the host's object identifier — the same key the
/// host already passes to its own `has_permission`
/// (`rbac_grants.resource_id`). It cannot select a different *label* in this
/// slice, because labels live in code and per-resource overrides would be a
/// table that grows until the closed-table argument is lost. It is in the
/// signature now because the verdict path needs it for the audit record and
/// because slice E pins per-row demos on it — dropping it later from a public
/// signature would be the breaking change, adding it is not.
#[must_use]
pub fn label_of(permission: Permission, resource: Option<&str>) -> ObjectLabel {
    let _ = resource;
    label_of_permission(permission)
}

/// The label of a permission, ignoring the object identifier.
///
/// The half of [`label_of`] that has an answer for a permission in the
/// vocabulary by construction.
#[must_use]
pub fn label_of_permission(permission: Permission) -> ObjectLabel {
    CLOSED_TABLE
        .iter()
        .find(|entry| entry.permission == permission)
        .map_or_else(ObjectLabel::unmarked, |entry| entry.label.clone())
}

/// The label of an object named by string — the host's path form.
///
/// `Ok` for a name in the vocabulary (whether the table marks it or not),
/// `Err` for a name outside it. The `Err` arm is the only route to
/// [`MacVerdict::Unclassified`](super::model::MacVerdict::Unclassified):
/// a host keying routes by string can mistype, and a typo must be "I cannot
/// judge this", never "unmarked therefore open".
///
/// # Errors
///
/// Returns the rejected name back so the caller can log it verbatim without
/// holding a copy first.
pub fn label_of_path(path: &str) -> Result<ObjectLabel, String> {
    let permission = Permission::from_path(path).ok_or_else(|| path.to_owned())?;
    Ok(label_of_permission(permission))
}

/// The rows of the table that are marked (`Restricted` and above on either
/// axis, or in any compartment), in table order — the "important objects" list
/// a compliance report enumerates.
pub fn important_objects() -> impl Iterator<Item = &'static CatalogEntry> {
    CLOSED_TABLE.iter().filter(|entry| entry.label.is_marked())
}

/// The rows of the table that are deliberately unmarked, in table order.
pub fn unmarked_controls() -> impl Iterator<Item = &'static CatalogEntry> {
    CLOSED_TABLE.iter().filter(|entry| !entry.label.is_marked())
}
