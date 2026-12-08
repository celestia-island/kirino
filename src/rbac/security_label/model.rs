//! The two axes, the two-sided binding and the verdict types.
//!
//! Inert data plus pure predicates: nothing here reads a store, opens a socket
//! or looks at the clock. The catalog of which object carries which label lives
//! in [`super::catalog`]; who may write a label lives in
//! [`super::decide::may_label`].

use std::{collections::BTreeSet, fmt};

use crate::auth::mfa::CLIENT_CREDENTIALS_AMR;

/// The sensitivity of an object — the **data axis**.
///
/// Ordered by escalation, so the derived `Ord` *is* the security lattice:
/// `Public < Internal < Restricted < Secret`. Comparisons of two labels answer
/// "may this clearance read that object", never "is this subject stronger" —
/// see [`Clearance`] for why the two questions are different.
///
/// # External names
///
/// The code names are English and stable; the Chinese operator-facing names
/// live in [`DataLabel::display_name_zh`], and [`DataLabel::label_key`] is the
/// key a UI resolves through. This slice ships the keys and the Chinese names
/// only - the nine-language side is hikari's and is not delivered here. A
/// display name is never parsed back into a label.
///
/// # Not a permission
///
/// A label is deliberately not a 16th variant of
/// [`Permission`](crate::rbac::permission::Permission). Adding one there would
/// put the mandatory gate inside the discretionary vocabulary, where a grant
/// could confer it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DataLabel {
    /// Published information: unmarked, readable by any authenticated subject.
    Public,
    /// Ordinary internal material — the default for an unlisted permission.
    Internal,
    /// Business-restricted material and every object whose *writing* confers
    /// authority (`rbac.manage` and friends).
    Restricted,
    /// The top of the scale: key material and anything whose disclosure is a
    /// security incident in its own right.
    Secret,
}

impl DataLabel {
    /// The at-least-as-sensitive of two labels — the read side of "the
    /// stricter of the two axes wins".
    ///
    /// Used where two sources of truth meet (a catalog entry and a per-object
    /// override): the binding must never be *loosened* by a second opinion, so
    /// the join is the maximum, not the more recent one.
    #[must_use]
    pub fn max(self, other: Self) -> Self {
        if other > self {
            other
        } else {
            self
        }
    }

    /// The label's rank, `0` for [`DataLabel::Public`] — for stable ordering in
    /// reports and for building a clearance from a number.
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::Public => 0,
            Self::Internal => 1,
            Self::Restricted => 2,
            Self::Secret => 3,
        }
    }

    /// The stable i18n key a UI resolves to a localized name.
    ///
    /// The key is a contract with hikari, so it never changes once published;
    /// adding a label adds a key. Format: `security_label.data.<snake_code>`,
    /// e.g. `security_label.data.restricted`.
    #[must_use]
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Public => "security_label.data.public",
            Self::Internal => "security_label.data.internal",
            Self::Restricted => "security_label.data.restricted",
            Self::Secret => "security_label.data.secret",
        }
    }

    /// The stable English code — the `snake_case` spelling this value
    /// serializes as, without the i18n prefix.
    ///
    /// For log lines and audit columns, where a greppable locale-free token is
    /// what an operator queries on. Unlike the `Display` impl this is never
    /// translated, so a European log and a Chinese log carry the same value.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Restricted => "restricted",
            Self::Secret => "secret",
        }
    }

    /// The Chinese operator-facing name (公开 / 内部 / 受限 / 机密).
    ///
    /// This is the mapping the user decision placed in kirino rather than in a
    /// UI package: a console that shows a label without an i18n bundle still
    /// shows the same words the Chinese assessment team will read. Other
    /// locales are hikari's, resolved from [`DataLabel::label_key`].
    #[must_use]
    pub fn display_name_zh(self) -> &'static str {
        match self {
            Self::Public => "公开",
            Self::Internal => "内部",
            Self::Restricted => "受限",
            Self::Secret => "机密",
        }
    }

    /// Every label, ascending. A caller that must cover the whole scale
    /// (a report, a test matrix) iterates this rather than the variants, so a
    /// new label shows up in every exhaustive consumer at once.
    #[must_use]
    pub fn all() -> [Self; 4] {
        [Self::Public, Self::Internal, Self::Restricted, Self::Secret]
    }
}

impl fmt::Display for DataLabel {
    /// The Chinese operator-facing name. Chosen as the `Display` form because
    /// operator consoles in this deployment are Chinese-first; a host that
    /// wants another locale formats [`DataLabel::label_key`] instead.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name_zh())
    }
}

/// How strongly a subject proved who it is — the **capability axis**.
///
/// Ordered by login-proof strength, so the derived `Ord` is again the lattice:
/// `Anonymous < Password < SecondFactor < HardwareKey`. Named for the *proof*,
/// not for the mechanism, because the mechanism vocabulary is kirino's and
/// grows: [`CapabilityTier::for_amr`] is the only place an `amr` name turns
/// into a tier.
///
/// # Relation to `amr` / `acr`
///
/// This is **not** the `acr` scale. `AcrScale` (see [`crate::auth::mfa`]) is
/// deployment-declared and ranks *classes*, which is the right vocabulary for
/// step-up negotiation. A tier is a fixed warden-side statement about how much
/// a management route trusts a session, so it must not be re-declarable by a
/// deployment. What the two share is [`Factor`](crate::auth::mfa::Factor): the
/// `amr` names this type reads are exactly the ones `Factor::amr` writes
/// (`pwd` / `otp` / `fido`).
///
/// # `Anonymous` is an exhaustiveness guard
///
/// It is the bottom of the scale, reached when a label demands a tier and the
/// session carries no factor this module recognises — or carries a name this
/// table maps to the floor (`client_credentials`). It is deliberately *not*
/// what [`clearance_for`](crate::rbac::security_label::clearance_for) produces
/// for an empty `amr` — see [`CapabilityTier::Password`] — because a
/// session with no `amr` claim is a host's ordinary password session, and
/// treating it as anonymous would deny every reading on day one.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityTier {
    /// No recognised proof: the floor. Only a label demanding nothing is
    /// reachable from here.
    Anonymous,
    /// A password or passphrase alone — `amr: ["pwd"]`.
    Password,
    /// A password plus a possession factor, or a possession factor alone —
    /// `otp` (TOTP/HOTP/one-time code) or `mfa` in `amr`.
    SecondFactor,
    /// A hardware-bound authenticator assertion — `fido` / passkey in `amr`.
    HardwareKey,
}

impl CapabilityTier {
    /// The tier an `amr` claim reaches.
    ///
    /// The rule is "the **strongest** recognised factor decides", not "the
    /// count of factors": a FIDO-only sign-in (passwordless) is stronger than
    /// password-plus-TOTP by construction — the authenticator is bound to the
    /// origin and cannot be phished — and the family already reports it that
    /// way ([`Factor::is_possession`](crate::auth::mfa::Factor::is_possession)).
    /// Ranking by count would put passwordless *below* a phishable pair, which
    /// no deployment that offers passkeys would want.
    ///
    /// An `amr` name this table does not map to a tier (a deployment's own
    /// factor) is ignored rather than trusted: it cannot raise the tier, matching the step-up module's
    /// rule that an unknown value is the weakest, never the strongest. That
    /// includes `recovery`, which the login pipeline does write
    /// (`src/auth/mfa/journey.rs` pushes it onto the journey's `amr`): a recovery code proves
    /// possession of a fallback, not a second factor, and a session opened with
    /// one is deliberately a password-tier session. The set below is the whole
    /// recognition table - a name not in it never raises the tier.
    ///
    /// # `client_credentials` is the one name that **lowers** the tier
    ///
    /// A `client_credentials` token (RFC 6749 §4.4) is a machine proving itself
    /// with its own long-lived secret. It is *not* a user sign-in, and the
    /// platform's capability axis asks how strongly the **subject proved who it
    /// is** — a client id proves no person at all. So the name maps to
    /// [`CapabilityTier::Anonymous`], unlike every other unrecognised name,
    /// which leaves the accumulator alone.
    ///
    /// Why `Anonymous` and not `Password`: the alternative — treat a machine
    /// credential as a password session — would hand it every capability the
    /// password tier carries, on the strength of a secret that is copied into
    /// config files and CI variables and rotated far more rarely than a human
    /// password. Every unauthenticated path in this model reaches the floor,
    /// and a credential no human presented belongs there. The data axis is
    /// untouched: a machine's role still decides what it may read.
    ///
    /// This is also why the accumulator starts at [`CapabilityTier::Password`]:
    /// an **empty** list is a host that did not write the claim (see
    /// [`clearance_for`](crate::rbac::security_label::clearance_for)), while a
    /// machine credential **says so** and is lowered explicitly.
    #[must_use]
    pub fn for_amr(amr: &[String]) -> Self {
        let mut tier = Self::Password;
        for name in amr {
            let earned = match name.as_str() {
                "fido" => Self::HardwareKey,
                "otp" | "mfa" => Self::SecondFactor,
                // The one name that is a *floor*, not a raise: a machine
                // credential is not a person. `min` rather than assignment so
                // a token that somehow also carried `fido` keeps the user's
                // proof — but the pipeline never writes both, and a
                // `client_credentials` token carries this name alone.
                // `CLIENT_CREDENTIALS_AMR` is the constant the pipeline
                // writes, so the two cannot drift.
                CLIENT_CREDENTIALS_AMR => {
                    tier = tier.min(Self::Anonymous);
                    continue;
                }
                _ => continue,
            };
            tier = tier.between_self_and(earned);
        }
        tier
    }

    /// The more capable of two tiers.
    #[must_use]
    pub fn max(self, other: Self) -> Self {
        if other > self {
            other
        } else {
            self
        }
    }

    /// Rank, `0` for [`CapabilityTier::Anonymous`].
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::Anonymous => 0,
            Self::Password => 1,
            Self::SecondFactor => 2,
            Self::HardwareKey => 3,
        }
    }

    /// The stable i18n key a UI resolves, format
    /// `security_label.capability.<snake_code>`.
    #[must_use]
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Anonymous => "security_label.capability.anonymous",
            Self::Password => "security_label.capability.password",
            Self::SecondFactor => "security_label.capability.second_factor",
            Self::HardwareKey => "security_label.capability.hardware_key",
        }
    }

    /// The stable English code — the `snake_case` spelling this tier
    /// serializes as, without the i18n prefix. For log lines and audit
    /// columns; never translated.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Anonymous => "anonymous",
            Self::Password => "password",
            Self::SecondFactor => "second_factor",
            Self::HardwareKey => "hardware_key",
        }
    }

    /// The Chinese operator-facing name (未认证 / 口令 / 二次因子 / 硬件密钥).
    #[must_use]
    pub fn display_name_zh(self) -> &'static str {
        match self {
            Self::Anonymous => "未认证",
            Self::Password => "口令",
            Self::SecondFactor => "二次因子",
            Self::HardwareKey => "硬件密钥",
        }
    }

    /// Every tier, ascending.
    #[must_use]
    pub fn all() -> [Self; 4] {
        [
            Self::Anonymous,
            Self::Password,
            Self::SecondFactor,
            Self::HardwareKey,
        ]
    }

    /// The non-strict maximum of the accumulator and a just-earned tier.
    ///
    /// Spelled as a helper so the "only ever raised" invariant of
    /// [`CapabilityTier::for_amr`] is one line a reviewer can check, and so the
    /// loop cannot accidentally overwrite a high tier with a later low one
    /// (`pwd`, `fido`, `otp` in that order must stay at `HardwareKey`).
    fn between_self_and(self, earned: Self) -> Self {
        self.max(earned)
    }
}

impl fmt::Display for CapabilityTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name_zh())
    }
}

/// Which **compartment** an object sits in — the third, and the only one that is
/// not a scale.
///
/// The two axes above are ladders: "the subject's rank on the ladder is at
/// least the object's". This is not a ladder. 8.1.4.2 g asks the platform to
/// mark 重要 objects and control access to them, and a 重要 object is often important
/// *within a function* rather than more sensitive in general: an audit record
/// is not "more secret" than a key — it is data a *different* set of subjects
/// is entitled to see. Ranking such objects on one axis would either hide the
/// audit log from the auditors (rank it too high) or expose it to everyone
/// cleared above everything else (rank it too low). Both are the wall the
/// standard's word 重要 exists to avoid.
///
/// So the rule is **set containment**, not order: an object in compartments
/// `{a, b}` is reachable only by a subject whose clearance holds both — the
/// model is the radix-tree "need to know" the security community calls
/// *compartments*, and the two-sided comparison is
/// `object.cats ⊆ clearance.cats`.
///
/// # Empty on both sides is the default, and it is why this slice changes no
/// behaviour
///
/// Every object in the closed table and every clearance derived from a role
/// holds the empty set. The empty set is a subset of everything, so the third
/// rule is vacuously true for every request the previous slices judged — the
/// mechanism lands switched on but unexercised, and a host opts into a
/// compartment by naming one on an object *and* granted it on a subject. That
/// direction is the whole safety property: marking an object cannot open it,
/// and forgetting to mark it cannot close it.
///
/// # Why the list is minimal, and `non_exhaustive`
///
/// The vocabulary holds the compartments the platform can already point at, and
/// nothing else: a category no object and no subject can ever hold is dead code
/// that still has to be reviewed, translated and reported. [`Category::Audit`]
/// is the one the standard names outright (8.1.4.3 / 8.1.5.3 protect audit
/// data as its own class). `#[non_exhaustive]` is the promise that this list
/// grows: a host that marks a new object adds a variant here rather than
/// inventing a free-form string, which is what keeps a mark greppable and
/// comparable. Matching on a `#[non_exhaustive]` enum outside this crate needs a
/// `_` arm, so the growth does not red a consumer's exhaustiveness check.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Category {
    /// Audit records — the trail this module's own denials are filed into.
    ///
    /// The standard protects audit data as its own class (8.1.4.3: the audit
    /// log must not be altered or deleted by anyone but the auditor; 8.1.5.3:
    /// only the security administrator configures the marks). A subject cleared
    /// to read `Secret` business material is not thereby entitled to read the
    /// security trail, which is why this is a compartment and not a rank.
    Audit,
}

impl Category {
    /// The stable English code — the `snake_case` spelling this value
    /// serializes as. For log lines and audit columns; never translated.
    ///
    /// Same contract as [`DataLabel::code`] / [`CapabilityTier::code`]: the
    /// string is what an operator greps on, so it changes only with a
    /// migration, never silently.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Audit => "audit",
        }
    }

    /// The stable i18n key a UI resolves, format
    /// `security_label.category.<snake_code>`.
    #[must_use]
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Audit => "security_label.category.audit",
        }
    }

    /// The Chinese operator-facing name (审计).
    #[must_use]
    pub fn display_name_zh(self) -> &'static str {
        match self {
            Self::Audit => "审计",
        }
    }

    /// Every category, ascending — for an exhaustive caller (a report, a test
    /// matrix). A new variant must be added here too, so it shows up in every
    /// consumer at once instead of only in the ones that happen to iterate.
    #[must_use]
    pub fn all() -> [Self; 1] {
        [Self::Audit]
    }
}

impl fmt::Display for Category {
    /// The Chinese operator-facing name, like the other two vocabularies.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name_zh())
    }
}

/// What a subject may reach — the **subject side** of the binding.
///
/// Two independent axes, never one: a clearance is not "a bigger label". The
/// classic mistake this type exists to prevent is aiming a lattice comparison
/// in the wrong direction — asking "does my clearance dominate the label" is
/// the same shape as "does this object dominate that object", but for a
/// clearance the answer must be **coverage** (`>=` per axis), otherwise a
/// `Secret` clearance would "dominate" nothing. See
/// [`super::decide::can_access`] for the covering direction written once.
///
/// # Derived, never stored
///
/// A clearance is computed per request from the subject's role and the session's
/// login proof ([`super::clearance::clearance_for`]). It is never persisted:
/// there is no row to go stale, no sync to run after a role change, and no
/// migration in the host services.
///
/// # The compartment set is the third side
///
/// [`Clearance::cats`] is what the subject is **held to need** — the
/// compartments it is entitled to, not a rank. A clearance covers an object's
/// compartments when it holds every one of them; it is not "bigger" when it
/// holds more of them in some ordered sense, and an empty set is not a weaker
/// clearance, it is a subject that belongs to no compartment (and therefore
/// cannot reach a compartmented object, because a non-empty set can never be a
/// subset of the empty one). See [`Category`].
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Clearance {
    /// The highest data label this subject may read.
    pub data: DataLabel,
    /// The strongest management operation this subject may attempt.
    pub capability: CapabilityTier,
    /// The compartments this subject is entitled to.
    pub cats: BTreeSet<Category>,
}

impl Clearance {
    /// A clearance binding the two scaled axes, in no compartment.
    ///
    /// The signature is unchanged from the slice before compartments landed,
    /// because that is the shape every existing call site means: `cats` starts
    /// empty, which the third rule treats as vacuously satisfied. A subject
    /// that must carry a compartment says so explicitly through
    /// [`Clearance::with_cats`] or [`Clearance::in_category`], so the presence
    /// of a compartment is never inferred from the absence of an argument.
    #[must_use]
    pub fn new(data: DataLabel, capability: CapabilityTier) -> Self {
        Self {
            data,
            capability,
            cats: BTreeSet::new(),
        }
    }

    /// The same clearance, additionally entitled to `cats`.
    ///
    /// Additive and total: the builder replaces the set rather than adding to
    /// it, so a caller cannot accidentally *grow* a clearance by calling twice
    /// and meaning once.
    #[must_use]
    pub fn with_cats(mut self, cats: BTreeSet<Category>) -> Self {
        self.cats = cats;
        self
    }

    /// The same clearance, additionally entitled to one compartment.
    #[must_use]
    pub fn in_category(mut self, category: Category) -> Self {
        self.cats.insert(category);
        self
    }

    /// The clearance reaching the bottom of both axes — what a session with no
    /// authority at all would derive. "Bottom" on the compartment side is the
    /// empty set: no compartment, hence no compartmented object.
    #[must_use]
    pub fn least() -> Self {
        Self::new(DataLabel::Public, CapabilityTier::Anonymous)
    }
}

/// What an object demands — the **object side** of the binding.
///
/// Both axes are carried for every object even where only one is consulted:
/// [`Op::Read`] consults [`ObjectLabel::data`] and [`Op::Write`] /
/// [`Op::Admin`] consult [`ObjectLabel::capability`], while an object declared
/// as key material consults both (see [`super::decide::can_access`]). Keeping
/// both fields on every object means "which axis applies" is a property of the
/// **operation**, decided in one function, not a property scattered across
/// catalog entries.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct ObjectLabel {
    /// How sensitive the object's contents are.
    pub data: DataLabel,
    /// How strong the login proof must be to modify it.
    pub capability: CapabilityTier,
    /// The compartments the object belongs to — every one of them is required.
    pub cats: BTreeSet<Category>,
}

impl ObjectLabel {
    /// A label binding the two scaled axes, in no compartment.
    ///
    /// Like [`Clearance::new`], the signature is preserved: every row of the
    /// closed table and every object a host has marked so far is in no
    /// compartment. A compartmented object is built through
    /// [`ObjectLabel::with_cats`] / [`ObjectLabel::in_category`].
    #[must_use]
    pub fn new(data: DataLabel, capability: CapabilityTier) -> Self {
        Self {
            data,
            capability,
            cats: BTreeSet::new(),
        }
    }

    /// The same label, additionally belonging to `cats`.
    ///
    /// Replaces the set rather than adding to it, for the same reason as
    /// [`Clearance::with_cats`].
    #[must_use]
    pub fn with_cats(mut self, cats: BTreeSet<Category>) -> Self {
        self.cats = cats;
        self
    }

    /// The same label, additionally belonging to one compartment.
    #[must_use]
    pub fn in_category(mut self, category: Category) -> Self {
        self.cats.insert(category);
        self
    }

    /// The unmarked object: [`DataLabel::Public`] and the lowest tier, in no
    /// compartment. Every permission the catalog does not list gets this, which
    /// is why an unlisted permission is *not* an error — see
    /// [`super::catalog::label_of`].
    #[must_use]
    pub fn unmarked() -> Self {
        Self::new(DataLabel::Public, CapabilityTier::Anonymous)
    }

    /// Whether this object is marked at all (either scale above the floor, or in
    /// any compartment).
    ///
    /// Compartment membership counts as a mark: an object in `Audit` reaches
    /// [`DataLabel::Public`] and the bottom tier and still must not be listed
    /// among "the controls nobody marked", so the predicate reads all three
    /// sides.
    #[must_use]
    pub fn is_marked(&self) -> bool {
        self.data != DataLabel::Public
            || self.capability != CapabilityTier::Anonymous
            || !self.cats.is_empty()
    }
}

/// Which of an object's sides the operation consults.
///
/// This is the whole of the "stricter of the two axes" rule at the type level:
/// the variant decides, and an object that is *both* sensitivity and capability
/// declares itself with both axes above the floor, which makes its read side
/// consult the capability too. See [`super::catalog::important_objects`] for
/// the key-material object: its `Write` is key material, so the object is marked on
/// both axes and a read of it is judged against the capability as well.
///
/// The compartment side is not one of these: it is consulted by **every**
/// operation on an object that names a compartment, because membership is not
/// operation-shaped — see [`Axis::Category`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Reading the object: judged against the data axis.
    Read,
    /// Modifying the object: judged against the capability axis.
    Write,
    /// Administering the object or the authority it represents (granting a
    /// role, rotating a key): judged against the capability axis.
    Admin,
}

impl Op {
    /// Every operation, for exhaustive callers (reports, test matrices).
    #[must_use]
    pub fn all() -> [Self; 3] {
        [Self::Read, Self::Write, Self::Admin]
    }

    /// Whether this operation is judged by the capability axis rather than the
    /// data axis. "Write, and everything at least as powerful as write."
    #[must_use]
    pub fn is_capability_bound(self) -> bool {
        matches!(self, Self::Write | Self::Admin)
    }
}

/// Which side refused, and what it needed.
///
/// Structured rather than a string: a monitor aggregating `WouldDeny` reports
/// by axis ("everything denied this week was the capability axis"), and the
/// step-up prompt a console shows depends on which axis to ask the subject to
/// prove. A string would make both a regex problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Axis {
    /// The data-sensitivity axis ([`DataLabel`]).
    Data,
    /// The login-proof axis ([`CapabilityTier`]).
    Capability,
    /// The compartment axis ([`Category`]) — the subject's clearance does not
    /// hold every compartment the object belongs to.
    ///
    /// Named after the refusal's *shape*, not after the type: an operator
    /// reading a report sees "denied on the category axis", which is a request
    /// an administrator resolves (grant a compartment), never one the subject
    /// can resolve by proving a stronger login. That is why this is not folded
    /// into [`Axis::Data`] even though both are subject-side entitlements.
    Category,
}

/// Why a request was denied, in full.
///
/// The fields carry *which side refused*, *what the object needs* (on that
/// side) and *what the subject has* (on the same side). Nothing here names the
/// object or the subject — the caller already knows both, and putting them in
/// the denial would put an identifier into a log line the audit sink hashes.
///
/// # How a denial reaches an audit record
///
/// Three forms, all of them the same facts, so an observation-mode host
/// can file whichever fits its sink — no new table, no new column:
///
/// - [`Denial`] itself is `Serialize`, so it goes into a structured audit
///   record as one JSON object (`axis` / `needed` / `held` /
///   `needed_capability` / `held_capability` / `missing_cats`);
/// - `Display` writes it as one line for a text log;
/// - [`Denial::audit_fields`] hands over the same fields a column-per-fact
///   record wants, as a named struct rather than a positional tuple.
///
/// A host in observation mode calls this on a [`MacVerdict::WouldDeny`] it
/// received and nothing else: the gate itself keeps producing values, and
/// slice E's call site is what decides to file them.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Denial {
    /// The side that refused. The reporting order is data, then category, then
    /// capability — see [`super::decide::judge`] for why, and note that a
    /// category refusal is never reported above a data one.
    pub axis: Axis,
    /// The label the object needs on [`Denial::axis`] (meaningful on the data
    /// axis; [`DataLabel::Public`] elsewhere).
    pub needed: DataLabel,
    /// What the subject holds on [`Denial::axis`] — for [`Axis::Capability`]
    /// this is the capability floor the tier maps onto; see
    /// [`Denial::held_capability`].
    pub held: DataLabel,
    /// The tier the object needs, when the axis is [`Axis::Capability`]:
    /// `None` on every other side. The capability axis has its own scale, so it
    /// is reported twice — as the tier the object demands and as the tier the
    /// subject holds — which is what a "prove more" prompt reads.
    pub needed_capability: Option<CapabilityTier>,
    /// The tier the subject holds, when the axis is [`Axis::Capability`].
    pub held_capability: Option<CapabilityTier>,
    /// The compartments the object names that the subject's clearance does
    /// **not** hold, when the axis is [`Axis::Category`]: `None` on every other
    /// side, and `None` is the honest answer there because no compartment was
    /// consulted at all.
    ///
    /// Only the *missing* ones, not both sets: the difference is the fact an
    /// administrator acts on ("grant this subject `audit`"), while "the object
    /// is in `{audit, finance}`" is a property of the object an operator can
    /// look up without a denial. Empty is impossible on this axis by
    /// construction — a satisfied subset does not refuse — so a missing list
    /// that is present is never empty.
    pub missing_cats: Option<BTreeSet<Category>>,
}

impl Denial {
    /// A denial on the data axis.
    #[must_use]
    pub fn data(needed: DataLabel, held: DataLabel) -> Self {
        Self {
            axis: Axis::Data,
            needed,
            held,
            needed_capability: None,
            held_capability: None,
            missing_cats: None,
        }
    }

    /// A denial on the capability axis.
    #[must_use]
    pub fn capability(needed: CapabilityTier, held: CapabilityTier) -> Self {
        Self {
            axis: Axis::Capability,
            needed: DataLabel::Public,
            held: DataLabel::Public,
            needed_capability: Some(needed),
            held_capability: Some(held),
            missing_cats: None,
        }
    }

    /// A denial on the category axis, carrying the compartments that are not
    /// held.
    ///
    /// Takes the already-computed difference rather than the two sets, so the
    /// one place that computes it is [`super::decide::judge`] — the denial
    /// cannot disagree with the judgement that produced it.
    #[must_use]
    pub fn category(missing_cats: BTreeSet<Category>) -> Self {
        Self {
            axis: Axis::Category,
            needed: DataLabel::Public,
            held: DataLabel::Public,
            needed_capability: None,
            held_capability: None,
            missing_cats: Some(missing_cats),
        }
    }

    /// The denial as the fields an audit record files.
    ///
    /// # Why a named struct and not a tuple
    ///
    /// This is the one audit shape a sink receives positionally, and a tuple
    /// only grows at its end: adding `missing_cats` to it either breaks every
    /// host that destructures the tuple or hides the new fact where a sink that
    /// was not rewritten never reads it. [`AuditFields`] names every field, so
    /// a sink reads the ones it wants and a new fact arrives without a
    /// positional renegotiation. (The form was introduced by the slice that
    /// first shipped audit fields, so making it a struct is additive here
    /// rather than breaking: no released host binds the tuple.)
    ///
    /// Unlike the serialized form this drops `held_capability`; a sink that
    /// needs the subject's own tier reads [`Denial`] itself.
    #[must_use]
    pub fn audit_fields(&self) -> AuditFields {
        AuditFields {
            axis: self.axis,
            needed: self.needed,
            held: self.held,
            needed_capability: self.needed_capability,
            missing_cats: self.missing_cats.clone(),
        }
    }
}

/// The denial as a column-per-fact audit record — see [`Denial::audit_fields`].
///
/// Every field is named and public, so a sink that reads a subset names it and a
/// field added later reaches that sink as `None` on every existing denial rather
/// than as a shifted column.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuditFields {
    /// Which side refused.
    pub axis: Axis,
    /// What the object needed on that side (data axis).
    pub needed: DataLabel,
    /// What the subject held on that side (data axis).
    pub held: DataLabel,
    /// The tier the object needed, on the capability side.
    pub needed_capability: Option<CapabilityTier>,
    /// The compartments the subject lacks, on the category side.
    pub missing_cats: Option<BTreeSet<Category>>,
}

impl fmt::Display for Axis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Data => "data",
            Self::Capability => "capability",
            Self::Category => "category",
        })
    }
}

/// `[audit]` — the compartment list as a `Display` segment.
///
/// Sorted and comma-separated by `BTreeSet`'s own iteration order, so two
/// subjects refused for the same pair of compartments log the same string. An
/// empty set prints `[]`, which the category segment never does (a refusal
/// always has at least one missing compartment) but a report of an unmarked
/// object may.
fn cats_display(cats: &BTreeSet<Category>) -> String {
    let codes: Vec<&str> = cats.iter().map(|category| category.code()).collect();
    format!("[{}]", codes.join(","))
}

/// One line an operator can read in an audit trail: which side refused, what
/// the object needed and what the subject held.
///
/// Format: `axis=<axis> needed=<label> held=<label>`, followed by
/// `capability <needed> -> <held>` on the capability axis and by
/// `cats=<[missing]>` on the category axis. The labels are written by their
/// stable English codes (not the Chinese `Display` name) so a log line stays
/// greppable and locale-free; a console that wants a translated prompt formats
/// [`DataLabel::label_key`] / [`CapabilityTier::label_key`] instead. The tier
/// names use the `snake_case` code for the same reason.
impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "axis={} needed={} held={}",
            self.axis,
            self.needed.code(),
            self.held.code()
        )?;
        if let (Some(needed), Some(held)) = (self.needed_capability, self.held_capability) {
            write!(f, " capability {} -> {}", needed.code(), held.code())?;
        }
        if let Some(missing) = &self.missing_cats {
            write!(f, " cats={}", cats_display(missing))?;
        }
        Ok(())
    }
}

/// The answer to a mandatory-access question.
///
/// # Why `WouldDeny` and not `Deny`
///
/// The label gate lands in observation mode: it computes the verdict and the
/// host files it, and nothing is refused yet. Naming the variant after what it
/// will become (`WouldDeny`) rather than after what it does now keeps the flip
/// (slice C) a one-line rename instead of a semantic change hidden in a diff —
/// and keeps a reader of a host's code from assuming the gate already bites.
///
/// # Why `Unclassified` is a variant, not `Allow`
///
/// `Unclassified` means a permission could not be *judged* — the object's label
/// could not be established — and a gate that cannot judge must not wave
/// through. It is deliberately not folded into `Allow`, so a host that later
/// switches on the verdict exhaustively (which is what slice C does) must state
/// what it does with an unjudgeable request. Note the scope: an unlisted
/// permission is *not* unclassified — it is unmarked ([`ObjectLabel::unmarked`]).
/// See [`super::catalog::label_of`] for the line between the two.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacVerdict {
    /// Both axes covered: the subject's clearance covers the object's label.
    Allow,
    /// Observation mode: the request *would* be refused once the gate bites.
    WouldDeny(Denial),
    /// The object's label could not be established, so no verdict is possible.
    Unclassified,
}

impl MacVerdict {
    /// Whether the verdict is `Allow`. The single predicate a host uses, so
    /// "would deny" and "unclassified" cannot drift apart at a call site.
    #[must_use]
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    /// The denial, if the verdict is `WouldDeny`.
    #[must_use]
    pub fn denial(&self) -> Option<&Denial> {
        match self {
            Self::WouldDeny(denial) => Some(denial),
            Self::Allow | Self::Unclassified => None,
        }
    }

    /// Whether the verdict asks the subject for a stronger login rather than
    /// for wider reading rights — the distinction a console uses to decide
    /// between "prove more" and "ask an administrator".
    ///
    /// A category refusal is deliberately **not** a step-up: the subject cannot
    /// prove its way into a compartment, so a prompt that offered it a second
    /// factor would send it round a loop that never ends. The comparison sits
    /// on the axis alone, so it stays correct if a later compartment reason
    /// ever shares this arm.
    #[must_use]
    pub fn needs_step_up(&self) -> bool {
        matches!(
            self,
            Self::WouldDeny(Denial {
                axis: Axis::Capability,
                ..
            })
        )
    }
}
