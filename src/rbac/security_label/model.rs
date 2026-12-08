//! The two axes, the two-sided binding and the verdict types.
//!
//! Inert data plus pure predicates: nothing here reads a store, opens a socket
//! or looks at the clock. The catalog of which object carries which label lives
//! in [`super::catalog`]; who may write a label lives in
//! [`super::decide::may_label`].

use std::fmt;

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
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Clearance {
    /// The highest data label this subject may read.
    pub data: DataLabel,
    /// The strongest management operation this subject may attempt.
    pub capability: CapabilityTier,
}

impl Clearance {
    /// A clearance binding both axes.
    #[must_use]
    pub fn new(data: DataLabel, capability: CapabilityTier) -> Self {
        Self { data, capability }
    }

    /// The clearance reaching the bottom of both axes — what a session with no
    /// authority at all would derive.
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
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct ObjectLabel {
    /// How sensitive the object's contents are.
    pub data: DataLabel,
    /// How strong the login proof must be to modify it.
    pub capability: CapabilityTier,
}

impl ObjectLabel {
    /// A label binding both axes.
    #[must_use]
    pub fn new(data: DataLabel, capability: CapabilityTier) -> Self {
        Self { data, capability }
    }

    /// The unmarked object: [`DataLabel::Public`] and the lowest tier. Every
    /// permission the catalog does not list gets this, which is why an
    /// unlisted permission is *not* an error — see [`super::catalog::label_of`].
    #[must_use]
    pub fn unmarked() -> Self {
        Self::new(DataLabel::Public, CapabilityTier::Anonymous)
    }

    /// Whether this object is marked at all (either axis above the floor).
    #[must_use]
    pub fn is_marked(&self) -> bool {
        self.data != DataLabel::Public || self.capability != CapabilityTier::Anonymous
    }
}

/// Which of an object's two axes the operation consults.
///
/// This is the whole of the "stricter of the two axes" rule at the type level:
/// the variant decides, and an object that is *both* sensitivity and capability
/// declares itself with both axes above the floor, which makes its read side
/// consult the capability too. See [`super::catalog::important_objects`] for
/// the key-material object: its `Write` is key material, so the object is marked on
/// both axes and a read of it is judged against the capability as well.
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

/// Which axis refused, and what it needed.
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
}

/// Why a request was denied, in full.
///
/// The fields carry *which axis refused*, *what the object needs* (on that
/// axis) and *what the subject has* (on the same axis). Nothing here names the
/// object or the subject — the caller already knows both, and putting them in
/// the denial would put an identifier into a log line the audit sink hashes.
///
/// # How a denial reaches an audit record
///
/// Three forms, all of them the same four facts, so an observation-mode host
/// can file whichever fits its sink — no new table, no new column:
///
/// - [`Denial`] itself is `Serialize`, so it goes into a structured audit
///   record as one JSON object (`axis` / `needed` / `held` /
///   `needed_capability` / `held_capability`);
/// - `Display` writes it as one line for a text log;
/// - [`Denial::audit_fields`] hands over the four fields a column-per-fact
///   record wants.
///
/// A host in observation mode calls this on a [`MacVerdict::WouldDeny`] it
/// received and nothing else: the gate itself keeps producing values, and
/// slice E's call site is what decides to file them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Denial {
    /// The axis that refused. When both refuse, the data axis is reported:
    /// the read side of the binding is the one an operator meets first.
    pub axis: Axis,
    /// The label the object needs on [`Denial::axis`].
    pub needed: DataLabel,
    /// What the subject holds on [`Denial::axis`] — for [`Axis::Capability`]
    /// this is the capability floor the tier maps onto; see
    /// [`Denial::held_capability`].
    pub held: DataLabel,
    /// The tier the object needs, when the axis is [`Axis::Capability`]:
    /// `None` on the data axis. The capability axis has its own scale, so it
    /// is reported twice — as the tier the object demands and as the tier the
    /// subject holds — which is what a "prove more" prompt reads.
    pub needed_capability: Option<CapabilityTier>,
    /// The tier the subject holds, when the axis is [`Axis::Capability`].
    pub held_capability: Option<CapabilityTier>,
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
        }
    }

    /// The denial as the fields an audit record files, all four present.
    ///
    /// The order is fixed and the fields are typed, so a sink that appends
    /// this tuple to a log line or a table row cannot drop one silently — see
    /// the `Display` impl for a readable one-line form. Note the serde form
    /// carries one more fact (`held_capability`, the subject's own tier) that
    /// this tuple omits; a sink that needs it should read the serialized form.
    #[must_use]
    pub fn audit_fields(self) -> (Axis, DataLabel, DataLabel, Option<CapabilityTier>) {
        (self.axis, self.needed, self.held, self.needed_capability)
    }
}

impl fmt::Display for Axis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Data => "data",
            Self::Capability => "capability",
        })
    }
}

/// One line an operator can read in an audit trail: which axis refused, what
/// the object needed and what the subject held.
///
/// Format: `axis=<axis> needed=<label> held=<label>`, followed by
/// `capability <needed> -> <held>` on the capability axis. The labels are
/// written by their stable English code (not the Chinese `Display` name) so a
/// log line stays greppable and locale-free; a console that wants a translated
/// prompt formats [`DataLabel::label_key`] / [`CapabilityTier::label_key`]
/// instead. The tier names use the `snake_case` code for the same reason.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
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
    pub fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }

    /// The denial, if the verdict is `WouldDeny`.
    #[must_use]
    pub fn denial(self) -> Option<Denial> {
        match self {
            Self::WouldDeny(denial) => Some(denial),
            Self::Allow | Self::Unclassified => None,
        }
    }

    /// Whether the verdict asks the subject for a stronger login rather than
    /// for wider reading rights — the distinction a console uses to decide
    /// between "prove more" and "ask an administrator".
    #[must_use]
    pub fn needs_step_up(self) -> bool {
        matches!(
            self,
            Self::WouldDeny(Denial {
                axis: Axis::Capability,
                ..
            })
        )
    }
}
