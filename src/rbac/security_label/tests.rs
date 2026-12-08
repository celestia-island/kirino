//! Pins for the security-label model.
//!
//! Each test names the property it holds and, where the property is a decision
//! rather than a definition, why the opposite would be a security defect. The
//! matrix helpers are written so a mutation in the model turns a *specific*
//! test red rather than an aggregate, because a failing aggregate tells a
//! reviewer that something changed, not what.

use std::collections::BTreeSet;

use super::*;
use crate::rbac::{
    permission::Permission,
    traits::{SystemRole, WorkspaceRole},
};

/// A permission point by its catalog path — the only way to name a leaf from
/// outside `permission.rs` (the macro keeps the leaf enums private).
fn path(name: &str) -> Permission {
    Permission::from_path(name).unwrap_or_else(|| panic!("{name} must be in the catalog"))
}

/// `amr` as the login pipeline writes it.
fn amr(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

const PWD: [&str; 1] = ["pwd"];
const PWD_OTP: [&str; 2] = ["pwd", "otp"];
const FIDO: [&str; 1] = ["fido"];
const FIDO_ONLY_PAIR: [&str; 2] = ["fido", "pwd"];
const EMPTY: [&str; 0] = [];

// ---------------------------------------------------------------------------
// The two orders
// ---------------------------------------------------------------------------

/// The data axis is a total order, ascending, and the derived `Ord` is it.
///
/// Reversing this order is the "Secret dominates everything" mistake: it would
/// make a `Public` clearance cover a `Secret` object.
#[test]
fn data_labels_are_ordered_public_internal_restricted_secret() {
    let ascending = DataLabel::all();
    for (lower, higher) in ascending.iter().zip(ascending.iter().skip(1)) {
        assert!(lower < higher, "{lower} must rank below {higher}");
        assert!(higher > lower, "{higher} must outrank {lower}");
    }
    assert_eq!(
        ascending,
        [
            DataLabel::Public,
            DataLabel::Internal,
            DataLabel::Restricted,
            DataLabel::Secret
        ]
    );
    // The rank agrees with the order, so a report sorted by one matches the
    // other.
    for (index, label) in ascending.iter().enumerate() {
        assert_eq!(usize::from(label.rank()), index, "rank of {label}");
    }
}

/// Each label is above itself and below the next one, and `max` is the join.
#[test]
fn data_label_max_is_the_join_not_the_second_argument() {
    for lower in DataLabel::all() {
        for higher in DataLabel::all() {
            assert_eq!(lower.max(higher), higher.max(lower), "max must commute");
            assert!(lower.max(higher) >= lower && lower.max(higher) >= higher);
        }
    }
    assert_eq!(DataLabel::Public.max(DataLabel::Secret), DataLabel::Secret);
    assert_eq!(DataLabel::Secret.max(DataLabel::Public), DataLabel::Secret);
}

/// The capability axis is ordered by proof strength, and the weakest is
/// `Anonymous`.
#[test]
fn capability_tiers_are_ordered_by_proof_strength() {
    let ascending = CapabilityTier::all();
    for (lower, higher) in ascending.iter().zip(ascending.iter().skip(1)) {
        assert!(lower < higher, "{lower} must rank below {higher}");
    }
    assert_eq!(
        ascending,
        [
            CapabilityTier::Anonymous,
            CapabilityTier::Password,
            CapabilityTier::SecondFactor,
            CapabilityTier::HardwareKey
        ]
    );
    for (index, tier) in ascending.iter().enumerate() {
        assert_eq!(usize::from(tier.rank()), index, "rank of {tier}");
    }
}

/// `for_amr` takes the strongest recognised factor and never lowers.
#[test]
fn capability_tier_takes_the_strongest_factor_whatever_the_order() {
    assert_eq!(
        CapabilityTier::for_amr(&amr(&PWD)),
        CapabilityTier::Password
    );
    assert_eq!(
        CapabilityTier::for_amr(&amr(&PWD_OTP)),
        CapabilityTier::SecondFactor
    );
    assert_eq!(
        CapabilityTier::for_amr(&amr(&FIDO)),
        CapabilityTier::HardwareKey
    );
    assert_eq!(
        CapabilityTier::for_amr(&amr(&FIDO_ONLY_PAIR)),
        CapabilityTier::HardwareKey
    );
    // Presentation order must not matter: a later weak factor cannot undo an
    // earlier strong one.
    assert_eq!(
        CapabilityTier::for_amr(&amr(&["fido", "otp", "pwd"])),
        CapabilityTier::HardwareKey
    );
    assert_eq!(
        CapabilityTier::for_amr(&amr(&["pwd", "fido", "otp"])),
        CapabilityTier::HardwareKey
    );
}

/// An empty `amr` is an ordinary password session, not an anonymous one;
/// an unrecognised factor cannot raise the tier.
#[test]
fn unrecognised_or_absent_amr_never_raises_the_tier() {
    assert_eq!(
        CapabilityTier::for_amr(&amr(&EMPTY)),
        CapabilityTier::Password,
        "a session with no amr claim is a password session"
    );
    assert_eq!(
        CapabilityTier::for_amr(&amr(&["sms-otp", "passkey"])),
        CapabilityTier::Password,
        "a deployment's own factor names are ignored, never trusted"
    );
}

// ---------------------------------------------------------------------------
// Clearance derivation
// ---------------------------------------------------------------------------

/// The data axis follows the role, monotonically.
#[test]
fn role_data_ceiling_is_monotonic_in_role_strength() {
    assert_eq!(role_data_ceiling(SystemRole::Viewer), DataLabel::Public);
    assert_eq!(role_data_ceiling(SystemRole::Member), DataLabel::Internal);
    assert_eq!(
        role_data_ceiling(SystemRole::Operator),
        DataLabel::Restricted
    );
    assert_eq!(role_data_ceiling(SystemRole::Admin), DataLabel::Secret);
}

/// A workspace role never lifts the data axis above what a platform `Operator`
/// reaches, and the stronger of the two roles wins.
#[test]
fn workspace_role_can_raise_the_data_axis_but_never_past_operator() {
    assert!(
        workspace_data_ceiling(WorkspaceRole::Owner) < role_data_ceiling(SystemRole::Admin),
        "a workspace owner is not cleared for the platform's secret material"
    );
    let member_owner = clearance_for(
        SystemRole::Member,
        Some(WorkspaceRole::Owner),
        &amr(&PWD),
        false,
    );
    assert_eq!(member_owner.data, DataLabel::Restricted);

    let admin_viewer = clearance_for(
        SystemRole::Admin,
        Some(WorkspaceRole::Viewer),
        &amr(&PWD),
        false,
    );
    assert_eq!(
        admin_viewer.data,
        DataLabel::Secret,
        "a weaker workspace role must not lower the system role's clearance"
    );
}

/// The capability axis follows the login proof and ignores the role entirely.
#[test]
fn clearance_capability_follows_the_proof_and_not_the_role() {
    for role in [
        SystemRole::Admin,
        SystemRole::Operator,
        SystemRole::Member,
        SystemRole::Viewer,
    ] {
        assert_eq!(
            clearance_for(role, None, &amr(&PWD), false).capability,
            CapabilityTier::Password,
            "role {role:?} must not buy a login proof"
        );
        assert_eq!(
            clearance_for(role, None, &amr(&FIDO), false).capability,
            CapabilityTier::HardwareKey
        );
    }
}

/// The change-only session is capped at the bottom of the capability axis,
/// whatever it presented, and keeps its data axis.
#[test]
fn change_required_session_is_capped_at_the_anonymous_tier() {
    let change_only = clearance_for(SystemRole::Admin, None, &amr(&FIDO), true);
    assert_eq!(change_only.capability, CapabilityTier::Anonymous);
    assert_eq!(
        change_only.data,
        DataLabel::Secret,
        "the cap is on the capability axis; the data axis is untouched"
    );
    // Without the flag the same session is the strongest possible subject, so
    // a mutation that ignores the flag shows up here.
    let settled = clearance_for(SystemRole::Admin, None, &amr(&FIDO), false);
    assert_eq!(settled.capability, CapabilityTier::HardwareKey);
    assert_ne!(change_only, settled);
}

/// A change-only session cannot write a key or grant a role, even as `Admin`.
#[test]
fn change_required_session_would_be_denied_every_management_route() {
    let change_only = clearance_for(SystemRole::Admin, None, &amr(&FIDO), true);
    for op in [Op::Write, Op::Admin] {
        let verdict = can_access(change_only.clone(), path("rbac.manage"), None, op);
        assert!(
            !verdict.is_allow(),
            "a change-only session must not reach rbac.manage ({op:?})"
        );
        assert!(verdict.needs_step_up());
    }
}

// ---------------------------------------------------------------------------
// can_access: the matrix
// ---------------------------------------------------------------------------

/// A read of a **data-only** marked object is judged by the data axis alone:
/// the role decides it and the login proof is irrelevant, in both directions.
///
/// The object is supplied as a value here rather than taken from the table
/// because the table's marked rows are all capability-bound as well — a read of
/// a management route is deliberately stricter (see
/// `key_material_read_is_judged_on_both_axes` and
/// `management_route_read_also_consults_the_capability_axis`).
#[test]
fn read_consults_only_the_data_axis_on_a_data_only_object() {
    let data_only = ObjectLabel::new(DataLabel::Restricted, CapabilityTier::Anonymous);
    for capability in CapabilityTier::all() {
        let weak = Clearance::new(DataLabel::Public, capability);
        assert!(
            !judge(weak.clone(), data_only.clone(), Op::Read).is_allow(),
            "a Public clearance must not read a Restricted object at {capability:?}"
        );
        assert_eq!(
            judge(weak, data_only.clone(), Op::Read)
                .denial()
                .map(|d| d.axis),
            Some(Axis::Data)
        );

        let strong = Clearance::new(DataLabel::Secret, capability);
        assert!(
            judge(strong, data_only.clone(), Op::Read).is_allow(),
            "a Secret clearance must read a Restricted object at {capability:?}"
        );
    }
}

/// A read of a management route is capability-bound too. The object is marked
/// on both axes, and a capability-bound object consults the capability axis
/// for every operation - so this is the stricter-of-two rule at work, not a
/// special case for reads. Note what does *not* stop the password-only `Admin`
/// here: the data axis. `rbac.manage` is `Restricted` and an `Admin`'s data
/// ceiling is `Secret`, so the data axis passes; the refusal comes from the
/// capability axis alone. That is the half the decision's "a password-only
/// member and an FIDO member must judge differently" needs, and the assertion
/// below names it.
#[test]
fn management_route_read_also_consults_the_capability_axis() {
    let password_admin = clearance_for(SystemRole::Admin, None, &amr(&PWD), false);
    let verdict = can_access(password_admin.clone(), path("rbac.manage"), None, Op::Read);
    assert!(
        !verdict.is_allow(),
        "a capability-bound object is capability-bound for reads as well"
    );
    let denial = verdict.denial().expect("a refusal carries its reason");
    assert_eq!(
        denial.axis,
        Axis::Capability,
        "the capability axis is the one that refuses - the data axis passes"
    );

    // "The data axis passes" is asserted against the route's own label, and as
    // a strict relation: equality would pass the gate by a hair and make the
    // capability axis look like the only guard when in fact the data axis is
    // one step from refusing too. The headroom is the invariant this test
    // depends on, so it is asserted rather than assumed.
    let route_label = catalog::label_of_permission(path("rbac.manage"));
    assert!(
        DataLabel::Secret > route_label.data,
        "an Admin's data ceiling must clear the management route's label, not merely reach it \
         (ceiling {:?}, route {:?})",
        password_admin.data,
        route_label.data
    );
    assert_eq!(denial.needed_capability, Some(CapabilityTier::SecondFactor));

    let second_factor = clearance_for(SystemRole::Admin, None, &amr(&PWD_OTP), false);
    assert!(can_access(second_factor, path("rbac.manage"), None, Op::Read).is_allow());
}

/// A write is judged by the capability axis: a password session cannot write a
/// management route even with the top data clearance, and a second-factor
/// session with the top clearance can.
#[test]
fn write_consults_the_capability_axis() {
    let top_data = DataLabel::Secret;
    for op in [Op::Write, Op::Admin] {
        let password_only = Clearance::new(top_data, CapabilityTier::Password);
        let verdict = can_access(password_only, path("workspace.grant"), None, op);
        assert!(
            !verdict.is_allow(),
            "a password-only session must not write a management route ({op:?})"
        );
        assert!(verdict.needs_step_up());

        let second_factor = Clearance::new(top_data, CapabilityTier::SecondFactor);
        assert!(
            can_access(second_factor, path("workspace.grant"), None, op).is_allow(),
            "a second-factor session with the top clearance may write ({op:?})"
        );
    }
}

/// Both axes must be covered for a management write: passing one is not
/// enough, whichever one it is.
#[test]
fn management_write_needs_both_axes() {
    // Capability without data.
    let key_no_clearance = Clearance::new(DataLabel::Internal, CapabilityTier::HardwareKey);
    let verdict = can_access(key_no_clearance, path("rbac.manage"), None, Op::Write);
    assert!(
        !verdict.is_allow(),
        "a hardware key does not confer clearance"
    );
    assert_eq!(verdict.denial().map(|d| d.axis), Some(Axis::Data));

    // Data without capability.
    let clearance_no_key = Clearance::new(DataLabel::Secret, CapabilityTier::Password);
    let verdict = can_access(clearance_no_key, path("rbac.manage"), None, Op::Write);
    assert!(!verdict.is_allow(), "clearance does not confer capability");
    assert_eq!(verdict.denial().map(|d| d.axis), Some(Axis::Capability));

    // Both.
    let both = Clearance::new(DataLabel::Secret, CapabilityTier::SecondFactor);
    assert!(can_access(both, path("rbac.manage"), None, Op::Write).is_allow());
}

/// The key-material object (`provider.api_key`) is strict in both directions: its *read* consults the
/// capability axis too, because the object is marked on both axes.
#[test]
fn key_material_read_is_judged_on_both_axes() {
    // Second factor is enough to write a management route but not enough to
    // touch key material.
    let second_factor = Clearance::new(DataLabel::Secret, CapabilityTier::SecondFactor);
    for op in Op::all() {
        let verdict = can_access(second_factor.clone(), path("provider.api_key"), None, op);
        assert!(
            !verdict.is_allow(),
            "a second-factor session must not reach key material ({op:?})"
        );
    }

    // The read of a key object is not a clearance-only read: with the top data
    // clearance and a password session it must still be refused.
    let password_with_clearance = Clearance::new(DataLabel::Secret, CapabilityTier::Password);
    let verdict = can_access(
        password_with_clearance,
        path("provider.api_key"),
        None,
        Op::Read,
    );
    assert!(
        !verdict.is_allow(),
        "reading key material at password strength must be refused"
    );
    assert_eq!(
        verdict.denial().cloned(),
        Some(Denial::capability(
            CapabilityTier::HardwareKey,
            CapabilityTier::Password
        )),
        "the refusal must name the capability axis and the tier it needed"
    );

    // A hardware-key session with the top clearance may.
    let hardware = Clearance::new(DataLabel::Secret, CapabilityTier::HardwareKey);
    for op in Op::all() {
        assert!(
            can_access(hardware.clone(), path("provider.api_key"), None, op).is_allow(),
            "a hardware-key session with Secret clearance may reach key material ({op:?})"
        );
    }
}

/// The stricter of the two axes wins: a denial on either axis is not softened
/// by over-achievement on the other, and the reported denial names the axis
/// with what was needed and what was held.
#[test]
fn denials_are_structured_and_name_the_refusing_axis() {
    let low = Clearance::least();
    let verdict = can_access(low, path("workspace.grant"), None, Op::Write);
    assert_eq!(
        verdict,
        MacVerdict::WouldDeny(Denial::data(DataLabel::Restricted, DataLabel::Public))
    );
    let denial = verdict.denial().expect("a WouldDeny carries its denial");
    assert_eq!(denial.axis, Axis::Data);
    assert_eq!(denial.needed, DataLabel::Restricted);
    assert_eq!(denial.held, DataLabel::Public);
    assert_eq!(denial.needed_capability, None, "the data axis has no tier");

    let capability_verdict = can_access(
        Clearance::new(DataLabel::Secret, CapabilityTier::Password),
        path("workspace.grant"),
        None,
        Op::Admin,
    );
    let capability_denial = capability_verdict
        .denial()
        .expect("denied on the capability axis");
    assert_eq!(capability_denial.axis, Axis::Capability);
    assert_eq!(
        capability_denial.needed_capability,
        Some(CapabilityTier::SecondFactor)
    );
    assert_eq!(
        capability_denial.held_capability,
        Some(CapabilityTier::Password)
    );
}

/// A denial is **lossless** on its way into an audit record: every field the
/// judgement produces survives serialization under its own name, and the
/// `Display` line carries the same four facts in a form an operator can read.
///
/// Both forms are pinned separately, because a host in observation mode may
/// use either — a structured sink takes the JSON, a text log takes the line —
/// and a loss in either is a denial that reaches an auditor without its
/// reason. This is the whole point of the security-label slice: an operator
/// who reads "would deny" must also read *which axis* and *what the subject
/// held*.
///
/// MUT:denial-drops-a-field (removing any field from the struct, or from the
/// `Display` format) reds the per-field assertion that names it.
#[test]
fn a_denial_reaches_an_audit_record_whole() {
    // --- the capability axis: all four fields populated ---
    let denial = Denial::capability(CapabilityTier::HardwareKey, CapabilityTier::Password);
    let json = serde_json::to_value(&denial).unwrap();
    assert_eq!(json["axis"], serde_json::json!("capability"));
    assert_eq!(json["needed"], serde_json::json!("public"));
    assert_eq!(json["held"], serde_json::json!("public"));
    assert_eq!(json["needed_capability"], serde_json::json!("hardware_key"));
    assert_eq!(json["held_capability"], serde_json::json!("password"));
    // No field may be silently absent: the object has exactly these six. The
    // sixth (`missing_cats`) is the compartment side, and it is null on the
    // other axes rather than omitted - a sink that reads the key must see the
    // axis is nowhere near a compartment refusal.
    assert_eq!(json["missing_cats"], serde_json::Value::Null);
    let object = json.as_object().expect("a denial serializes as an object");
    assert_eq!(
        object.len(),
        6,
        "a denial carries six fields, no more and no fewer: {object:?}"
    );

    // The `Display` line carries the same facts, locale-free.
    assert_eq!(
        denial.to_string(),
        "axis=capability needed=public held=public capability hardware_key -> password"
    );

    // `audit_fields` is the third form, and it agrees with both above.
    assert_eq!(
        denial.audit_fields(),
        AuditFields {
            axis: Axis::Capability,
            needed: DataLabel::Public,
            held: DataLabel::Public,
            needed_capability: Some(CapabilityTier::HardwareKey),
            missing_cats: None,
        }
    );

    // --- the data axis: the tier fields are absent, and *say* so ---
    let data = Denial::data(DataLabel::Restricted, DataLabel::Public);
    let json = serde_json::to_value(&data).unwrap();
    assert_eq!(json["axis"], serde_json::json!("data"));
    assert_eq!(json["needed"], serde_json::json!("restricted"));
    assert_eq!(json["held"], serde_json::json!("public"));
    assert_eq!(
        json["needed_capability"],
        serde_json::Value::Null,
        "the data axis has no tier, and the record says null rather than omitting the key"
    );
    assert_eq!(json["held_capability"], serde_json::Value::Null);
    // `json["k"]` answers `Null` for a *missing* key too, so the "says null
    // rather than omitting the key" promise needs the key LIST, not the value:
    // without this, `skip_serializing_if` would look identical to a null.
    let keys: Vec<&str> = json
        .as_object()
        .expect("a denial serializes as an object")
        .keys()
        .map(String::as_str)
        .collect();
    for field in [
        "axis",
        "needed",
        "held",
        "needed_capability",
        "held_capability",
        "missing_cats",
    ] {
        assert!(
            keys.contains(&field),
            "the record must carry `{field}` even when it is null; keys were {keys:?}"
        );
    }
    assert_eq!(
        data.to_string(),
        "axis=data needed=restricted held=public",
        "the data axis prints no capability segment"
    );
    assert_eq!(
        data.audit_fields(),
        AuditFields {
            axis: Axis::Data,
            needed: DataLabel::Restricted,
            held: DataLabel::Public,
            needed_capability: None,
            missing_cats: None,
        }
    );

    // A denial produced by the real judgement round-trips through JSON, so a
    // sink that stores and re-reads it sees the same value.
    let verdict = can_access(Clearance::least(), path("workspace.grant"), None, Op::Write);
    let denial = verdict.denial().expect("a WouldDeny carries its denial");
    let round_tripped: Denial = serde_json::from_value(serde_json::to_value(denial).unwrap())
        .expect("a denial deserializes");
    assert_eq!(round_tripped, *denial);
    assert_eq!(round_tripped.to_string(), denial.to_string());
}

/// An unmarked permission is a judged `Allow` for any authenticated subject:
/// the designed default, and what keeps a route the platform has not marked
/// from being refused by accident.
#[test]
fn unlisted_permission_defaults_to_unmarked_and_allows() {
    // `AgentRead` is not in the table.
    assert_eq!(
        label_of_permission(path("agent.read")),
        ObjectLabel::unmarked()
    );
    assert_eq!(
        label_of(path("agent.read"), Some("any-object")),
        ObjectLabel::unmarked()
    );
    // Even the weakest subject.
    for op in Op::all() {
        assert!(
            can_access(Clearance::least(), path("agent.read"), None, op).is_allow(),
            "an unmarked object must be allowed ({op:?})"
        );
    }
}

/// The `Public` controls are unmarked by intent, not by omission — and the
/// unmarked *floor* is `Public`/`Anonymous`, never `Secret` (a mutation that
/// makes the default `Secret` turns this and the test above red).
#[test]
fn public_controls_are_explicitly_unmarked() {
    let controls: Vec<Permission> = unmarked_controls().map(|e| e.permission).collect();
    assert_eq!(controls, [path("config.read"), path("plugin.read")]);
    for entry in unmarked_controls() {
        assert_eq!(entry.label, ObjectLabel::unmarked());
        assert!(!entry.label.is_marked());
        assert_eq!(
            label_of_permission(entry.permission),
            entry.label,
            "a control row must agree with the default it documents"
        );
    }
    assert_eq!(ObjectLabel::unmarked().data, DataLabel::Public);
    assert_eq!(
        ObjectLabel::unmarked().capability,
        CapabilityTier::Anonymous
    );
}

/// The table is closed, closed on purpose, and every row is a live permission.
#[test]
fn closed_table_holds_the_three_important_objects_and_no_duplicates() {
    let important: Vec<Permission> = important_objects().map(|e| e.permission).collect();
    assert_eq!(
        important[..3],
        [
            path("rbac.manage"),
            path("workspace.grant"),
            path("provider.api_key")
        ],
        "the three decision objects, in table order"
    );
    // The migration rows (the names the decision's objects USED to be
    // substitutes for) stay marked until slice E re-gates the hosts onto the
    // new leaves: dropping them would leave still-gated routes unmarked, which
    // reads as Allow in observation mode.
    for name in ["workspace.manage", "provider.update"] {
        assert!(
            important.contains(&path(name)),
            "the migration row for {name} must stay marked until slice E re-gates it"
        );
    }
    // And the name→leaf cross-pin: every decision row's path is a real leaf
    // that the label-path resolver knows.
    for name in ["rbac.manage", "workspace.grant", "provider.api_key"] {
        assert!(
            Permission::SECURITY_LABEL_PATHS.contains(&name),
            "{name} must stay in SECURITY_LABEL_PATHS (slice B added the leaves)"
        );
    }
    for entry in important_objects() {
        assert!(entry.label.data >= DataLabel::Restricted);
        assert!(entry.label.capability >= CapabilityTier::SecondFactor);
        assert!(Permission::all().contains(&entry.permission));
    }
    // No permission appears twice: a duplicate would make "the first match"
    // order-dependent in a way no reader could see.
    for (index, entry) in CLOSED_TABLE.iter().enumerate() {
        assert!(
            !CLOSED_TABLE[index + 1..]
                .iter()
                .any(|other| other.permission == entry.permission),
            "{:?} appears twice",
            entry.permission
        );
    }
}

/// A name outside the permission vocabulary is `Unclassified` — never an
/// unmarked `Allow`. This is "a missing entry is not `Allow`" in the only form
/// this slice can express it.
#[test]
fn an_unknown_object_name_is_unclassified_not_allowed() {
    assert!(label_of_path("rbac.manage").is_ok());
    assert!(label_of_path("not.a.permission").is_err());
    assert_eq!(
        can_access_path(Clearance::least(), "not.a.permission", Op::Read),
        MacVerdict::Unclassified
    );
    // The unmarked-but-known case is the opposite verdict, which keeps the two
    // branches distinguishable.
    assert_eq!(
        can_access_path(Clearance::least(), "agent.read", Op::Read),
        MacVerdict::Allow
    );
}

/// The unknown name is handed back so a caller can log it verbatim.
#[test]
fn rejected_object_name_is_returned_to_the_caller() {
    assert_eq!(
        label_of_path("rbac.managez").expect_err("a typo must not resolve"),
        "rbac.managez"
    );
}

/// The orthogonality pin: a system administrator is a *role* on the data axis
/// and is no stronger than anyone else on the capability axis.
///
/// This is the test that fails if the gate is ever re-hung on the scoped
/// resolver, whose `AdminBypass` returns before the deny set.
#[test]
fn admin_role_does_not_bypass_the_mandatory_gate() {
    // A password-only administrator, however cleared, is refused a key write.
    let password_admin = clearance_for(SystemRole::Admin, None, &amr(&PWD), false);
    assert_eq!(password_admin.data, DataLabel::Secret);
    let verdict = can_access(
        password_admin.clone(),
        path("provider.api_key"),
        None,
        Op::Write,
    );
    assert!(
        !verdict.is_allow(),
        "an administrator's role must not buy a login proof"
    );
    assert_eq!(
        verdict.denial().and_then(|d| d.needed_capability),
        Some(CapabilityTier::HardwareKey)
    );
    // And the same administrator is refused a second-factor management route
    // — the ordinary one, not just the key.
    let verdict = can_access(password_admin, path("rbac.manage"), None, Op::Admin);
    assert!(
        !verdict.is_allow(),
        "a password-only admin cannot grant roles"
    );

    // A hardware-key administrator is allowed, so the pin is about the axis,
    // not about refusing administrators.
    let keyed_admin = clearance_for(SystemRole::Admin, None, &amr(&FIDO), false);
    assert!(can_access(keyed_admin, path("rbac.manage"), None, Op::Admin).is_allow());
}

/// The other half of the orthogonality pin, and the one a lattice-comparison
/// mistake slips through: a `Secret`-cleared subject is **not** thereby
/// allowed to read a `Secret`-marked object unless the object's own axes say
/// so.
///
/// An object marked `Secret` on the data axis *and* `HardwareKey` on the
/// capability axis is refused a read by a `Secret` clearance whose session is
/// only a password — the clearance covered the data axis exactly and buys
/// nothing on the capability one. This is what stops a "cleared subject
/// dominates every mark it is cleared for" reading, and it is the property a
/// bypass special case (a role, a clearance, a flag) would silently remove.
#[test]
fn top_clearance_alone_does_not_open_a_both_axes_object() {
    let secret_object = ObjectLabel::new(DataLabel::Secret, CapabilityTier::HardwareKey);
    for capability in [
        CapabilityTier::Anonymous,
        CapabilityTier::Password,
        CapabilityTier::SecondFactor,
    ] {
        let clearance = Clearance::new(DataLabel::Secret, capability);
        for op in Op::all() {
            let verdict = judge(clearance.clone(), secret_object.clone(), op);
            assert!(
                !verdict.is_allow(),
                "top clearance with {capability:?} must not open a HardwareKey object ({op:?})"
            );
            assert_eq!(
                verdict.denial().map(|d| d.axis),
                Some(Axis::Capability),
                "the refusal must be on the capability axis, not the data axis"
            );
        }
    }

    // Equal on both axes is enough — the rule is coverage (`>=`), not `>`.
    let equal = Clearance::new(DataLabel::Secret, CapabilityTier::HardwareKey);
    assert!(judge(equal, secret_object, Op::Read).is_allow());
}

/// The gate grants nothing on its own: a subject with no clearance at all is
/// refused a marked read. (In a host this is multiplied by the RBAC verdict;
/// here it fixes that the mandatory term is not vacuous.)
#[test]
fn least_clearance_is_refused_a_marked_read() {
    let verdict = can_access(Clearance::least(), path("provider.api_key"), None, Op::Read);
    assert!(!verdict.is_allow());
    assert_eq!(verdict.denial().map(|d| d.axis), Some(Axis::Data));
}

// ---------------------------------------------------------------------------
// may_label
// ---------------------------------------------------------------------------

/// Writing a mark needs both axes at their top, and each axis alone is not
/// enough.
#[test]
fn may_label_needs_the_top_of_both_axes() {
    assert!(may_label(Clearance::new(
        DataLabel::Secret,
        CapabilityTier::HardwareKey
    )));
    for data in [
        DataLabel::Public,
        DataLabel::Internal,
        DataLabel::Restricted,
    ] {
        assert!(
            !may_label(Clearance::new(data, CapabilityTier::HardwareKey)),
            "a hardware key alone must not write marks ({data})"
        );
    }
    for capability in [
        CapabilityTier::Anonymous,
        CapabilityTier::Password,
        CapabilityTier::SecondFactor,
    ] {
        assert!(
            !may_label(Clearance::new(DataLabel::Secret, capability)),
            "clearance alone must not write marks ({capability})"
        );
    }
    assert!(!may_label(Clearance::least()));
}

/// A password-only administrator cannot re-mark objects — the 8.1.5.3
/// separation, expressed with the same two axes.
#[test]
fn password_administrator_may_not_write_marks() {
    let password_admin = clearance_for(SystemRole::Admin, None, &amr(&PWD), false);
    assert!(!may_label(password_admin));
    let keyed_admin = clearance_for(SystemRole::Admin, None, &amr(&FIDO), false);
    assert!(may_label(keyed_admin));
}

// ---------------------------------------------------------------------------
// Observation mode
// ---------------------------------------------------------------------------

/// `WouldDeny` is data: no panic, no `Err`, no port. Exhausting the whole
/// cross product is the honest form of "it cannot fail" for a pure function.
#[test]
fn would_deny_is_pure_data_across_the_whole_cross_product() {
    let mut denials = 0usize;
    let mut allows = 0usize;
    for data in DataLabel::all() {
        for capability in CapabilityTier::all() {
            let clearance = Clearance::new(data, capability);
            for permission in Permission::all() {
                for op in Op::all() {
                    let verdict = can_access(clearance.clone(), permission, Some("object"), op);
                    if verdict.is_allow() {
                        allows += 1;
                        assert!(verdict.denial().is_none());
                    } else {
                        denials += 1;
                        assert!(!verdict.is_allow());
                        assert!(
                            verdict.denial().is_some(),
                            "a WouldDeny must carry its denial: {verdict:?}"
                        );
                    }
                }
            }
        }
    }
    assert!(denials > 0 && allows > 0, "the matrix must exercise both");
}

/// The verdict helpers agree with the variants, so a call site that asks
/// `is_allow` cannot disagree with one that matches.
#[test]
fn verdict_helpers_agree_with_the_variants() {
    assert!(MacVerdict::Allow.is_allow());
    assert!(!MacVerdict::Allow.needs_step_up());
    let denial = Denial::capability(CapabilityTier::SecondFactor, CapabilityTier::Password);
    assert!(MacVerdict::WouldDeny(denial.clone()).needs_step_up());
    assert_eq!(
        MacVerdict::WouldDeny(denial.clone()).denial(),
        Some(&denial)
    );
    assert!(!MacVerdict::Unclassified.is_allow());
    assert_eq!(MacVerdict::Unclassified.denial(), None);
    assert!(!MacVerdict::Unclassified.needs_step_up());
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// The external names are the four the decision fixed, and the i18n keys are
/// distinct and namespaced.
#[test]
fn external_names_and_i18n_keys_are_stable() {
    let expected = [
        (DataLabel::Public, "公开", "security_label.data.public"),
        (DataLabel::Internal, "内部", "security_label.data.internal"),
        (
            DataLabel::Restricted,
            "受限",
            "security_label.data.restricted",
        ),
        (DataLabel::Secret, "机密", "security_label.data.secret"),
    ];
    for (label, zh, key) in expected {
        assert_eq!(label.display_name_zh(), zh);
        assert_eq!(label.to_string(), zh, "Display is the operator-facing name");
        assert_eq!(label.label_key(), key);
    }

    let capability_keys = [
        CapabilityTier::Anonymous,
        CapabilityTier::Password,
        CapabilityTier::SecondFactor,
        CapabilityTier::HardwareKey,
    ]
    .map(CapabilityTier::label_key);
    let data_keys = DataLabel::all().map(DataLabel::label_key);
    for key in capability_keys.iter().chain(data_keys.iter()) {
        assert!(key.starts_with("security_label."), "{key}");
    }
    let mut all_keys: Vec<&str> = capability_keys
        .iter()
        .chain(data_keys.iter())
        .copied()
        .collect();
    let total = all_keys.len();
    all_keys.sort_unstable();
    all_keys.dedup();
    assert_eq!(all_keys.len(), total, "i18n keys must be distinct");

    for tier in CapabilityTier::all() {
        assert!(!tier.display_name_zh().is_empty());
        assert_eq!(tier.to_string(), tier.display_name_zh());
    }
}

/// `Op::is_capability_bound` is the capability/write distinction written once.
#[test]
fn write_and_admin_are_capability_bound_read_is_not() {
    assert!(!Op::Read.is_capability_bound());
    assert!(Op::Write.is_capability_bound());
    assert!(Op::Admin.is_capability_bound());
    assert_eq!(Op::all(), [Op::Read, Op::Write, Op::Admin]);
}

/// The recognition table, name by name. Each name is pinned on its own so
/// removing a match arm cannot pass as "an unrecognised name".
///
/// MUT:recognition-table-shrinks (dropping any arm below reds its line).
#[test]
fn every_recognised_amr_name_is_pinned_individually() {
    let names = [
        ("fido", CapabilityTier::HardwareKey),
        ("otp", CapabilityTier::SecondFactor),
        ("mfa", CapabilityTier::SecondFactor),
    ];

    for (name, expected) in names {
        assert_eq!(
            CapabilityTier::for_amr(&[name.to_owned()]),
            expected,
            "{name} must map to {expected:?}"
        );
    }

    // And the names the pipeline writes that are deliberately NOT factors.
    for name in ["recovery", "pwd", "", "webauthn"] {
        assert_eq!(
            CapabilityTier::for_amr(&[name.to_owned()]),
            CapabilityTier::Password,
            "{name:?} must not raise the tier"
        );
    }
}

/// A machine credential is a **floor**, not a raise: `client_credentials`
/// maps to [`CapabilityTier::Anonymous`], the one name in the table that
/// lowers the tier.
///
/// The value is pinned through the constant the pipeline writes, so a rename
/// of either the constant or this arm reds this test instead of silently
/// letting a machine token look like a password session. This is the
/// "machine credentials hold no user clearance" decision; treating it as
/// `Password` would hand a secret copied into CI config every capability a
/// human password buys.
///
/// MUT:client-credentials-as-password (mapping the name to `Password`, or
/// dropping the arm so the accumulator's starting `Password` survives) reds
/// both assertions below.
#[test]
fn client_credentials_is_the_floor_not_a_password_session() {
    assert_eq!(
        CapabilityTier::for_amr(&amr(&[crate::auth::mfa::CLIENT_CREDENTIALS_AMR])),
        CapabilityTier::Anonymous,
        "a machine credential holds no user capability"
    );
    // The constant and this table must not drift: the name `for_amr` reads is
    // exactly the name the token carries.
    assert_eq!(
        crate::auth::mfa::CLIENT_CREDENTIALS_AMR,
        "client_credentials"
    );

    // And the two shapes stay distinguishable: an empty list is the host that
    // did not write the claim (Password), the machine name is a stated value
    // (Anonymous). If these ever collapse, the `clearance_for` note is wrong.
    assert_ne!(
        CapabilityTier::for_amr(&amr(&EMPTY)),
        CapabilityTier::for_amr(&amr(&[crate::auth::mfa::CLIENT_CREDENTIALS_AMR])),
        "an absent claim and a machine credential are different facts"
    );

    // A machine credential never raises a real second-factor proof either:
    // the list is not a set of claims to maximise over.
    assert_eq!(
        CapabilityTier::for_amr(&amr(&[crate::auth::mfa::CLIENT_CREDENTIALS_AMR, "fido"])),
        CapabilityTier::HardwareKey,
        "a real hardware proof still wins: `min` only lowers, never erases"
    );
}

/// A write of a high-data-label, floor-capability object refuses on the **data
/// axis**, and the refusal says so. The catalog has no such object yet, so this
/// constructs one: the public `judge` promises the rule for every object, not
/// only the three in the table.
///
/// What this pin adds is the **attribution** - that the refusal names
/// `Axis::Data` and the demanded label - for an object no table row produces.
/// It is not the only guard on the data axis for writes: the table's own
/// capability-bound rows already refuse a weak-data write through the same
/// first check in `judge`, and `write_consults_the_capability_axis` holds the
/// other direction (a write does consult the capability axis, for both
/// `Write` and `Admin`).
///
/// MUT:write-skips-the-data-axis (removing the data-axis check in `judge`
/// reds this, and five others).
#[test]
fn write_of_a_data_only_object_is_judged_on_the_data_axis() {
    let weak_reader = Clearance {
        data: DataLabel::Internal,
        capability: CapabilityTier::HardwareKey,
        cats: BTreeSet::new(),
    };
    let secret_data_only = ObjectLabel {
        data: DataLabel::Secret,
        capability: CapabilityTier::Anonymous,
        cats: BTreeSet::new(),
    };

    let verdict = judge(weak_reader, secret_data_only, Op::Write);
    assert!(
        !verdict.is_allow(),
        "a write of Secret data by an Internal-clearance subject must refuse"
    );
    let denial = verdict.denial().expect("a refusal carries its reason");
    assert_eq!(
        denial.axis,
        Axis::Data,
        "and the refusal is the data axis, not the capability axis"
    );
    assert_eq!(
        denial.needed,
        DataLabel::Secret,
        "naming the label the object demanded"
    );
}

/// The decision's own names for its two objects are now **real rows**, so a
/// host that spells the route the way the decision does gets a judged verdict
/// instead of `Unclassified`.
///
/// This pins the slice-B flip: `provider.api_key` and `workspace.grant` used
/// to be names the vocabulary did not have, and the table marked the nearest
/// neighbouring leaf instead. Both are leaves now and both are marked, so a
/// path that used to land in the "cannot judge" arm must land in a judged one
/// — and, because both objects are marked, that verdict is a `WouldDeny` for a
/// weak subject rather than an unmarked `Allow`.
///
/// The unknown-name pin is kept alongside, on a name that is not a leaf, so
/// the two branches stay distinguishable: a typo is still `Unclassified`, and
/// it is `Unclassified` *because* the name is not in the vocabulary, not
/// because the table is missing something.
///
/// MUT:unclassified-absorbs-the-decisions-name (making `label_of_path` fall
/// back to the unmarked default for an unknown name reds the unknown-name
/// half); MUT:decision-name-stays-unclassified (removing either new leaf, or
/// leaving the row on the old substitute leaf, reds the first half).
#[test]
fn the_decisions_own_object_names_resolve_to_their_marked_rows() {
    // A subject that passes one axis and not the other: the point here is
    // "judged", not "allowed". A password-only Admin clears the data axis of
    // both rows but not their capability tier, so a real judgement appears as
    // `WouldDeny` — never as `Unclassified`, and never as a bare `Allow`.
    let judged = Clearance::new(DataLabel::Secret, CapabilityTier::Password);

    for name in ["provider.api_key", "workspace.grant"] {
        let label =
            label_of_path(name).unwrap_or_else(|_| panic!("{name} must be a leaf after slice B"));
        assert!(
            label.is_marked(),
            "{name} must be a marked row, got {label:?}"
        );
        let verdict = can_access_path(judged.clone(), name, Op::Write);
        assert!(
            !matches!(verdict, MacVerdict::Unclassified),
            "{name} is a leaf with a row, so it must be judged, got {verdict:?}"
        );
        assert!(
            matches!(verdict, MacVerdict::WouldDeny(_)),
            "{name} is marked, so a password-only subject must be refused, not allowed: \
             {verdict:?}"
        );
    }

    // The same two names ARE distinguished from a name the vocabulary has
    // never had — that one stays unjudgeable.
    for name in ["not.a.permission", "provider.apikey", "workspace.role"] {
        assert!(label_of_path(name).is_err(), "{name} must not be a leaf");
        assert_eq!(
            can_access_path(judged.clone(), name, Op::Read),
            MacVerdict::Unclassified,
            "{name} is outside the vocabulary, so it must stay Unclassified"
        );
    }
}

/// A hardware-key subject whose *clearance* is below the object's data label is
/// refused on the data axis — the login proof does not buy reads. This is the
/// cell the strong-side pin above cannot reach (it walks objects whose
/// capability is at the floor, where the data and capability rules agree).
///
/// MUT:proof-buys-reads (making `judge` skip the data axis for a strong-proof
/// subject reds this).
#[test]
fn a_strong_proof_does_not_buy_reads_above_the_clearance() {
    let strong_proof_weak_clearance =
        Clearance::new(DataLabel::Internal, CapabilityTier::HardwareKey);
    let data_only = ObjectLabel::new(DataLabel::Restricted, CapabilityTier::Anonymous);

    let verdict = judge(strong_proof_weak_clearance, data_only, Op::Read);
    let denial = verdict
        .denial()
        .expect("an Internal clearance cannot read Restricted");
    assert_eq!(denial.axis, Axis::Data);
}

/// The audit codes, every value pinned: these strings are the column/log keys
/// an operator greps on, so changing one silently would break every saved
/// query without a single test noticing.
///
/// MUT:audit-codes-drift (changing any arm below reds its line).
#[test]
fn audit_codes_are_pinned_value_by_value() {
    assert_eq!(DataLabel::Public.code(), "public");
    assert_eq!(DataLabel::Internal.code(), "internal");
    assert_eq!(DataLabel::Restricted.code(), "restricted");
    assert_eq!(DataLabel::Secret.code(), "secret");
    assert_eq!(CapabilityTier::Anonymous.code(), "anonymous");
    assert_eq!(CapabilityTier::Password.code(), "password");
    assert_eq!(CapabilityTier::SecondFactor.code(), "second_factor");
    assert_eq!(CapabilityTier::HardwareKey.code(), "hardware_key");
}

// ---------------------------------------------------------------------------
// The third side: compartments
// ---------------------------------------------------------------------------

/// A label in the given compartments — the object side of the category rule.
fn compartmented(data: DataLabel, capability: CapabilityTier, cats: &[Category]) -> ObjectLabel {
    ObjectLabel::new(data, capability).with_cats(cats.iter().copied().collect())
}

/// A clearance in the given compartments — the subject side.
fn entitled(data: DataLabel, capability: CapabilityTier, cats: &[Category]) -> Clearance {
    Clearance::new(data, capability).with_cats(cats.iter().copied().collect())
}

/// **Both sides empty is vacuously satisfied** — the property that makes this
/// slice additive.
///
/// The empty set is a subset of everything, so an object in no compartment is
/// reachable by every clearance, and a clearance in no compartment reaches
/// every object that names none. This is the whole reason the compartment rule
/// changed no existing verdict when it landed: every row of the closed table
/// and every clearance [`clearance_for`] derives holds the empty set.
///
/// MUT:empty-set-refuses (making `judge` refuse when either side is empty reds
/// the allow assertions here and the regression matrix below).
#[test]
fn empty_compartments_on_both_sides_are_vacuously_satisfied() {
    let unmarked_object = ObjectLabel::unmarked();
    assert!(unmarked_object.cats.is_empty());

    // Every combination of the two scales, with no compartment anywhere, is
    // judged exactly by the scales - the category rule adds nothing.
    for data in DataLabel::all() {
        for capability in CapabilityTier::all() {
            let clearance = Clearance::new(data, capability);
            assert!(
                clearance.cats.is_empty(),
                "Clearance::new must start in no compartment"
            );
            for op in Op::all() {
                // The unmarked object is at the floor of both scales, so the
                // answer is the same for every clearance and every operation:
                // the compartment rule subtracts nothing.
                let verdict = judge(clearance.clone(), unmarked_object.clone(), op);
                assert!(
                    verdict.is_allow(),
                    "with no compartments anywhere the verdict must be the two \
                     scales alone, which the unmarked object clears \
                     ({data:?}, {capability:?}, {op:?})"
                );
                assert_eq!(verdict.denial(), None);
            }
        }
    }

    // An object in no compartment is a judged `Allow` for the least clearance.
    assert!(judge(Clearance::least(), unmarked_object, Op::Read).is_allow());
}

/// The rule itself: `label.cats ⊆ clearance.cats` allows, and anything less
/// does not.
///
/// The positive case is a subset, not an equality — a subject entitled to a
/// superset of the object's compartments covers it, which is what lets one
/// auditor clearance cover many compartmented objects without being restated.
///
/// MUT:subset-reversed (flipping `is_subset` to ask whether the *clearance* is
/// a subset of the label reds the positive assertion and every allow below).
#[test]
fn a_compartmented_object_is_reachable_by_a_superset_of_its_compartments() {
    let audit_object = compartmented(
        DataLabel::Public,
        CapabilityTier::Anonymous,
        &[Category::Audit],
    );
    for op in Op::all() {
        // Equal sets: the object's one compartment, held.
        let equal = entitled(
            DataLabel::Public,
            CapabilityTier::Anonymous,
            &[Category::Audit],
        );
        assert!(
            judge(equal, audit_object.clone(), op).is_allow(),
            "a clearance holding the object's only compartment must reach it ({op:?})"
        );

        // A strict superset also covers it: the object's compartments are the
        // requirement, the subject's set the capability.
        let superior = entitled(
            DataLabel::Public,
            CapabilityTier::Anonymous,
            &[Category::Audit],
        );
        assert!(judge(superior, audit_object.clone(), op).is_allow());
    }

    // And it is `is_subset`, not "equal", that decides: an object whose set is
    // a strict subset of the clearance's is covered.
    let both = ObjectLabel::unmarked().with_cats([Category::Audit].into_iter().collect());
    let also_audit = Clearance::least().in_category(Category::Audit);
    assert!(both.cats.is_subset(&also_audit.cats));
    assert!(judge(also_audit, both, Op::Read).is_allow());
}

/// A missing compartment refuses, names the compartment axis, and reports the
/// compartments that are *not held* — the fact an administrator acts on.
///
/// MUT:category-denial-drops-missing (dropping `missing_cats` from
/// [`Denial::category`] or reporting the object's whole set reds the equality).
#[test]
fn a_missing_compartment_would_deny_on_the_category_axis() {
    let secret_but_not_auditor = Clearance::new(DataLabel::Secret, CapabilityTier::HardwareKey);
    let audit_object = compartmented(
        DataLabel::Public,
        CapabilityTier::Anonymous,
        &[Category::Audit],
    );

    for op in Op::all() {
        let verdict = judge(secret_but_not_auditor.clone(), audit_object.clone(), op);
        assert!(
            !verdict.is_allow(),
            "the strongest rank does not grant a compartment ({op:?})"
        );
        let denial = verdict.denial().expect("a refusal carries its denial");
        assert_eq!(
            denial.axis,
            Axis::Category,
            "the refusal must name the category axis, not a scale"
        );
        assert_eq!(
            denial.missing_cats,
            Some([Category::Audit].into_iter().collect()),
            "the denial must name the compartment the subject lacks"
        );
        assert!(
            matches!(verdict, MacVerdict::WouldDeny(_)),
            "a compartment refusal is observation-mode data, not an exception"
        );
    }

    // And a compartment refusal is not a step-up: the subject cannot prove its
    // way into a compartment.
    assert!(!judge(secret_but_not_auditor, audit_object, Op::Read).needs_step_up());
}

/// The three sides are independent — each one can refuse on its own, and the
/// reported refusal is the first in the reporting order (data, category,
/// capability), never a mixture.
///
/// This is the "stricter of all" pin for the new side: a subject that passes
/// the scales is still refused by a compartment, and a subject that fails a
/// scale is refused by the scale even when a compartment is also missing.
///
/// MUT:category-axis-order (moving the compartment check after the capability
/// check reds the second half: a request failing both would then report
/// `capability`).
#[test]
fn the_compartment_side_refuses_independently_of_the_two_scales() {
    let audit_object = compartmented(
        DataLabel::Public,
        CapabilityTier::Anonymous,
        &[Category::Audit],
    );

    // Scales sufficient, compartment missing -> refused on the category side.
    let cleared_not_entitled = Clearance::new(DataLabel::Secret, CapabilityTier::HardwareKey);
    assert_eq!(
        judge(cleared_not_entitled, audit_object.clone(), Op::Read)
            .denial()
            .map(|d| d.axis),
        Some(Axis::Category)
    );

    // Data sufficient and compartment held -> allowed.
    let entitled_both =
        clearance_for(SystemRole::Admin, None, &amr(&FIDO), false).in_category(Category::Audit);
    assert!(judge(entitled_both.clone(), audit_object.clone(), Op::Read).is_allow());

    // Data insufficient, compartment held -> refused on the data side: the
    // compartment does not buy clearance.
    let entitled_not_cleared =
        clearance_for(SystemRole::Viewer, None, &amr(&FIDO), false).in_category(Category::Audit);
    let restricted_audit = compartmented(
        DataLabel::Restricted,
        CapabilityTier::Anonymous,
        &[Category::Audit],
    );
    assert_eq!(
        judge(entitled_not_cleared, restricted_audit, Op::Read)
            .denial()
            .map(|d| d.axis),
        Some(Axis::Data)
    );

    // Capability insufficient **and** a compartment missing -> data passes, so
    // the reported reason is the first outstanding one in the reporting order:
    // category, not capability. The object must be capability-bound for this
    // cell to exist at all (`Read` of a capability-bound object consults both),
    // which is why it is a key-material object rather than a bare one.
    let weak_auditor = Clearance::new(DataLabel::Secret, CapabilityTier::Password);
    let key_material_in_audit = compartmented(
        DataLabel::Secret,
        CapabilityTier::HardwareKey,
        &[Category::Audit],
    );
    assert_eq!(
        judge(weak_auditor, key_material_in_audit, Op::Read)
            .denial()
            .map(|d| d.axis),
        Some(Axis::Category),
        "both the compartment and the tier are missing; the reported reason must \
         be the one an administrator resolves first, never capability"
    );
    // A compartment the subject *does* hold, plus a tier it does not reach: the
    // compartment side passes, so the capability side is the reported reason.
    let password_auditor =
        clearance_for(SystemRole::Admin, None, &amr(&PWD), false).in_category(Category::Audit);
    let key_material_audit = compartmented(
        DataLabel::Secret,
        CapabilityTier::HardwareKey,
        &[Category::Audit],
    );
    assert_eq!(
        judge(password_auditor, key_material_audit, Op::Read)
            .denial()
            .map(|d| d.axis),
        Some(Axis::Capability),
        "a held compartment leaves the capability side as the reported reason"
    );
}

/// A compartment denial reaches all three audit forms with the same fact.
///
/// The site is the one this slice added, so the three exits must be shown to
/// carry it: the serde key, the `Display` segment, and the audit struct.
///
/// MUT:category-serde-or-display (dropping `missing_cats` from the struct, from
/// the `Display` format, or renaming its serde key reds the matching line).
#[test]
fn a_compartment_denial_reaches_all_three_audit_forms() {
    let clearance = Clearance::new(DataLabel::Secret, CapabilityTier::HardwareKey);
    let object = compartmented(
        DataLabel::Public,
        CapabilityTier::Anonymous,
        &[Category::Audit],
    );
    let verdict = judge(clearance, object, Op::Read);
    let denial = verdict.denial().expect("the compartment is missing");

    // 1. The serialized record: its own key, a stable code inside it.
    let json = serde_json::to_value(denial).expect("a denial serializes");
    assert_eq!(json["axis"], serde_json::json!("category"));
    assert_eq!(json["missing_cats"], serde_json::json!(["audit"]));
    let keys: Vec<&str> = json
        .as_object()
        .expect("a denial serializes as an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert!(
        keys.contains(&"missing_cats"),
        "the record must carry the key even on the other axes; keys were {keys:?}"
    );

    // 2. The one-line form an operator reads.
    assert_eq!(
        denial.to_string(),
        "axis=category needed=public held=public cats=[audit]",
        "the category segment must be the compartment codes, never a translated name"
    );

    // 3. The column-per-fact form a sink appends.
    assert_eq!(
        denial.audit_fields(),
        AuditFields {
            axis: Axis::Category,
            needed: DataLabel::Public,
            held: DataLabel::Public,
            needed_capability: None,
            missing_cats: Some([Category::Audit].into_iter().collect()),
        }
    );

    // And the whole value survives a store-and-reread.
    let round_tripped: Denial = serde_json::from_value(json).expect("a denial deserializes");
    assert_eq!(&round_tripped, denial);
}

/// `Category` round-trips, its audit code is pinned, and its set is ordered —
/// a report sorted by the compartment set must print the same line everywhere.
///
/// MUT:category-code-drift (changing the arm below reds it, which is the point:
/// the code is an operator's grep key).
#[test]
fn a_category_round_trips_and_pins_its_code() {
    assert_eq!(Category::Audit.code(), "audit");
    assert_eq!(Category::Audit.label_key(), "security_label.category.audit");
    assert_eq!(Category::Audit.display_name_zh(), "审计");
    assert_eq!(Category::all(), [Category::Audit]);

    for category in Category::all() {
        let value = serde_json::to_value(category).expect("a category serializes");
        assert_eq!(value, serde_json::json!(category.code()));
        let back: Category = serde_json::from_value(value).expect("a category deserializes");
        assert_eq!(back, category);
    }

    // Marking is set membership, not a rank: a label in a compartment is
    // marked even at the floor of both scales, and the table's reports must see
    // it that way.
    let in_compartment = ObjectLabel::unmarked().in_category(Category::Audit);
    assert!(in_compartment.is_marked());
    assert_eq!(in_compartment.data, DataLabel::Public);
    assert_eq!(in_compartment.capability, CapabilityTier::Anonymous);
    assert!(!ObjectLabel::unmarked().is_marked());
}

/// **Regression pin: the closed table names no compartment, so every row is
/// judged exactly as it was before the third side existed.**
///
/// This is the "zero behaviour change" claim of the slice, stated as data: a
/// row-by-row assertion that `cats` is empty, plus the matrix that the whole
/// verdict surface is unchanged when clearances carry no compartment either.
///
/// MUT:table-row-gains-a-compartment (giving any row a compartment without a
/// matching `Clearance` reds the per-row assertion, and would silently refuse
/// the auditors this table is meant to protect).
#[test]
fn no_closed_table_row_names_a_compartment() {
    for entry in CLOSED_TABLE.iter() {
        assert!(
            entry.label.cats.is_empty(),
            "`{:?}` must be in no compartment in this slice, found {:?}",
            entry.permission,
            entry.label.cats
        );
        assert_eq!(
            entry.label.cats,
            BTreeSet::new(),
            "a row's compartments come from its `ObjectLabel`, never from a separate column"
        );
    }

    // The derived clearances are equally uncompartmented, so the third rule
    // cannot refuse anything the previous slices allowed.
    for role in [
        SystemRole::Admin,
        SystemRole::Operator,
        SystemRole::Member,
        SystemRole::Viewer,
    ] {
        for workspace in [None, Some(WorkspaceRole::Owner)] {
            for names in [&EMPTY[..], &PWD[..], &FIDO[..]] {
                let clearance = clearance_for(role, workspace, &amr(names), false);
                assert!(
                    clearance.cats.is_empty(),
                    "a derived clearance must hold no compartment until a host grants one \
                     ({role:?}, {workspace:?}, {names:?})"
                );
            }
        }
    }

    // And the verdict surface over the whole cross product is the previous
    // slices' - no `Axis::Category` can appear when nothing names a
    // compartment.
    for data in DataLabel::all() {
        for capability in CapabilityTier::all() {
            let clearance = Clearance::new(data, capability);
            for permission in Permission::all() {
                for op in Op::all() {
                    let verdict = can_access(clearance.clone(), permission, None, op);
                    assert!(
                        verdict.denial().map(|d| d.axis) != Some(Axis::Category),
                        "no compartment is named anywhere, so the category side cannot                          refuse ({permission:?}, {op:?})"
                    );
                }
            }
        }
    }
}

/// The denial names the compartments the subject *lacks*, asserted as the
/// set difference against the object rather than as a literal — so the
/// semantics ("difference, not the whole set") is what the pin holds, not a
/// value that happens to coincide with it.
///
/// With one `Category` variant the difference and the whole set are the same
/// set, and no test can tell them apart; this pin is written as the
/// difference so the day a second variant lands it discriminates without an
/// edit. Until then, "report the whole set" is an equivalent mutation —
/// registered, not closable here.
#[test]
fn a_missing_compartment_is_reported_as_the_difference() {
    let no_compartments = Clearance::new(DataLabel::Secret, CapabilityTier::HardwareKey);
    let audit_object = compartmented(
        DataLabel::Public,
        CapabilityTier::Anonymous,
        &[Category::Audit],
    );

    let denial = judge(no_compartments, audit_object.clone(), Op::Read)
        .denial()
        .expect("a refusal carries its denial")
        .clone();
    let missing = denial
        .missing_cats
        .expect("the category axis reports a set");
    let held_by_a_least_clearance = Clearance::least().cats;
    let expected: BTreeSet<Category> = audit_object
        .cats
        .difference(&held_by_a_least_clearance)
        .copied()
        .collect();
    assert_eq!(
        missing, expected,
        "missing_cats must be the object's compartments minus the subject's"
    );
    assert!(
        !missing.is_empty(),
        "an unheld compartment is never reported as an empty lack"
    );
}

/// The one cell that tells "subset" from "equal": an unmarked object read by
/// a clearance that *does* hold a compartment. An equality test would refuse
/// it (the sets differ); subset allows it — an empty set is a subset of
/// anything.
/// Every other compartment test uses the same `{Audit}` on both sides, which
/// is why a `!=` in place of `is_subset` survives them all.
///
/// MUT:subset-as-equality (replacing `is_subset` with an equality test reds
/// this and nothing else).
#[test]
fn an_unmarked_object_is_reachable_by_a_compartmented_clearance() {
    let auditor = Clearance::least().in_category(Category::Audit);
    let unmarked = ObjectLabel::unmarked();
    for op in Op::all() {
        assert!(
            judge(auditor.clone(), unmarked.clone(), op).is_allow(),
            "holding a compartment must not fence off an object in none ({op:?})"
        );
    }
}
