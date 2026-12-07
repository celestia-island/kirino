use serde::{Deserialize, Serialize};

use kirino_macro::hierarchical_permission;

use crate::rbac::traits::Permission as PermissionTrait;

hierarchical_permission!(
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum Permission {
        Agent(Read, Write, Execute),
        Config(Read, Write),
        Knowledge(Read, Write),
        Container(Read, Write),
        System(Read, Write),
        Deploy(Read, Execute),
        Provider(List, Create, Update, Delete, Use, ApiKey),
        Mcp(List, Create, Update, Delete, Use),
        Channel(List, Create, Update, Delete, Use),
        Yolo(Use),
        Workspace(List, Create, Manage, Grant),
        Device(List, Connect),
        Rbac(Manage),
        Oauth(Read, Write),
        Plugin(Read, Install, Publish, Manage),
    }
);

impl Permission {
    /// The plugin-fabric permission points, as path strings — the catalog
    /// and grant model key off these (Celestia Plugin Fabric A2).
    ///
    /// `plugin.read` gates catalog browsing (hosts may additionally default
    /// it to all members), `plugin.install` gates the install RPC — the
    /// self/workspace/instance *scope* lives in the grant record, not in
    /// this point — `plugin.publish` gates submitting plugins to the
    /// distribution channel, and `plugin.manage` covers trust-root
    /// administration (publisher allowlists, key rotation).
    ///
    /// Audit kirino-R2-1: `plugin.manage` is a trust-root operation,
    /// and the scoped resolver's AdminBypass fires before any deny
    /// set — every system admin implicitly holds it. Hosts that
    /// delegate "admin" to tenant or workbench operators should add
    /// an explicit grant check on the `plugin.manage` RPC surface
    /// (not rely on AdminBypass) or move trust-root operations into
    /// their own domain.
    pub const PLUGIN_PATHS: [&'static str; 4] = [
        "plugin.read",
        "plugin.install",
        "plugin.publish",
        "plugin.manage",
    ];

    /// The permission points the security-label table names by path — the
    /// three "important objects" GB/T 22239-2019 8.1.4.2 g asks the platform
    /// to mark.
    ///
    /// Two of the three got a leaf of their own in slice B, and the doc on
    /// each says why it sits where it does in its domain:
    ///
    /// - `workspace.grant` — **giving a member of a business group a role**.
    ///   It reads *after* `workspace.manage`: managing a group (adding and
    ///   removing members) is the coarser authority, and granting a role is the
    ///   sharper write that is only meaningful once membership can be managed
    ///   at all. The domain reads
    ///   `list → create → manage → grant` — read, write, administer, then the
    ///   narrowest and most dangerous step last, which is the order the rest of
    ///   this vocabulary already follows.
    /// - `provider.api_key` — **writing a model provider's key fields**. It
    ///   reads *after* `provider.use` because it narrows `provider.update`
    ///   rather than extending the `CRUD → use` axis: the existing points all
    ///   answer "may this subject touch the provider record", and
    ///   `provider.update` already covers that record broadly. The key is the
    ///   one field on it whose write is a credential operation with a higher
    ///   bar than the record write, so it is the *specialisation*, and a
    ///   specialisation is stated after the general point it refines — putting
    ///   it before `use` would wedge a narrower write between the CRUD block
    ///   and the capability point and make the axis read inconsistently.
    ///
    /// This list is the vocabulary side of the table; the labels stay only in
    /// `rbac::security_label::catalog`. It exists so a host can name a marked
    /// route from a compiled constant instead of re-typing the string.
    pub const SECURITY_LABEL_PATHS: [&'static str; 3] =
        ["rbac.manage", "workspace.grant", "provider.api_key"];
}

impl std::fmt::Display for Permission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl PermissionTrait for Permission {
    fn name(&self) -> &str {
        Permission::name(self)
    }
    fn domain(&self) -> &'static str {
        Permission::domain(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_permission_points_resolve_as_paths() {
        for path in Permission::PLUGIN_PATHS {
            let parsed =
                Permission::from_path(path).unwrap_or_else(|| panic!("{path} must resolve"));
            assert_eq!(parsed.domain(), "plugin");
            assert_eq!(parsed.name(), path);
        }
    }

    #[test]
    fn plugin_domain_expands_to_exactly_the_four_points() {
        let mut expanded: Vec<&str> = Permission::expand_domain("plugin")
            .iter()
            .map(|p| p.name())
            .collect();
        expanded.sort_unstable();
        let mut expected = Permission::PLUGIN_PATHS;
        expected.sort_unstable();
        assert_eq!(expanded, expected);
        // The other management domains stay untouched by the addition.
        assert!(Permission::expand_domain("rbac").len() == 1);
    }

    #[test]
    fn plugin_points_are_part_of_all() {
        let names: Vec<&str> = Permission::all().iter().map(|p| p.name()).collect();
        for path in Permission::PLUGIN_PATHS {
            assert!(names.contains(&path), "all() must include {path}");
        }
    }

    #[test]
    fn unknown_plugin_sub_actions_are_rejected() {
        // The vocabulary is closed: only the four declared sub-actions
        // exist under the plugin domain.
        for bad in ["plugin.list", "plugin.delete", "plugin.execute"] {
            assert!(
                Permission::from_path(bad).is_none(),
                "{bad} must not resolve"
            );
        }
    }

    /// The two leaves slice B added resolve under exactly the names the
    /// security-label decision uses for its objects.
    ///
    /// `provider.api_key` is the one leaf whose path has a word boundary inside
    /// an `action` name, so this also pins that the macro derives the path
    /// segment by splitting `PascalCase` rather than flattening it — the
    /// flattening form would be `provider.apikey`, which a host that followed
    /// the decision would never spell.
    #[test]
    fn security_label_paths_resolve_to_the_decisions_own_names() {
        for path in Permission::SECURITY_LABEL_PATHS {
            let parsed = Permission::from_path(path)
                .unwrap_or_else(|| panic!("{path} must resolve to a leaf"));
            assert_eq!(parsed.name(), path, "{path} must round-trip");
        }
        assert_eq!(
            Permission::from_path("provider.api_key").map(|p| p.name()),
            Some("provider.api_key"),
            "a multi-word action must keep its underscore"
        );
        // The flattened spelling is NOT the path: minting both would give the
        // same object two names, and only one of them can be in the table.
        assert!(
            Permission::from_path("provider.apikey").is_none(),
            "the flattened spelling must not resolve"
        );
    }

    /// The two new leaves sit at the end of their domains, in the order
    /// `SECURITY_LABEL_PATHS`' doc argues for, and `expand_domain` agrees.
    #[test]
    fn new_leaves_are_appended_to_their_domains() {
        let workspace: Vec<&str> = Permission::expand_domain("workspace")
            .iter()
            .map(Permission::name)
            .collect();
        assert_eq!(
            workspace,
            [
                "workspace.list",
                "workspace.create",
                "workspace.manage",
                "workspace.grant"
            ],
            "grant is the sharpest step, so it is last"
        );

        let provider: Vec<&str> = Permission::expand_domain("provider")
            .iter()
            .map(Permission::name)
            .collect();
        assert_eq!(
            provider,
            [
                "provider.list",
                "provider.create",
                "provider.update",
                "provider.delete",
                "provider.use",
                "provider.api_key"
            ],
            "api_key narrows update, so it is stated after the axis it refines"
        );
    }

    /// Every other domain kept its size: an added leaf must not shift a
    /// neighbour.
    #[test]
    fn adding_the_two_leaves_left_other_domains_alone() {
        for domain in Permission::all_domains() {
            let expected = match domain {
                "workspace" => 4,
                "provider" => 6,
                "rbac" => 1,
                "yolo" => 1,
                "device" => 2,
                "plugin" => 4,
                "agent" => 3,
                "deploy" => 2,
                "mcp" | "channel" => 5,
                // config, knowledge, container, system, oauth
                _ => {
                    assert!(
                        ["config", "knowledge", "container", "system", "oauth"].contains(&domain),
                        "unexpected domain {domain} — update this pin deliberately"
                    );
                    2
                }
            };
            assert_eq!(
                Permission::expand_domain(domain).len(),
                expected,
                "{domain}"
            );
        }
    }
}
