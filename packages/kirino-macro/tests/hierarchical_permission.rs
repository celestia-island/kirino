use serde::{Deserialize, Serialize};

use kirino_macro::hierarchical_permission;

#[test]
fn expands_and_roundtrips_wire_names_and_serde() {
    hierarchical_permission!(
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(tag = "domain", content = "action")]
        pub enum TestPerm {
            Agent(Read, Write, Execute),
            Provider(List, ApiKey, OAuth2Token),
            System(View, Manage),
        }
    );

    assert_eq!(TestPerm::all_domains(), vec!["agent", "provider", "system"]);
    assert_eq!(TestPerm::all().len(), 8);

    let api_key = TestPerm::from_path("provider.api_key").expect("from_path");
    assert_eq!(api_key.name(), "provider.api_key");
    assert_eq!(api_key.domain(), "provider");
    assert_eq!(api_key.path_segments(), &["provider", "api_key"]);
    assert_eq!(
        api_key.ancestry_names(),
        vec!["provider", "provider.api_key"]
    );
    assert!(api_key.matches_pattern("provider"));
    assert!(api_key.matches_pattern("provider.api_key"));
    assert!(!api_key.matches_pattern("system"));
    assert!(!api_key.matches_pattern("provider.list"));
    assert!(api_key.is_leaf());
    assert!(!api_key.is_branch());

    // MUT:macro-explicit-serde-rename-matches-camel-to-snake — digits/acronyms never drift between camel_to_snake and serde serialization.
    let oauth2 = TestPerm::from_path("provider.o_auth2_token").expect("oauth2 path");
    assert_eq!(oauth2.name(), "provider.o_auth2_token");
    let encoded = serde_json::to_string(&oauth2).expect("serialize");
    assert_eq!(encoded, r#"{"domain":"provider","action":"o_auth2_token"}"#);
    let decoded: TestPerm = serde_json::from_str(&encoded).expect("deserialize");
    assert_eq!(decoded, oauth2);

    let sys_read = TestPerm::from_path("agent.read").expect("agent.read");
    let prov_list = TestPerm::from_path("provider.list").expect("provider.list");
    assert_eq!(sys_read.name(), "agent.read");
    assert_eq!(prov_list.name(), "provider.list");

    assert_eq!(TestPerm::expand_domain("system").len(), 2);
    assert!(TestPerm::expand_domain("unknown").is_empty());
    assert_eq!(TestPerm::from_path("system.unknown"), None);
}

#[test]
fn snake_case_enum_name_derives_inner_module_name() {
    hierarchical_permission!(
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        enum MyCustomPerms {
            Domain(List),
        }
    );

    let p = MyCustomPerms::from_path("domain.list").expect("path");
    assert_eq!(p.name(), "domain.list");
}
