use std::collections::HashSet;

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::{
    braced, parenthesized,
    parse::{Parse, ParseStream},
    parse_macro_input,
    punctuated::Punctuated,
    Ident, Token, Visibility,
};

struct HierarchicalPermission {
    attrs: Vec<syn::Attribute>,
    vis: Visibility,
    enum_name: Ident,
    domains: Vec<DomainEntry>,
}

struct DomainEntry {
    name: Ident,
    actions: Vec<Ident>,
}

impl Parse for HierarchicalPermission {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let attrs = syn::Attribute::parse_outer(input)?;
        let vis: Visibility = input.parse()?;

        input.parse::<Token![enum]>()?;
        let enum_name: Ident = input.parse()?;

        let content;
        braced!(content in input);

        let mut domains = Vec::new();
        while !content.is_empty() {
            let domain_name: Ident = content.parse()?;

            let parens;
            parenthesized!(parens in content);

            let actions: Punctuated<Ident, Token![,]> =
                parens.parse_terminated(Ident::parse, Token![,])?;

            if actions.is_empty() {
                return Err(syn::Error::new(
                    domain_name.span(),
                    format!("permission domain `{domain_name}` must declare at least one action"),
                ));
            }

            domains.push(DomainEntry {
                name: domain_name,
                actions: actions.into_iter().collect(),
            });

            if content.is_empty() {
                break;
            }
            if content.peek(Token![,]) {
                content.parse::<Token![,]>()?;
            } else {
                return Err(content.error("expected `,` or end of permission domain list"));
            }
        }

        if domains.is_empty() {
            return Err(syn::Error::new(
                enum_name.span(),
                format!("permission enum `{enum_name}` must declare at least one domain"),
            ));
        }

        Ok(HierarchicalPermission {
            attrs,
            vis,
            enum_name,
            domains,
        })
    }
}

/// `PascalCase` → `snake_case`: an underscore goes before every uppercase
/// letter that is not the first character.
///
/// Used for both domain and action names, so a multi-word leaf reads the same
/// on both sides of the dot: `Provider(ApiKey)` is `provider.api_key`, not
/// `provider.apikey`. Flattening an action with a bare `to_lowercase()` would
/// make the path segments and the word `PascalCase` break in a way a host
/// cannot predict — a permission path is a wire contract (grant rows and
/// `from_path` literals spell it), so it must be derived, not memorised.
fn camel_to_snake(name: &Ident) -> String {
    ident_to_snake(&name.to_string())
}

fn ident_to_snake(s: &str) -> String {
    let mut result = String::with_capacity(s.len() + 4);
    for (i, ch) in s.char_indices() {
        if ch.is_uppercase() {
            if i > 0 {
                result.push('_');
            }
            result.push(ch.to_ascii_lowercase());
        } else {
            result.push(ch);
        }
    }
    result
}

struct LeafData {
    domain_ident: Ident,
    action_ident: Ident,
    domain_snake: String,
    action_snake: String,
    leaf_name: String,
}

fn expand_permission(parsed: HierarchicalPermission) -> syn::Result<TokenStream2> {
    let HierarchicalPermission {
        attrs,
        vis,
        enum_name,
        domains,
    } = parsed;

    let mut seen_domains = HashSet::new();
    let mut seen_domain_snakes = HashSet::new();
    let mut seen_leaves = HashSet::new();

    for domain in &domains {
        let domain_snake = camel_to_snake(&domain.name);
        if !seen_domains.insert(domain.name.to_string())
            || !seen_domain_snakes.insert(domain_snake.clone())
        {
            return Err(syn::Error::new(
                domain.name.span(),
                format!(
                    "duplicate permission domain `{}` (wire segment `{domain_snake}`)",
                    domain.name
                ),
            ));
        }

        let mut seen_domain_actions = HashSet::new();
        let mut seen_domain_action_snakes = HashSet::new();
        for action in &domain.actions {
            let action_snake = camel_to_snake(action);
            if !seen_domain_actions.insert(action.to_string())
                || !seen_domain_action_snakes.insert(action_snake.clone())
            {
                return Err(syn::Error::new(
                    action.span(),
                    format!(
                        "duplicate action variant `{action}` in domain `{}` \
                         (wire segment `{action_snake}`)",
                        domain.name
                    ),
                ));
            }
            let leaf_name = format!("{domain_snake}.{action_snake}");
            if !seen_leaves.insert(leaf_name.clone()) {
                return Err(syn::Error::new(
                    action.span(),
                    format!("duplicate permission wire path `{leaf_name}`"),
                ));
            }
        }
    }

    let inner_mod_name = format_ident!("__{}_inner", ident_to_snake(&enum_name.to_string()));
    let inner_attrs = filter_derive_attrs(&attrs);

    let mut inner_enums = Vec::with_capacity(domains.len());
    let mut outer_variants = Vec::with_capacity(domains.len());
    let mut domain_arms = Vec::with_capacity(domains.len());
    let mut all_domain_strs = Vec::with_capacity(domains.len());
    let mut all_leaves = Vec::new();
    let mut leaves = Vec::new();

    for domain in &domains {
        let domain_ident = &domain.name;
        let domain_snake_str = camel_to_snake(domain_ident);

        let action_variants: Vec<TokenStream2> = domain
            .actions
            .iter()
            .map(|action| {
                let action_snake_str = camel_to_snake(action);
                // Emit explicit serde rename matching `camel_to_snake` so wire
                // serialization and `Permission::name()`/`from_path()` never
                // drift on digits or mixed-case identifiers (e.g. `OAuth2`).
                quote! {
                    #[serde(rename = #action_snake_str)]
                    #action
                }
            })
            .collect();
        inner_enums.push(quote! {
            #(#inner_attrs)*
            pub enum #domain_ident {
                #(#action_variants),*
            }
        });

        outer_variants.push(quote! {
            #[serde(rename = #domain_snake_str)]
            #domain_ident(#inner_mod_name::#domain_ident)
        });

        domain_arms.push(quote! {
            Self::#domain_ident(_) => #domain_snake_str,
        });

        all_domain_strs.push(domain_snake_str.clone());

        for action in &domain.actions {
            let action_snake_str = camel_to_snake(action);
            let leaf_name = format!("{domain_snake_str}.{action_snake_str}");

            all_leaves.push(quote! {
                Self::#domain_ident(#inner_mod_name::#domain_ident::#action)
            });

            leaves.push(LeafData {
                domain_ident: domain_ident.clone(),
                action_ident: action.clone(),
                domain_snake: domain_snake_str.clone(),
                action_snake: action_snake_str,
                leaf_name,
            });
        }
    }

    let name_arms: Vec<TokenStream2> = leaves
        .iter()
        .map(|leaf| {
            let LeafData {
                domain_ident,
                action_ident,
                leaf_name,
                ..
            } = leaf;
            quote! {
                Self::#domain_ident(#inner_mod_name::#domain_ident::#action_ident) => #leaf_name,
            }
        })
        .collect();

    let path_segments_arms: Vec<TokenStream2> = leaves
        .iter()
        .map(|leaf| {
            let LeafData {
                domain_ident,
                action_ident,
                domain_snake,
                action_snake,
                ..
            } = leaf;
            quote! {
                Self::#domain_ident(#inner_mod_name::#domain_ident::#action_ident) => &[#domain_snake, #action_snake],
            }
        })
        .collect();

    let from_path_arms: Vec<TokenStream2> = leaves
        .iter()
        .map(|leaf| {
            let LeafData {
                domain_ident,
                action_ident,
                leaf_name,
                ..
            } = leaf;
            quote! {
                #leaf_name => Some(Self::#domain_ident(#inner_mod_name::#domain_ident::#action_ident)),
            }
        })
        .collect();

    let expand_domain_arms: Vec<TokenStream2> = domains
        .iter()
        .map(|domain| {
            let domain_ident = &domain.name;
            let domain_snake_str = camel_to_snake(domain_ident);
            let action_tokens: Vec<TokenStream2> = domain
                .actions
                .iter()
                .map(|action| {
                    quote! { Self::#domain_ident(#inner_mod_name::#domain_ident::#action) }
                })
                .collect();
            quote! {
                #domain_snake_str => vec![#(#action_tokens),*],
            }
        })
        .collect();

    let outer_attrs = attrs;

    let expanded = quote! {
        #[allow(non_snake_case)]
        mod #inner_mod_name {
            use serde::{Deserialize, Serialize};

            #(#inner_enums)*
        }

        #(#outer_attrs)*
        #vis enum #enum_name {
            #(#outer_variants),*
        }

        impl #enum_name {
            pub fn name(&self) -> &'static str {
                match self {
                    #(#name_arms)*
                }
            }

            pub fn domain(&self) -> &'static str {
                match self {
                    #(#domain_arms)*
                }
            }

            pub fn path_segments(&self) -> &'static [&'static str] {
                match self {
                    #(#path_segments_arms)*
                }
            }

            pub fn ancestry_names(&self) -> Vec<&'static str> {
                vec![self.domain(), self.name()]
            }

            /// Audit kirino-R2-2: a BARE DOMAIN pattern (`"plugin"`)
            /// matches every point in that domain — including
            /// trust-root points like `plugin.manage`. Grant records
            /// should key off leaf paths (`plugin.read`, …), never
            /// bare domains, unless the grant truly intends to
            /// include trust-root administration.
            pub fn matches_pattern(&self, pattern: &str) -> bool {
                pattern == self.domain() || pattern == self.name()
            }

            pub fn is_leaf(&self) -> bool {
                true
            }

            pub fn is_branch(&self) -> bool {
                false
            }

            pub fn all() -> Vec<Self> {
                vec![
                    #(#all_leaves),*
                ]
            }

            pub fn all_domains() -> Vec<&'static str> {
                vec![
                    #(#all_domain_strs),*
                ]
            }

            pub fn from_path(path: &str) -> Option<Self> {
                match path {
                    #(#from_path_arms)*
                    _ => None,
                }
            }

            pub fn expand_domain(domain_str: &str) -> Vec<Self> {
                match domain_str {
                    #(#expand_domain_arms)*
                    _ => Vec::new(),
                }
            }
        }
    };

    Ok(expanded)
}

#[proc_macro]
pub fn hierarchical_permission(input: TokenStream) -> TokenStream {
    let parsed = parse_macro_input!(input as HierarchicalPermission);
    match expand_permission(parsed) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

/// Forward `#[derive(...)]` attributes to the generated inner action enums so
/// they inherit standard derives without copying outer enum `#[serde(...)]`
/// container attributes (such as `#[serde(tag = ..., content = ...)]`), which
/// apply only to the outer domain-tagged enum and would corrupt inner variant
/// serialization.
fn filter_derive_attrs(attrs: &[syn::Attribute]) -> Vec<syn::Attribute> {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("derive"))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_and_expand(ts: TokenStream2) -> syn::Result<TokenStream2> {
        let parsed: HierarchicalPermission = syn::parse2(ts)?;
        expand_permission(parsed)
    }

    /// MUT:macro-trailing-comma-accepted — a trailing comma after the last
    /// domain must parse cleanly instead of failing on an empty Ident.
    #[test]
    fn trailing_comma_after_last_domain_is_accepted() {
        let tokens = parse_and_expand(quote! {
            #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
            pub enum Perm {
                Provider(List, ApiKey),
                Oauth(Read,),
            }
        })
        .expect("trailing comma must be accepted");
        let rendered = tokens.to_string();
        assert!(rendered.contains(r#""provider.api_key""#));
        assert!(rendered.contains(r#""oauth.read""#));
        assert!(rendered.contains(r#"rename = "provider""#));
        assert!(rendered.contains(r#"rename = "oauth""#));
        assert!(rendered.contains(r#"rename = "api_key""#));
        assert!(rendered.contains(r#"rename = "read""#));
    }

    /// MUT:macro-rejects-empty-domains — an empty enum body or a domain with
    /// no actions must fail at compile time.
    #[test]
    fn empty_domain_list_and_empty_actions_are_refused() {
        let err = parse_and_expand(quote! {
            pub enum Empty {}
        })
        .expect_err("empty enum must be refused");
        assert!(err.to_string().contains("at least one domain"));

        let err = parse_and_expand(quote! {
            pub enum Perm {
                Provider(),
            }
        })
        .expect_err("empty domain actions must be refused");
        assert!(err.to_string().contains("at least one action"));
    }

    /// MUT:macro-missing-separator-rejected — omitting a comma between two
    /// domains must fail with a syntax error instead of silently dropping the
    /// second domain.
    #[test]
    fn missing_comma_between_domains_is_refused() {
        let err = parse_and_expand(quote! {
            pub enum Perm {
                Agent(Read)
                System(Write)
            }
        })
        .expect_err("missing comma between domains must fail");
        assert!(
            err.to_string().contains("end of permission domain list"),
            "missing comma must report separator error rather than failing later in Ident parse: {err}"
        );
    }

    /// MUT:macro-duplicate-domain-or-action-refused — duplicate domains
    /// (exact or snake_case collision), duplicate action variants across
    /// domains, duplicate actions within a domain, and wire-path collisions
    /// must all be rejected.
    #[test]
    fn duplicate_domains_actions_and_snake_collisions_are_refused() {
        let err = parse_and_expand(quote! {
            pub enum Perm {
                Agent(Read),
                Agent(Write),
            }
        })
        .expect_err("duplicate domain must fail");
        assert!(err.to_string().contains("duplicate permission domain"));

        let err = parse_and_expand(quote! {
            pub enum Perm {
                ApiKey(Read),
                api_key(Write),
            }
        })
        .expect_err("snake_case domain collision must fail");
        assert!(err.to_string().contains("api_key"));

        // Distinct Rust domains MAY share action variant names (e.g. Read).
        parse_and_expand(quote! {
            pub enum Perm {
                Agent(Read),
                System(Read),
            }
        })
        .expect("sharing an action name across distinct domains must succeed");

        // Snake_case action collision inside the same domain must fail.
        let err = parse_and_expand(quote! {
            pub enum Perm {
                Agent(Read, read),
            }
        })
        .expect_err("same-domain snake_case action collision must fail");
        assert!(err.to_string().contains("duplicate action variant"));

        let err = parse_and_expand(quote! {
            pub enum Perm {
                Agent(Read, Read),
            }
        })
        .expect_err("intra-domain duplicate action must fail");
        assert!(err.to_string().contains("duplicate action variant"));

        // Distinct Rust idents in the same domain whose camel_to_snake form
        // matches (`apiKey` and `api_key`) collide on action_snake.
        let err = parse_and_expand(quote! {
            pub enum Perm {
                Agent(apiKey, api_key),
            }
        })
        .expect_err("apiKey and api_key collide on action_snake");
        assert!(err.to_string().contains("duplicate action variant"));
    }

    /// MUT:macro-explicit-serde-rename-matches-camel-to-snake — identifiers
    /// with digits/acronyms (where serde's own snake_case diverges from
    /// camel_to_snake) must serialize identically to Permission::name().
    #[test]
    fn serde_rename_matches_camel_to_snake_for_digits_and_acronyms() {
        let tokens = parse_and_expand(quote! {
            pub enum Perm {
                OAuth2(V2Token, OAuthToken),
                Provider(ApiKey, Read),
            }
        })
        .expect("valid enum");
        let rendered = tokens.to_string();
        assert!(rendered.contains("pub enum OAuth2"));
        assert!(rendered.contains(r#"rename = "o_auth2""#));
        assert!(rendered.contains(r#"rename = "provider""#));
        assert!(rendered.contains(r#"rename = "v2_token""#));
        assert!(rendered.contains(r#"rename = "o_auth_token""#));
        assert!(rendered.contains(r#"rename = "api_key""#));
        assert!(rendered.contains(r#"rename = "read""#));
        assert!(rendered.contains(r#""o_auth2.v2_token""#));
        assert!(rendered.contains(r#""o_auth2.o_auth_token""#));
        assert!(rendered.contains(r#""provider.api_key""#));
        assert!(rendered.contains("__perm_inner"));
    }

    #[test]
    fn camel_to_snake_converts_pascal_and_camel_identifiers() {
        assert_eq!(ident_to_snake("Read"), "read");
        assert_eq!(ident_to_snake("ApiKey"), "api_key");
        assert_eq!(ident_to_snake("OAuth2"), "o_auth2");
        assert_eq!(ident_to_snake("already_snake"), "already_snake");
        assert_eq!(ident_to_snake("Permission"), "permission");
    }

    /// MUT:macro-inner-does-not-inherit-outer-serde-tag — outer `#[serde(...)]`
    /// container attributes (like `tag = "domain", content = "action"`) must
    /// apply only to the outer enum, not leak onto generated inner enums.
    #[test]
    fn filter_derive_attrs_forwards_only_derive_and_not_outer_serde_container_attrs() {
        let parsed: HierarchicalPermission = syn::parse2(quote! {
            #[derive(Debug, Clone)]
            #[serde(tag = "domain", content = "action")]
            #[allow(dead_code)]
            pub enum Perm {
                Agent(Read),
            }
        })
        .expect("parse");
        let kept = filter_derive_attrs(&parsed.attrs);
        assert_eq!(kept.len(), 1);

        let tokens = expand_permission(parsed).expect("expand");
        let rendered = tokens.to_string();
        assert!(rendered.contains(r#"rename = "agent""#));
        assert!(rendered.contains(r#"rename = "read""#));
        // Outer #[serde(tag = ...)] appears once (on the outer enum), not twice.
        assert_eq!(rendered.matches("content =").count(), 1);
    }
}
