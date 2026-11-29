pub mod capability;
pub mod credential;
pub mod identity;
#[cfg(feature = "auth-mfa")]
pub mod mfa;
pub mod mode;
pub mod passport;
#[cfg(feature = "auth-oidc-provider")]
pub mod provider;
pub mod realname;
pub mod relay;
pub mod store;
/// Visitor tickets: short-lived HS256 JWTs minted through [`crate::local`],
/// so they only exist when `auth-jwt` does. Nothing else in the workspace
/// references this module; downstream code that wants tickets enables
/// `auth-jwt` (a default feature).
#[cfg(feature = "auth-jwt")]
pub mod visitor;
