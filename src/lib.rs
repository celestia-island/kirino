#![doc = include_str!("../README.md")]

pub mod auth;
#[cfg(feature = "config")]
pub mod config;
pub mod database;
pub mod error;
pub mod invitation;
/// JWT signing/verification primitives (`LocalJwt`, `ExpClaims`) — HS256 only,
/// built directly on `jsonwebtoken`, which exists only under `auth-jwt`.
/// With the feature off this module does not compile, so it must not exist
/// either; everything it needs it carries itself (no other module in the
/// workspace references it).
#[cfg(feature = "auth-jwt")]
pub mod local;
pub mod models;
pub mod rbac;
pub mod service;
#[cfg(test)]
pub mod test_utils;
pub mod utils;

pub use rbac::prelude;
