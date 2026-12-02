//! One place that asks the operating system for randomness.
//!
//! The crypto crates in this tree pull several `rand_core` majors (0.6 through
//! 0.10) transitively. Routing the facade's own random needs through one helper
//! means a caller can see where every salt, nonce, and ephemeral key comes from,
//! and it keeps this crate's direct dependency surface to one crate that is
//! already underneath the whole graph.

use crate::alg::{Error, Result};

/// Fill `out` from the OS CSPRNG.
#[cfg_attr(not(feature = "classic"), allow(dead_code))]
pub(crate) fn fill(out: &mut [u8]) -> Result<()> {
    use getrandom::rand_core::TryRng as _;
    getrandom::SysRng
        .try_fill_bytes(out)
        .map_err(|_| Error::Random)
}

/// Sixteen random bytes, for password salts.
#[cfg_attr(not(feature = "classic"), allow(dead_code))]
pub(crate) fn os_16() -> Result<[u8; 16]> {
    let mut b = [0u8; 16];
    fill(&mut b)?;
    Ok(b)
}
