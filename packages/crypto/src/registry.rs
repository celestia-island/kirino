//! The registry: identifier in, implementation out.
//!
//! [`StaticRegistry`] is the only implementation. It is a unit struct whose
//! methods are `match` arms over [`AlgId`]; nothing is stored in a global, and
//! nothing can be registered at runtime. Two consequences worth stating,
//! because both are load-bearing:
//!
//! * **No global mutable state.** A process cannot have one component register
//!   a shadowed `aead/aes256-gcm` that another component then trusts. What the
//!   identifier means is fixed at compile time, the same in every binary.
//! * **A miss is `None`, not a default.** Callers write
//!   `registry.aead(id).ok_or(...)?`. Because the return type is `Option`, a
//!   caller that ignores the miss fails to compile instead of encrypting under
//!   whatever algorithm happened to be first.

use crate::alg::{Aead, AlgId, Digest, Kdf, Kem, Kex, Mac, PasswordHash, Signer, Verifier};

// The identifier constants are used by the `match` arms below, which are
// themselves feature-gated; importing them gated keeps a build without the
// family free of "unused import" noise.
#[cfg(feature = "classic")]
use crate::alg::{
    AEAD_AES256_GCM, AEAD_CHACHA20POLY1305, HASH_SHA1, HASH_SHA2_256, KDF_HKDF_SHA256, KEX_X25519,
    MAC_HMAC_SHA1, MAC_HMAC_SHA256, PASSWORD_ARGON2ID, SIG_ECDSA_P256_SHA256, SIG_ED25519,
};
#[cfg(feature = "sm")]
use crate::alg::{AEAD_SM4_CBC_ETM, AEAD_SM4_CTR, AEAD_SM4_GCM, HASH_SM3, SIG_SM2_SM3};
use crate::alg::{KEM_ML_KEM_1024, KEM_ML_KEM_768, SIG_ML_DSA_65};

/// A set of algorithm implementations addressable by identifier.
///
/// Every method returns `Option`: `None` means this registry does not offer
/// that identifier, and the caller decides what to do (usually: fail). There is
/// no method that takes more than an identifier, and no method that falls back
/// to a different algorithm.
pub trait Registry {
    /// A hash function.
    fn digest(&self, id: AlgId) -> Option<&dyn Digest>;
    /// A keyed MAC.
    fn mac(&self, id: AlgId) -> Option<&dyn Mac>;
    /// An AEAD (or, for `aead/sm4-ctr`, a non-authenticated stream cipher —
    /// check [`Aead::is_authenticated`]).
    fn aead(&self, id: AlgId) -> Option<&dyn Aead>;
    /// A keyless description of a signature algorithm this build knows.
    ///
    /// Every signer the registry hands back is keyless - Ed25519, ML-DSA-65
    /// and SM2 alike: it answers `alg`, `sig_len` and `sig_encoding`, and
    /// refuses `sign` with [`crate::alg::Error::Unsupported`]. (SM2's carries the DEFAULT
    /// user id so a caller can see what it would sign as, but holds no secret
    /// key.) A signer that actually signs is built from a key through the
    /// family module - `crate::classic`, `crate::pq`, `crate::sm` - which
    /// is why `Signer` can stay `Send + Sync` behind a shared borrow.
    fn signer(&self, id: AlgId) -> Option<&dyn Signer>;
    /// A signature verifier. Superset of the signers: verify-only algorithms
    /// appear here and not in [`signer`](Self::signer).
    fn verifier(&self, id: AlgId) -> Option<&dyn Verifier>;
    /// A key-agreement primitive.
    fn kex(&self, id: AlgId) -> Option<&dyn Kex>;
    /// A key-encapsulation mechanism.
    ///
    /// Unlike [`signer`](Self::signer) and [`verifier`](Self::verifier), this
    /// hands back a **fully working** implementation rather than a keyless
    /// stand-in: a KEM takes its key as an argument
    /// ([`Kem::encapsulate`] the peer's `ek`, [`Kem::decapsulate`] the local
    /// 64-byte seed), so nothing has to be carried between calls.
    ///
    /// [`kem/ml-kem-768`](crate::alg::KEM_ML_KEM_768) resolves when the `kem`
    /// feature is compiled in; [`kem/ml-kem-1024`](crate::alg::KEM_ML_KEM_1024)
    /// is a miss in every build.
    fn kem(&self, id: AlgId) -> Option<&dyn Kem>;
    /// A key-derivation function.
    ///
    /// A KDF is not a [`digest`](Self::digest): asking for `hash/sha2-256` here
    /// is a miss, and asking for `kdf/hkdf-sha256` there is one too. Keeping
    /// the two accessors apart is what makes "which operation did this record
    /// run" answerable from the identifier alone.
    fn kdf(&self, id: AlgId) -> Option<&dyn Kdf>;
    /// A password hasher.
    fn password(&self, id: AlgId) -> Option<&dyn PasswordHash>;
}

/// The compile-time registry.
///
/// The feature gates are inside the `match` arms rather than around the crate,
/// so a build without `sm` returns `None` for `aead/sm4-gcm` — the identifier
/// still exists, the implementation is simply not compiled in. That distinction
/// is what lets a caller write one code path and get a clean `None` instead of
/// a link error in a build that omits the family.
#[derive(Clone, Copy, Debug, Default)]
pub struct StaticRegistry;

/// Every identifier this build can return an implementation for.
///
/// Used by the registry tests and by callers that want to enumerate
/// capabilities (an `/api/health` endpoint, an audit table). The set depends on
/// the features compiled in.
impl StaticRegistry {
    /// All identifiers that resolve to at least one implementation in this
    /// build.
    #[must_use]
    pub fn implemented_ids() -> Vec<AlgId> {
        #[allow(unused_mut, reason = "empty when no family is compiled in")]
        let mut ids = Vec::new();
        #[cfg(feature = "classic")]
        {
            ids.extend([
                HASH_SHA2_256,
                HASH_SHA1,
                MAC_HMAC_SHA256,
                MAC_HMAC_SHA1,
                AEAD_AES256_GCM,
                AEAD_CHACHA20POLY1305,
                SIG_ED25519,
                SIG_ECDSA_P256_SHA256,
                KEX_X25519,
                KDF_HKDF_SHA256,
                PASSWORD_ARGON2ID,
            ]);
        }
        #[cfg(feature = "sm")]
        {
            ids.extend([
                HASH_SM3,
                AEAD_SM4_GCM,
                AEAD_SM4_CBC_ETM,
                AEAD_SM4_CTR,
                SIG_SM2_SM3,
            ]);
        }
        // Listed without a registry accessor: a capability report should name
        // an algorithm this build can perform, and ML-DSA-65 is performed
        // through `crate::pq` even though no key-carrying accessor answers.
        #[cfg(feature = "pq")]
        {
            ids.push(SIG_ML_DSA_65);
        }
        // The first `kem` entry this crate has ever listed, and the first one
        // whose accessor hands back a working object rather than a stand-in.
        #[cfg(feature = "kem")]
        {
            ids.push(KEM_ML_KEM_768);
        }
        ids
    }
}

impl Registry for StaticRegistry {
    fn digest(&self, id: AlgId) -> Option<&dyn Digest> {
        #[cfg(feature = "classic")]
        {
            match id {
                HASH_SHA2_256 => return Some(&crate::classic::Sha2_256),
                HASH_SHA1 => return Some(&crate::classic::Sha1ForTotp),
                _ => {}
            }
        }
        #[cfg(feature = "sm")]
        {
            if id == HASH_SM3 {
                return Some(&crate::sm::Sm3);
            }
        }
        let _ = id;
        None
    }

    fn mac(&self, id: AlgId) -> Option<&dyn Mac> {
        #[cfg(feature = "classic")]
        {
            match id {
                MAC_HMAC_SHA256 => return Some(&crate::classic::HmacSha256),
                MAC_HMAC_SHA1 => return Some(&crate::classic::HmacSha1ForTotp),
                _ => {}
            }
        }
        let _ = id;
        None
    }

    fn aead(&self, id: AlgId) -> Option<&dyn Aead> {
        #[cfg(feature = "classic")]
        {
            match id {
                AEAD_AES256_GCM => return Some(&crate::classic::Aes256Gcm),
                AEAD_CHACHA20POLY1305 => return Some(&crate::classic::ChaCha20Poly1305),
                _ => {}
            }
        }
        #[cfg(feature = "sm")]
        {
            match id {
                AEAD_SM4_GCM => return Some(&crate::sm::Sm4Gcm),
                AEAD_SM4_CBC_ETM => return Some(&crate::sm::Sm4CbcEtm),
                AEAD_SM4_CTR => return Some(&crate::sm::Sm4Ctr),
                _ => {}
            }
        }
        let _ = id;
        None
    }

    fn signer(&self, id: AlgId) -> Option<&dyn Signer> {
        #[cfg(feature = "classic")]
        {
            if id == SIG_ED25519 {
                return Some(&crate::classic::Ed25519Signer);
            }
        }
        #[cfg(feature = "sm")]
        {
            if id == SIG_SM2_SM3 {
                // SM2 needs a user id, so the registry hands back an
                // implementation bound to the default id; a caller that has a
                // real identity uses `sm::Sm2Signer::with_user_id` directly.
                return Some(&*crate::sm::SM2_DEFAULT_SIGNER);
            }
        }
        #[cfg(feature = "pq")]
        {
            if id == SIG_ML_DSA_65 {
                // Keyless, exactly like `classic::Ed25519Signer`: it reports
                // the algorithm and the 3309-byte signature shape, and its
                // `sign` is `Error::Unsupported` because this crate has no
                // ambient key. The keyed path is `pq::MlDsa65Signer`.
                return Some(&crate::pq::ML_DSA_65_SIGNER);
            }
        }
        let _ = id;
        None
    }

    fn verifier(&self, id: AlgId) -> Option<&dyn Verifier> {
        #[cfg(feature = "classic")]
        {
            match id {
                SIG_ED25519 => return Some(&crate::classic::Ed25519Signer),
                SIG_ECDSA_P256_SHA256 => return Some(&crate::classic::EcdsaP256Verifier),
                _ => {}
            }
        }
        #[cfg(feature = "sm")]
        {
            if id == SIG_SM2_SM3 {
                return Some(&*crate::sm::SM2_DEFAULT_VERIFIER);
            }
        }
        #[cfg(feature = "pq")]
        {
            if id == SIG_ML_DSA_65 {
                // Same keyless shape: `verify` without a compiled-in key is
                // `Error::Unsupported`; `pq::MlDsa65Verifier` is the real one.
                return Some(&crate::pq::ML_DSA_65_VERIFIER);
            }
        }
        let _ = id;
        None
    }

    fn kex(&self, id: AlgId) -> Option<&dyn Kex> {
        #[cfg(feature = "classic")]
        {
            if id == KEX_X25519 {
                return Some(&crate::classic::X25519);
            }
        }
        let _ = id;
        None
    }

    fn kem(&self, id: AlgId) -> Option<&dyn Kem> {
        #[cfg(feature = "kem")]
        {
            if id == KEM_ML_KEM_768 {
                return Some(&crate::kem::MlKem768);
            }
        }
        let _ = id;
        None
    }

    fn kdf(&self, id: AlgId) -> Option<&dyn Kdf> {
        #[cfg(feature = "classic")]
        {
            if id == KDF_HKDF_SHA256 {
                return Some(&crate::classic::HkdfSha256);
            }
        }
        let _ = id;
        None
    }

    fn password(&self, id: AlgId) -> Option<&dyn PasswordHash> {
        #[cfg(feature = "classic")]
        {
            if id == PASSWORD_ARGON2ID {
                return Some(&crate::classic::ARGON2ID);
            }
        }
        let _ = id;
        None
    }
}

/// Post-quantum slots: two filled under their features, one still empty.
///
/// The three identifiers [`SIG_ML_DSA_65`], [`KEM_ML_KEM_768`], and
/// [`KEM_ML_KEM_1024`] exist so that a caller can say the algorithm's name, and
/// so that a configuration file naming one fails a lookup rather than silently
/// falling back.
///
/// * `sig/ml-dsa-65` is **implemented** when the `pq` feature is on.
///   [`is_implemented`](pq_slots::is_implemented) is therefore the answer to
///   "can this build sign with it", which is what a capability report or an
///   `/api/health` surface wants. Every accessor answers with something usable;
///   whether that thing holds a secret key is the algorithm's business (the
///   signature families hand out keyless stand-ins whose keyed constructors
///   live in the family modules, while the `kem` bullet below is the one
///   accessor whose object encapsulates outright).
/// * `kem/ml-kem-768` is **implemented** when the `kem` feature is on, and its
///   accessor hands back the working `crate::kem::MlKem768` — a KEM takes its
///   key per call, so no stand-in is needed. The two features are independent:
///   a build can encapsulate without being able to sign.
/// * `kem/ml-kem-1024` answers `None` in every build. `ml-kem 0.3` does ship
///   the parameter set; not implementing it is a scope decision, not an
///   availability one (see the note at the end of `crate::kem`).
///
/// The names themselves are stable — they are what a stored configuration or an
/// audit record will contain, so changing them later would invalidate data, not
/// just code.
pub mod pq_slots {
    use super::{AlgId, Registry, StaticRegistry, KEM_ML_KEM_1024, KEM_ML_KEM_768, SIG_ML_DSA_65};

    /// The post-quantum identifiers. Whether this build implements them is
    /// [`is_implemented`]'s question, not this list's.
    pub const DECLARED: [AlgId; 3] = [SIG_ML_DSA_65, KEM_ML_KEM_768, KEM_ML_KEM_1024];

    /// True when `id` names a post-quantum algorithm.
    #[must_use]
    pub fn is_pq(id: AlgId) -> bool {
        DECLARED.contains(&id)
    }

    /// Whether any implementation for `id` exists in this build.
    ///
    /// Each identifier follows its own feature: `sig/ml-dsa-65` answers `true`
    /// exactly when `pq` is on, `kem/ml-kem-768` exactly when `kem` is on, and
    /// `kem/ml-kem-1024` is `false` in every configuration.
    #[must_use]
    pub fn is_implemented(id: AlgId) -> bool {
        let r = StaticRegistry;
        r.digest(id).is_some()
            || r.mac(id).is_some()
            || r.aead(id).is_some()
            || r.signer(id).is_some()
            || r.verifier(id).is_some()
            || r.kex(id).is_some()
            || r.kem(id).is_some()
            || r.kdf(id).is_some()
            || r.password(id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alg::{Error, HASH_SHA2_256, KDF_HKDF_SHA256, KEX_SM2};

    #[test]
    fn implemented_identifiers_resolve() {
        for id in StaticRegistry::implemented_ids() {
            assert!(
                pq_slots::is_implemented(id),
                "{id} is listed as implemented but resolves to nothing"
            );
        }
    }

    /// The two families that could be confused do not answer for each other:
    /// a KDF is not a hash and a hash is not a KDF, in either direction.
    /// Naming HKDF after its hash would make exactly this confusion look
    /// correct, which is why the identifiers are separate.
    #[test]
    fn the_kdf_and_hash_families_do_not_answer_for_each_other() {
        let hash_as_kdf = StaticRegistry.kdf(HASH_SHA2_256);
        assert!(
            hash_as_kdf.is_none(),
            "kdf() must not hand back a derivation for a hash identifier"
        );
        let kdf_as_hash = StaticRegistry.digest(KDF_HKDF_SHA256);
        assert!(
            kdf_as_hash.is_none(),
            "digest() must not hand back a hash for a KDF identifier"
        );
        #[cfg(feature = "classic")]
        {
            let kdf = StaticRegistry.kdf(KDF_HKDF_SHA256).expect("classic family");
            assert_eq!(kdf.alg(), KDF_HKDF_SHA256);
            assert_eq!(kdf.alg().family(), "kdf");
            assert_eq!(KDF_HKDF_SHA256.family(), "kdf");
            assert_ne!(KDF_HKDF_SHA256, HASH_SHA2_256);
        }
    }

    #[test]
    fn unknown_identifier_is_none_not_a_default() {
        let unknown = AlgId("aead/definitely-not-an-algorithm");
        assert!(StaticRegistry.aead(unknown).is_none());
        assert!(StaticRegistry.digest(unknown).is_none());
        assert!(StaticRegistry.mac(unknown).is_none());
        assert!(StaticRegistry.signer(unknown).is_none());
        assert!(StaticRegistry.verifier(unknown).is_none());
        assert!(StaticRegistry.kex(unknown).is_none());
        assert!(StaticRegistry.kem(unknown).is_none());
        assert!(StaticRegistry.kdf(unknown).is_none());
        assert!(StaticRegistry.password(unknown).is_none());
    }

    #[test]
    fn pq_declarations_hold_and_each_filled_slot_follows_its_own_feature() {
        // Every declared identifier names a pq algorithm...
        for id in pq_slots::DECLARED {
            assert!(pq_slots::is_pq(id), "{id} should be a pq identifier");
        }
        // ...and the family guards hold whichever shape the build has: a pq
        // identifier asked of the wrong family is a miss, never a substitute.
        // (Neither a signature nor a KEM would answer to `digest` regardless of
        // features, so this arm is unconditional.)
        assert!(StaticRegistry.digest(SIG_ML_DSA_65).is_none());
        assert!(StaticRegistry.digest(KEM_ML_KEM_1024).is_none());
        assert!(StaticRegistry.kex(KEM_ML_KEM_768).is_none());

        // The signature slot is filled exactly when `pq` is compiled in.
        assert_eq!(
            pq_slots::is_implemented(SIG_ML_DSA_65),
            cfg!(feature = "pq"),
            "sig/ml-dsa-65 implementation must follow the `pq` feature"
        );

        // The 768 KEM slot follows `kem`, and the 1024 slot stays empty in
        // every build.
        assert_eq!(
            pq_slots::is_implemented(KEM_ML_KEM_768),
            cfg!(feature = "kem"),
            "kem/ml-kem-768 implementation must follow the `kem` feature"
        );
        assert!(
            !pq_slots::is_implemented(KEM_ML_KEM_1024),
            "kem/ml-kem-1024 must stay unimplemented"
        );

        // The key-carrying accessors answer exactly when the implementation is
        // compiled in — a miss without `pq`, a keyless stand-in with it.
        assert_eq!(
            StaticRegistry.signer(SIG_ML_DSA_65).is_some(),
            cfg!(feature = "pq"),
            "the signer accessor must follow the `pq` feature"
        );
        assert_eq!(
            StaticRegistry.verifier(SIG_ML_DSA_65).is_some(),
            cfg!(feature = "pq"),
            "the verifier accessor must follow the `pq` feature"
        );
        // The KEM accessor follows `kem`, independently of `pq`.
        assert_eq!(
            StaticRegistry.kem(KEM_ML_KEM_768).is_some(),
            cfg!(feature = "kem"),
            "the kem accessor must follow the `kem` feature"
        );
        assert!(
            StaticRegistry.kem(KEM_ML_KEM_1024).is_none(),
            "kem/ml-kem-1024 must never resolve"
        );
    }

    #[test]
    fn implemented_ids_follow_the_feature_that_fills_each_slot() {
        // `implemented_ids` is what a capability endpoint enumerates, so a
        // build that can sign with ML-DSA-65 must say so there too — and so
        // must one that can encapsulate with ML-KEM-768.
        let ids = StaticRegistry::implemented_ids();
        assert_eq!(
            ids.contains(&SIG_ML_DSA_65),
            cfg!(feature = "pq"),
            "implemented_ids must list sig/ml-dsa-65 exactly when `pq` is on"
        );
        assert_eq!(
            ids.contains(&KEM_ML_KEM_768),
            cfg!(feature = "kem"),
            "implemented_ids must list kem/ml-kem-768 exactly when `kem` is on"
        );
        assert!(
            !ids.contains(&KEM_ML_KEM_1024),
            "kem/ml-kem-1024 must never be listed as implemented"
        );
    }

    #[test]
    fn unfamilied_identifier_reports_a_family() {
        assert_eq!(AlgId("aead/sm4-gcm").family(), "aead");
        assert_eq!(AlgId("sig/ed25519").family(), "sig");
        assert_eq!(AlgId("bare").family(), "bare");
    }

    #[test]
    fn a_missed_identifier_renders_as_unsupported_for_callers() {
        // The documented calling pattern: map the registry's `None` into
        // `Error::Unsupported`. This is the path a caller must take, so it is
        // checked rather than described.
        let id = KEX_SM2;
        let err = StaticRegistry
            .kex(id)
            .ok_or(Error::Unsupported(
                "SM2 key exchange (GB/T 32918.3) is not implemented",
            ))
            .err()
            .expect("KEX_SM2 has no implementation");
        assert!(matches!(err, Error::Unsupported(_)));
        assert!(err.to_string().starts_with("unsupported:"));
    }
}
