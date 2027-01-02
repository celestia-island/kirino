//! Pins for every guard in verify_chain and every declaration the profile
//! makes. Round-1 mutation review found that deleting the CA check, the name
//! check or the validity check left every test green, and that SKI / AKI /
//! SAN / KeyUsage / TTL had no test at all.

use kirino_pki::*;
use x509_cert::{
    ext::pkix::{
        AuthorityKeyIdentifier, KeyUsage, KeyUsages, SubjectAltName, SubjectKeyIdentifier,
    },
    serial_number::SerialNumber,
};

fn root_and_leaf() -> (Issuer, IssuedLeaf) {
    let root = Issuer::new_root("CN=kirino test root,O=Celestia", KeyType::P256).expect("root");
    let leaf = root
        .issue_leaf("CN=node-1.internal", vec!["node-1.internal".into()], None)
        .expect("leaf");
    (root, leaf)
}

// ── verify_chain: one guard per test ────────────────────────────────────────

#[test]
fn name_mismatch_is_refused() {
    // Two roots with DIFFERENT subjects: leaf_b names root_b, which root_a is
    // not, so the name guard must refuse before any signature work.
    let root_a = Issuer::new_root("CN=alpha,O=Celestia", KeyType::P256).expect("root");
    let root_b = Issuer::new_root("CN=beta,O=Celestia", KeyType::P256).expect("root");
    let leaf_b = root_b.issue_leaf("CN=x", vec![], None).expect("leaf");
    assert!(matches!(
        verify_chain(&leaf_b.cert.cert, &root_a.certificate().cert),
        Err(VerificationError::IssuerMismatch)
    ));
}

#[test]
fn an_expired_leaf_is_refused() {
    // A zero-TTL leaf is expired the moment the clock moves; drive the
    // check at now + 1h so the window is unambiguously past.
    let root = Issuer::new_root("CN=expiry,O=Celestia", KeyType::P256).expect("root");
    let leaf = root
        .issue_leaf("CN=short", vec![], Some(std::time::Duration::ZERO))
        .expect("leaf");
    let later = x509_cert::time::Time::now()
        .expect("now")
        .to_unix_duration()
        + std::time::Duration::from_secs(3600);
    assert!(matches!(
        verify_chain_at(&leaf.cert.cert, &root.certificate().cert, later),
        Err(VerificationError::Expired)
    ));
    // Driving the clock BACK to now - 1h does not reach the leaf's
    // NotYetValid guard: the root itself was issued at "now", so the issuer
    // guard fires first (IssuerNotYetValid). That ordering is pinned by
    // an_issuer_outside_its_window_is_refused below; here the leaf's own
    // expiry is the thing under test.
    let earlier = x509_cert::time::Time::now()
        .expect("now")
        .to_unix_duration()
        - std::time::Duration::from_secs(3600);
    assert!(matches!(
        verify_chain_at(&leaf.cert.cert, &root.certificate().cert, earlier),
        Err(VerificationError::IssuerNotYetValid)
    ));
}

#[test]
fn a_self_signed_non_ca_is_refused_by_the_ca_check() {
    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=self,O=Celestia").expect("dn");
    let self_signed = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(7u8),
            self_signed: true,
        },
    )
    .expect("self-signed");
    assert!(matches!(
        verify_chain(&self_signed.cert, &self_signed.cert),
        Err(VerificationError::IssuerNotCa)
    ));
}

#[test]
fn a_forged_signature_with_matching_names_is_refused() {
    let root = Issuer::new_root("CN=forgery,O=Celestia", KeyType::P256).expect("root");
    let impostor = Issuer::new_root("CN=forgery,O=Celestia", KeyType::P256).expect("root");
    let real = root.issue_leaf("CN=victim", vec![], None).expect("leaf");
    let forged = impostor
        .issue_leaf("CN=victim", vec![], None)
        .expect("leaf");
    assert!(verify_chain(&real.cert.cert, &root.certificate().cert).is_ok());
    assert!(verify_chain(&forged.cert.cert, &root.certificate().cert).is_err());
}

// ── profile: SKI / AKI / SAN / KeyUsage / TTL ───────────────────────────────

#[test]
fn aki_points_at_the_issuer_ski_not_the_subject_ski() {
    let (root, leaf) = root_and_leaf();
    let root_tbs = root.certificate().cert.tbs_certificate();
    let leaf_tbs = leaf.cert.cert.tbs_certificate();
    let root_ski = root_tbs
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("root SKI")
        .1
         .0
        .clone();
    let leaf_ski = leaf_tbs
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("leaf SKI")
        .1
         .0
        .clone();
    let leaf_aki = leaf_tbs
        .get_extension::<AuthorityKeyIdentifier>()
        .expect("decodable")
        .expect("leaf AKI")
        .1
        .key_identifier
        .expect("AKI carries a key identifier");
    assert_eq!(leaf_aki, root_ski, "AKI must point at the ISSUER's SKI");
    assert_ne!(leaf_aki, leaf_ski, "AKI must not be the subject's own SKI");
}

#[test]
fn san_is_carried_on_the_leaf_and_absent_on_the_root() {
    let (root, leaf) = root_and_leaf();
    let (_c, san) = leaf
        .cert
        .cert
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .expect("decodable")
        .expect("leaf SAN");
    assert!(format!("{san:?}").contains("node-1.internal"));
    assert!(
        root.certificate()
            .cert
            .tbs_certificate()
            .get_extension::<SubjectAltName>()
            .ok()
            .flatten()
            .is_none(),
        "a root carries no SAN"
    );
}

#[test]
fn key_usage_splits_ca_from_tls() {
    let (root, leaf) = root_and_leaf();
    let (_c, leaf_ku) = leaf
        .cert
        .cert
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .expect("decodable")
        .expect("leaf KU");
    assert!(
        !leaf_ku.0.contains(KeyUsages::KeyCertSign),
        "a TLS leaf must not sign certificates"
    );
    assert!(leaf_ku.0.contains(KeyUsages::DigitalSignature));
    let (_c, root_ku) = root
        .certificate()
        .cert
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .expect("decodable")
        .expect("root KU");
    assert!(
        root_ku.0.contains(KeyUsages::KeyCertSign),
        "a root must sign certificates"
    );
    assert!(root_ku.0.contains(KeyUsages::CRLSign));
}

#[test]
fn the_validity_window_equals_the_requested_ttl() {
    let root = Issuer::new_root("CN=ttl,O=Celestia", KeyType::P256).expect("root");
    let want = 3600u64;
    let leaf = root
        .issue_leaf("CN=ttl", vec![], Some(std::time::Duration::from_secs(want)))
        .expect("leaf");
    let v = leaf.cert.cert.tbs_certificate().validity();
    let got = (v.not_after.to_unix_duration() - v.not_before.to_unix_duration()).as_secs();
    assert_eq!(got, want);
}

// ── issuer-side guards (round-1 adversarial review, S1) ─────────────────────

#[test]
fn an_issuer_without_keycertsign_is_refused() {
    // A CA:TRUE certificate whose KeyUsage omits keyCertSign may not sign
    // (RFC 5280 4.2.1.3). Build one by hand and use it as an issuer.
    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=no-keycertsign,O=Celestia").expect("dn");
    // Purpose::Tls gives DigitalSignature|KeyEncipherment and ca=false; force
    // ca=true by issuing a CA cert then rewriting is not possible through the
    // public API, so use the profile's own CA path and assert the positive
    // case, then a leaf-as-issuer for the negative one.
    let ca = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Ca,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(9u8),
            self_signed: true,
        },
    )
    .expect("ca");
    // The CA certificate itself is valid as an issuer.
    let leaf = SigningKey::generate(KeyType::P256);
    let issued = issue(
        &key,
        &dn,
        ca.cert
            .tbs_certificate()
            .get_extension::<SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .map(|(_c, ski)| ski.0.clone()),
        &IssueRequest {
            subject: DistinguishedName::parse("CN=under,O=Celestia").expect("dn"),
            subject_public_key: leaf.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(10u8),
            self_signed: false,
        },
    )
    .expect("leaf");
    verify_chain(&issued.cert, &ca.cert).expect("a proper CA signs");

    // A TLS certificate used as an issuer lacks keyCertSign; it must be
    // refused as an issuer even if its name were made to match.
    let tls = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(11u8),
            self_signed: true,
        },
    )
    .expect("tls");
    assert!(matches!(
        verify_chain(&tls.cert, &tls.cert),
        Err(VerificationError::IssuerNotCa)
    ));
}

#[test]
fn an_expired_issuer_is_refused() {
    // A CA with a zero TTL is already expired; signing with it must not
    // produce a chain that verifies.
    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=stale-ca,O=Celestia").expect("dn");
    let stale = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Ca,
            sans: vec![],
            ttl_secs: 0,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(12u8),
            self_signed: true,
        },
    )
    .expect("stale ca");
    let leaf_key = SigningKey::generate(KeyType::P256);
    let leaf = issue(
        &key,
        &dn,
        stale
            .cert
            .tbs_certificate()
            .get_extension::<SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .map(|(_c, ski)| ski.0.clone()),
        &IssueRequest {
            subject: DistinguishedName::parse("CN=under,O=Celestia").expect("dn"),
            subject_public_key: leaf_key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 86400,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(13u8),
            self_signed: false,
        },
    )
    .expect("leaf");
    let later = x509_cert::time::Time::now()
        .expect("now")
        .to_unix_duration()
        + std::time::Duration::from_secs(3600);
    assert!(matches!(
        verify_chain_at(&leaf.cert, &stale.cert, later),
        Err(VerificationError::IssuerExpired)
    ));
}

// ── input validation ────────────────────────────────────────────────────────

#[test]
fn an_empty_san_is_refused() {
    let root = Issuer::new_root("CN=san,O=Celestia", KeyType::P256).expect("root");
    let err = root
        .issue_leaf("CN=x", vec![String::new()], None)
        .unwrap_err();
    assert!(format!("{err}").contains("empty"), "got: {err}");
}

#[test]
fn an_overlong_san_is_refused() {
    let root = Issuer::new_root("CN=san2,O=Celestia", KeyType::P256).expect("root");
    let long = "a".repeat(254);
    assert!(root.issue_leaf("CN=x", vec![long], None).is_err());
}

/// The issuer's own NotYetValid guard, reached on its own: an issuer whose
/// validity starts in the future (driven by the clock, since the library
/// cannot issue a not-yet-valid certificate) must be refused as an issuer
/// even when the leaf is fine.
#[test]
fn an_issuer_outside_its_window_is_refused() {
    let root = Issuer::new_root("CN=clock,O=Celestia", KeyType::P256).expect("root");
    let leaf = root.issue_leaf("CN=x", vec![], None).expect("leaf");
    let now = x509_cert::time::Time::now()
        .expect("now")
        .to_unix_duration();
    // One hour BEFORE the root existed: the root is not yet valid, and the
    // leaf (issued later) is not yet valid either — the issuer guard is
    // checked first and must be the one to fire.
    let earlier = now - std::time::Duration::from_secs(3600);
    assert!(matches!(
        verify_chain_at(&leaf.cert.cert, &root.certificate().cert, earlier),
        Err(VerificationError::IssuerNotYetValid)
    ));
    // And one hour after a zero-TTL root: IssuerExpired, not the leaf's guard.
    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=stale,O=Celestia").expect("dn");
    let stale = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Ca,
            sans: vec![],
            ttl_secs: 0,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(21u8),
            self_signed: true,
        },
    )
    .expect("stale");
    let later = now + std::time::Duration::from_secs(3600);
    assert!(matches!(
        verify_chain_at(&leaf.cert.cert, &stale.cert, later),
        Err(VerificationError::IssuerMismatch) | Err(VerificationError::IssuerExpired)
    ));
    // The name differs, so the honest path is IssuerMismatch; pin that, and
    // separately pin IssuerExpired on a leaf that names the stale issuer.
    let under = issue(
        &key,
        &dn,
        stale
            .cert
            .tbs_certificate()
            .get_extension::<SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .map(|(_c, ski)| ski.0.clone()),
        &IssueRequest {
            subject: DistinguishedName::parse("CN=under,O=Celestia").expect("dn"),
            subject_public_key: SigningKey::generate(KeyType::P256).verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 86400,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(22u8),
            self_signed: false,
        },
    )
    .expect("under");
    assert!(matches!(
        verify_chain_at(&under.cert, &stale.cert, later),
        Err(VerificationError::IssuerExpired)
    ));
}

/// Pin the LEAF's own NotYetValid guard. Every earlier test that drove the
/// clock backwards hit the issuer's guard first (the root predates its
/// leaves). A leaf issued with a future not_before reaches the leaf guard.
#[test]
fn a_leaf_that_is_not_yet_valid_is_refused() {
    let root = Issuer::new_root("CN=future,O=Celestia", KeyType::P256).expect("root");
    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=early,O=Celestia").expect("dn");
    let issuer_dn =
        DistinguishedName::from(root.certificate().cert.tbs_certificate().subject().clone());
    let leaf = issue(
        root.key(),
        &issuer_dn,
        root.certificate()
            .cert
            .tbs_certificate()
            .get_extension::<SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .map(|(_c, ski)| ski.0.clone()),
        &IssueRequest {
            subject: dn,
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 3600,
            serial: SerialNumber::from(41u8),
            self_signed: false,
        },
    )
    .expect("leaf");
    let now = x509_cert::time::Time::now()
        .expect("now")
        .to_unix_duration();
    // Right now the root is valid and the leaf has not started: only the
    // leaf's NotYetValid guard can refuse it.
    assert!(matches!(
        verify_chain_at(&leaf.cert, &root.certificate().cert, now),
        Err(VerificationError::NotYetValid)
    ));
}

/// Pin the issuer KeyUsage guard on its own. The public API cannot issue a
/// CA:TRUE certificate whose KeyUsage lacks keyCertSign, so build one by
/// flipping that bit in a real root's DER: the CA flag stays, the permission
/// to sign goes, and only IssuerCannotSign can refuse it.
#[test]
fn an_issuer_with_ca_true_but_no_keycertsign_is_refused() {
    use der::Decode;
    use x509_cert::ext::pkix::KeyUsage;

    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=ca-no-sign,O=Celestia").expect("dn");
    let ca = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Ca,
            sans: vec![],
            ttl_secs: 86400,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(31u8),
            self_signed: true,
        },
    )
    .expect("ca");
    // Sanity: the real root does carry keyCertSign and verifies as an issuer.
    let (_c, ku) = ca
        .cert
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .expect("decodable")
        .expect("KU");
    assert!(ku.0.contains(KeyUsages::KeyCertSign));

    // Re-encode the TBS with KeyUsage's keyCertSign bit cleared. KeyUsage is
    // a BIT STRING; bit 5 is keyCertSign (RFC 5280 §4.2.1.3), i.e. bit index 5
    // in the first octet = mask 0x04 (bit 0 is MSB). The DER is
    // 03 03 07 <unused> <bits>  — find the pattern and clear it.
    let der = ca.der.clone();
    // Locate the KeyUsage extension value: the BIT STRING for a root CA is
    // DigitalSignature|KeyCertSign|CRLSign when emitted by our profile, i.e.
    // bits 0,5,6 = 0x84 with 1 unused bit → 03 02 01 84 (or 03 03 07 .. for
    // DigitalSignature). Scan for the 03 02 01 84 shape and clear 0x04.
    let mut patched = der.clone();
    let mut hits = 0;
    for i in 0..patched.len().saturating_sub(3) {
        if patched[i] == 0x03
            && patched[i + 1] == 0x02
            && patched[i + 2] == 0x01
            && patched[i + 3] & 0x04 != 0
        {
            patched[i + 3] &= !0x04;
            hits += 1;
        }
    }
    assert!(
        hits >= 1,
        "expected a KeyUsage BIT STRING with keyCertSign set"
    );
    // The signature no longer matches the TBS; the guard under test runs
    // BEFORE signature verification, so the refusal must name KeyUsage.
    let forged = x509_cert::Certificate::from_der(&patched).expect("re-parse");
    let leaf_key = SigningKey::generate(KeyType::P256);
    let leaf = issue(
        &key,
        &dn,
        ca.cert
            .tbs_certificate()
            .get_extension::<SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .map(|(_c, ski)| ski.0.clone()),
        &IssueRequest {
            subject: DistinguishedName::parse("CN=under-no-sign,O=Celestia").expect("dn"),
            subject_public_key: leaf_key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 86400,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(32u8),
            self_signed: false,
        },
    )
    .expect("leaf");
    let r = verify_chain(&leaf.cert, &forged);
    assert!(
        matches!(r, Err(VerificationError::IssuerCannotSign)),
        "expected IssuerCannotSign, got {r:?}"
    );
}

/// Pin the AKI source on its own. A root issued by this library carries the
/// method-1 SKI, which IS its SPKI hash — so "read the issuer's SKI
/// extension" and "hash the issuer's SPKI" produce the same bytes and no
/// test could tell them apart (round-4 review, S1). Rewrite the root's SKI
/// to an arbitrary value and the leaf's AKI must follow the extension, not
/// the hash. External CAs (RFC 7093 method 2) depend on exactly this.
#[test]
fn aki_follows_the_issuer_ski_extension_not_the_spki_hash() {
    use der::Decode;
    use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier};

    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=odd-ski,O=Celestia").expect("dn");
    let root = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Ca,
            sans: vec![],
            ttl_secs: 86400,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(51u8),
            self_signed: true,
        },
    )
    .expect("root");
    // Sanity: the library's own SKI is the method-1 SPKI hash (20 bytes).
    let (_c, ski) = root
        .cert
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("SKI");
    assert_eq!(ski.0.as_bytes().len(), 20);

    // Rewrite the SKI extension in the DER to a distinctive 20-byte value
    // that is NOT the SPKI hash. The extension is OCTET STRING(20) inside
    // the SubjectKeyIdentifier SEQUENCE; locate the original 20 bytes and
    // replace them in place (same length, no re-encoding needed).
    let original = ski.0.clone();
    let mut patched = root.der.clone();
    let needle = original.as_bytes();
    let mut hits = 0;
    let replacement: [u8; 20] = [
        0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE,
        0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
    ];
    for i in 0..patched.len().saturating_sub(needle.len()) {
        if &patched[i..i + needle.len()] == needle {
            patched[i..i + needle.len()].copy_from_slice(&replacement);
            hits += 1;
        }
    }
    assert!(hits >= 1, "SKI bytes must appear in the DER");
    let odd_root = x509_cert::Certificate::from_der(&patched).expect("re-parse");
    let (_c, odd_ski) = odd_root
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("SKI");
    assert_eq!(odd_ski.0.as_bytes(), &replacement);

    // Issue a leaf under the rewritten root through the public API, handing
    // the issuer's SKI explicitly the way Issuer::issue_leaf does.
    let leaf_key = SigningKey::generate(KeyType::P256);
    let leaf = issue(
        &key,
        &dn,
        Some(odd_ski.0.clone()),
        &IssueRequest {
            subject: DistinguishedName::parse("CN=under-odd,O=Celestia").expect("dn"),
            subject_public_key: leaf_key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(52u8),
            self_signed: false,
        },
    )
    .expect("leaf");
    let (_c, aki) = leaf
        .cert
        .tbs_certificate()
        .get_extension::<AuthorityKeyIdentifier>()
        .expect("decodable")
        .expect("AKI");
    let aki_kid = aki
        .key_identifier
        .as_ref()
        .expect("AKI carries a key identifier")
        .as_bytes();
    assert_eq!(
        aki_kid,
        &replacement[..],
        "AKI must carry the issuer's SKI extension, not the SPKI hash"
    );
    // And it must differ from the method-1 hash the library would compute.
    assert_ne!(aki_kid, original.as_bytes());
}

/// An issuer with NO KeyUsage extension is unrestricted per RFC 5280
/// §4.2.1.3 and must be accepted (round-4 review: the first cut refused it,
/// which is stricter than openssl). Built through x509-cert's own profile
/// API so the certificate genuinely lacks the extension.
#[test]
fn an_issuer_without_a_keyusage_extension_is_accepted() {
    use der::asn1::OctetString;
    use x509_cert::{
        builder::{Builder as _, CertificateBuilder, Profile},
        ext::{
            pkix::{AuthorityKeyIdentifier, BasicConstraints, SubjectKeyIdentifier},
            Extension, ToExtension as _,
        },
        spki::SubjectPublicKeyInfoRef,
        Certificate, TbsCertificate,
    };

    // A profile that emits BasicConstraints + SKI/AKI but deliberately no
    // KeyUsage: exactly the shape an external minimal CA has.
    struct NoKeyUsage {
        subject: x509_cert::name::Name,
        issuer: x509_cert::name::Name,
        issuer_ski: Option<OctetString>,
    }
    impl Profile for NoKeyUsage {
        fn get_subject(&self) -> x509_cert::name::Name {
            self.subject.clone()
        }
        fn get_issuer(&self, _s: &x509_cert::name::Name) -> x509_cert::name::Name {
            self.issuer.clone()
        }
        fn build_extensions(
            &self,
            spk: SubjectPublicKeyInfoRef<'_>,
            issuer_spk: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            let mut exts = Vec::new();
            let ski = SubjectKeyIdentifier::try_from(spk)?;
            exts.push(SubjectKeyIdentifier(ski.0.clone()).to_extension(tbs.subject(), &exts)?);
            let issuer_ski = match &self.issuer_ski {
                Some(s) => s.clone(),
                None => SubjectKeyIdentifier::try_from(issuer_spk)?.0.clone(),
            };
            exts.push(
                AuthorityKeyIdentifier {
                    key_identifier: Some(issuer_ski),
                    ..Default::default()
                }
                .to_extension(tbs.subject(), &exts)?,
            );
            exts.push(
                BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                }
                .to_extension(tbs.subject(), &exts)?,
            );
            Ok(exts)
        }
    }

    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=no-ku,O=Celestia").expect("dn");
    let name = dn.as_name().clone();
    let spki = spki::SubjectPublicKeyInfoOwned::from_key(&key.verifying_key()).expect("spki");
    let ca: Certificate = CertificateBuilder::new(
        NoKeyUsage {
            subject: name.clone(),
            issuer: name.clone(),
            issuer_ski: None,
        },
        SerialNumber::from(61u8),
        x509_cert::time::Validity::from_now(std::time::Duration::from_secs(86400))
            .expect("validity"),
        spki,
    )
    .expect("builder")
    .build::<_, p256::ecdsa::DerSignature>(&key)
    .expect("ca");
    // Sanity: this CA really has no KeyUsage.
    assert!(ca
        .tbs_certificate()
        .get_extension::<x509_cert::ext::pkix::KeyUsage>()
        .ok()
        .flatten()
        .is_none());

    // Issue a leaf under it through the public API and verify the chain.
    let (_c, ca_ski) = ca
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("SKI");
    let leaf = issue(
        &key,
        &dn,
        Some(ca_ski.0.clone()),
        &IssueRequest {
            subject: DistinguishedName::parse("CN=under-no-ku,O=Celestia").expect("dn"),
            subject_public_key: SigningKey::generate(KeyType::P256).verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(62u8),
            self_signed: false,
        },
    )
    .expect("leaf");
    verify_chain(&leaf.cert, &ca)
        .expect("an issuer without KeyUsage is unrestricted and must verify");
}

/// The library must never panic on a caller-supplied span: both the
/// not_before offset and the TTL are plain u64s in the public request type,
/// and SystemTime + Duration panics on overflow rather than returning
/// (round-7 review, S1). Checked arithmetic turns it into SpanOverflow.
#[test]
fn an_unrepresentable_validity_span_is_an_error_not_a_panic() {
    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=span,O=Celestia").expect("dn");
    for (offset, ttl) in [
        (u64::MAX, 3600u64),
        (0, u64::MAX),
        (u64::MAX / 2, u64::MAX / 2),
    ] {
        let r = issue(
            &key,
            &dn,
            None,
            &IssueRequest {
                subject: dn.clone(),
                subject_public_key: key.verifying_key(),
                purpose: Purpose::Tls,
                sans: vec![],
                ttl_secs: ttl,
                not_before_offset_secs: offset,
                serial: SerialNumber::from(71u8),
                self_signed: true,
            },
        );
        assert!(
            r.is_err(),
            "offset={offset} ttl={ttl} must be refused, not panicked"
        );
        let msg = format!("{}", r.unwrap_err());
        assert!(
            msg.contains("calendar date"),
            "the error must come from the span check, got: {msg}"
        );
    }
}

/// A KeyUsage extension that is present but does not decode must be refused,
/// not silently read as "no KeyUsage" (round-8 review: that was fail-open,
/// and openssl calls such a certificate invalid). Built through x509-cert's
/// profile API with an illegal extn_value, so the DER genuinely carries a
/// KeyUsage OID whose body does not decode.
#[test]
fn a_malformed_issuer_keyusage_is_refused() {
    use der::Any;
    use x509_cert::{
        builder::{Builder as _, CertificateBuilder, Profile},
        ext::{
            pkix::{BasicConstraints, SubjectKeyIdentifier},
            Extension, ToExtension as _,
        },
        spki::SubjectPublicKeyInfoRef,
        Certificate, TbsCertificate,
    };

    struct BadKuProfile {
        subject: x509_cert::name::Name,
    }
    impl Profile for BadKuProfile {
        fn get_subject(&self) -> x509_cert::name::Name {
            self.subject.clone()
        }
        fn get_issuer(&self, s: &x509_cert::name::Name) -> x509_cert::name::Name {
            s.clone()
        }
        fn build_extensions(
            &self,
            spk: SubjectPublicKeyInfoRef<'_>,
            _issuer_spk: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            let mut exts = Vec::new();
            let ski = SubjectKeyIdentifier::try_from(spk)?;
            exts.push(SubjectKeyIdentifier(ski.0.clone()).to_extension(tbs.subject(), &exts)?);
            exts.push(
                BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                }
                .to_extension(tbs.subject(), &exts)?,
            );
            // KeyUsage OID (2.5.29.15) with a NULL tag where a BIT STRING
            // belongs: present but undecodable.
            exts.push(Extension {
                extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.15"),
                critical: true,
                extn_value: der::asn1::OctetString::new([0x05u8, 0x00]).expect("octet string"),
            });
            Ok(exts)
        }
    }

    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=bad-ku,O=Celestia").expect("dn");
    let name = dn.as_name().clone();
    let spki = spki::SubjectPublicKeyInfoOwned::from_key(&key.verifying_key()).expect("spki");
    let bad: Certificate = CertificateBuilder::new(
        BadKuProfile { subject: name },
        SerialNumber::from(81u8),
        x509_cert::time::Validity::from_now(std::time::Duration::from_secs(86400))
            .expect("validity"),
        spki,
    )
    .expect("builder")
    .build::<_, p256::ecdsa::DerSignature>(&key)
    .expect("ca");
    // The certificate really carries a KeyUsage OID.
    let has_ku_oid = bad
        .tbs_certificate()
        .extensions()
        .map(|e| {
            e.iter()
                .any(|x| x.extn_id == const_oid::ObjectIdentifier::new_unwrap("2.5.29.15"))
        })
        .unwrap_or(false);
    assert!(has_ku_oid, "the fixture must carry a KeyUsage extension");
    // And it does not decode.
    assert!(
        bad.tbs_certificate()
            .get_extension::<x509_cert::ext::pkix::KeyUsage>()
            .is_err(),
        "the fixture's KeyUsage must be undecodable"
    );

    let leaf_key = SigningKey::generate(KeyType::P256);
    let (_c, ca_ski) = bad
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("SKI");
    let leaf = issue(
        &key,
        &dn,
        Some(ca_ski.0.clone()),
        &IssueRequest {
            subject: DistinguishedName::parse("CN=under-bad-ku,O=Celestia").expect("dn"),
            subject_public_key: leaf_key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(82u8),
            self_signed: false,
        },
    )
    .expect("leaf");
    assert!(
        matches!(
            verify_chain(&leaf.cert, &bad),
            Err(VerificationError::MalformedExtension)
        ),
        "a malformed KeyUsage must be refused as malformed, not read as absent"
    );
    let _ = Any::null();
}

/// Pin the READ side: `Issuer::issue_leaf` must take the AKI from the
/// issuer certificate's SKI extension, not recompute it from the SPKI.
/// Round-8 review found this half unpinned — replacing the read with
/// `None` left every test green, because a self-signed root's SKI *is*
/// its SPKI hash. Rewrite the root's SKI to a non-method-1 value, reload the
/// root from PEM (what the CLI does), then issue: the leaf's AKI must carry
/// the rewritten value.
#[test]
fn issue_leaf_reads_the_issuer_ski_from_the_certificate() {
    use der::Decode as _;
    use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier};

    let root = Issuer::new_root("CN=read-side,O=Celestia", KeyType::P256).expect("root");
    let (_c, ski) = root
        .certificate()
        .cert
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("SKI");
    let replacement: [u8; 20] = [
        0xC0, 0xFF, 0xEE, 0x11, 0xC0, 0xFF, 0xEE, 0x11, 0xC0, 0xFF, 0xEE, 0x11, 0xC0, 0xFF, 0xEE,
        0x11, 0xC0, 0xFF, 0xEE, 0x11,
    ];
    let needle = ski.0.as_bytes().to_vec();
    let mut der = root.certificate().der.clone();
    let mut hits = 0;
    for i in 0..der.len().saturating_sub(needle.len()) {
        if der[i..i + needle.len()] == needle[..] {
            der[i..i + needle.len()].copy_from_slice(&replacement);
            hits += 1;
            break;
        }
    }
    assert!(hits == 1, "the root's SKI must appear in its DER");
    let odd = x509_cert::Certificate::from_der(&der).expect("re-parse");
    // Reload through the public entry point the CLI uses.
    let key_pem = root.key().to_pkcs8_pem().expect("key pem");
    let odd_pem = {
        use der::EncodePem as _;
        odd.to_pem(der::pem::LineEnding::LF).expect("pem")
    };
    let reloaded = Issuer::from_pem(&key_pem, &odd_pem).expect("reload");
    let leaf = reloaded
        .issue_leaf("CN=under-read,O=Celestia", vec![], None)
        .expect("leaf");
    let (_c, aki) = leaf
        .cert
        .cert
        .tbs_certificate()
        .get_extension::<AuthorityKeyIdentifier>()
        .expect("decodable")
        .expect("AKI");
    let kid = aki
        .key_identifier
        .as_ref()
        .expect("AKI carries a key identifier")
        .as_bytes()
        .to_vec();
    assert_eq!(
        kid, replacement,
        "issue_leaf must read the issuer's SKI extension"
    );
    assert_ne!(kid, needle, "issue_leaf must not recompute the SPKI hash");
}

/// Round-9 review: the SKI read side of `issue_leaf` must refuse a malformed
/// extension rather than silently treating it as absent and hashing the SPKI
/// (the same fail-open the KeyUsage guard had). A CA whose SKI OID is present
/// but whose body does not decode must make `issue_leaf` fail.
#[test]
fn a_malformed_issuer_ski_is_refused() {
    use x509_cert::{
        builder::{Builder as _, CertificateBuilder, Profile},
        ext::{
            pkix::{BasicConstraints, KeyUsage, KeyUsages},
            Extension, ToExtension as _,
        },
        spki::SubjectPublicKeyInfoRef,
        Certificate, TbsCertificate,
    };

    struct BadSkiProfile {
        subject: x509_cert::name::Name,
    }
    impl Profile for BadSkiProfile {
        fn get_subject(&self) -> x509_cert::name::Name {
            self.subject.clone()
        }
        fn get_issuer(&self, s: &x509_cert::name::Name) -> x509_cert::name::Name {
            s.clone()
        }
        fn build_extensions(
            &self,
            _spk: SubjectPublicKeyInfoRef<'_>,
            _issuer_spk: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            let mut exts = vec![
                BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                }
                .to_extension(tbs.subject(), &[])?,
                KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                    .to_extension(tbs.subject(), &[])?,
            ];
            // SubjectKeyIdentifier OID (2.5.29.14) with a NULL tag where an
            // OCTET STRING belongs: present but undecodable.
            exts.push(Extension {
                extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.14"),
                critical: false,
                extn_value: der::asn1::OctetString::new([0x05u8, 0x00]).expect("octet string"),
            });
            Ok(exts)
        }
    }

    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=bad-ski,O=Celestia").expect("dn");
    let spki = spki::SubjectPublicKeyInfoOwned::from_key(&key.verifying_key()).expect("spki");
    let bad: Certificate = CertificateBuilder::new(
        BadSkiProfile {
            subject: dn.as_name().clone(),
        },
        SerialNumber::from(91u8),
        x509_cert::time::Validity::from_now(std::time::Duration::from_secs(86400))
            .expect("validity"),
        spki,
    )
    .expect("builder")
    .build::<_, p256::ecdsa::DerSignature>(&key)
    .expect("ca");
    assert!(
        bad.tbs_certificate()
            .get_extension::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
            .is_err(),
        "the fixture's SKI must be undecodable"
    );
    use der::EncodePem as _;
    let key_pem = key.to_pkcs8_pem().expect("key pem");
    let bad_pem = bad.to_pem(der::pem::LineEnding::LF).expect("pem");
    // from_pem accepts the certificate (it only checks the key/cert pairing);
    // issuing under it is what must refuse.
    let loaded = Issuer::from_pem(&key_pem, &bad_pem).expect("reload");
    let err = loaded.issue_leaf("CN=under-bad-ski,O=Celestia", vec![], None);
    assert!(
        err.is_err(),
        "a malformed SKI must be refused, not hashed away"
    );
    assert!(
        format!("{}", err.unwrap_err()).contains("malformed SKI"),
        "the error must name the malformed SKI"
    );
}

/// Round-10 review: the SAN check was only "non-empty and <=253". A NUL
/// byte was encoded verbatim into the dNSName; every length-aware consumer
/// measured (openssl `-checkhost`, Python `ssl.match_hostname`, Node
/// `checkHost`) then reports the name as matching nothing, and a C-string
/// consumer may truncate at it. Spaces were passed through and a bare dot
/// issued: all signed without error. Round-11 added the RFC label rules
/// (<=63 octets, no leading/trailing hyphen) and pinned the single leading
/// wildcard.
#[test]
fn a_san_that_is_not_a_dns_name_is_refused() {
    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=bad-san,O=Celestia").expect("dn");
    for san in [
        "evil\0.example.com",    // NUL: encoded verbatim; matches nothing
        "exa mple.com",          // space
        "a..b",                  // empty label
        "a.",                    // trailing dot (empty label)
        ".a",                    // leading dot (empty label)
        "naive.example\u{00e9}", // non-ASCII (IA5 violation)
        // RFC 1035 2.3.4 / RFC 1123 2.1: a label is at most 63 octets and
        // may not begin or end with a hyphen.
        &format!("{}.example", "a".repeat(64)),
        "trailing-hyphen-.internal",
        "-leading.example.com",
        "*",   // bare wildcard covers nothing
        "*.*", // wildcard may only be the leftmost label
    ] {
        let r = issue(
            &key,
            &dn,
            None,
            &IssueRequest {
                subject: dn.clone(),
                subject_public_key: key.verifying_key(),
                purpose: Purpose::Tls,
                sans: vec![san.to_string()],
                ttl_secs: 3600,
                not_before_offset_secs: 0,
                serial: SerialNumber::from(101u8),
                self_signed: true,
            },
        );
        let msg = match r {
            Err(e) => format!("{e}"),
            Ok(_) => panic!("SAN {san:?} must be refused"),
        };
        assert!(
            msg.contains("not a valid DNS name"),
            "SAN {san:?} must be refused as a non-DNS name, got: {msg}"
        );
    }
    // And the LDH alphabet itself still issues.
    let ok = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec!["node-1.internal".to_string()],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(102u8),
            self_signed: true,
        },
    );
    assert!(ok.is_ok(), "a plain LDH name must still be accepted");
    // A single leading wildcard label is accepted (RFC 6125 6.4.3) —
    // internal services request wildcard leaves routinely (round-11, S1).
    let wild = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec!["*.svc.example.com".to_string()],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(103u8),
            self_signed: true,
        },
    );
    assert!(
        wild.is_ok(),
        "a leading wildcard must be accepted: {:?}",
        wild.map(|_| ())
    );
    // But a wildcard anywhere except the leftmost label is refused.
    let mid = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec!["a.*.b".to_string()],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(104u8),
            self_signed: true,
        },
    );
    assert!(mid.is_err(), "a non-leftmost wildcard must be refused");
}

/// An issuer with NO BasicConstraints extension must be REFUSED as a CA.
///
/// RFC 5280 4.2.1.9 says a CA certificate MUST include BasicConstraints with
/// `cA = TRUE`, so an absent extension is "not a CA", not "unconstrained".
/// `verify_chain_at` reads the extension with `.ok().flatten().is_some_and(..)`,
/// which is fail-closed - but closing-round review found that flipping it to
/// `is_none_or` (absent => CA) left all 41 tests green, because the only CA
/// fixtures always carry the extension. This test builds an issuer that
/// genuinely has none, so the absent case is pinned.
#[test]
fn an_issuer_without_a_basicconstraints_extension_is_not_a_ca() {
    use der::asn1::OctetString;
    use x509_cert::{
        builder::{Builder as _, CertificateBuilder, Profile},
        ext::{
            pkix::{AuthorityKeyIdentifier, KeyUsage, KeyUsages, SubjectKeyIdentifier},
            Extension, ToExtension as _,
        },
        spki::SubjectPublicKeyInfoRef,
        Certificate, TbsCertificate,
    };

    // No BasicConstraints, but everything else a CA needs, so the ONLY
    // reason this can be refused is the missing extension.
    struct NoBasicConstraints {
        subject: x509_cert::name::Name,
        issuer: x509_cert::name::Name,
        issuer_ski: Option<OctetString>,
    }
    impl Profile for NoBasicConstraints {
        fn get_subject(&self) -> x509_cert::name::Name {
            self.subject.clone()
        }
        fn get_issuer(&self, _s: &x509_cert::name::Name) -> x509_cert::name::Name {
            self.issuer.clone()
        }
        fn build_extensions(
            &self,
            spk: SubjectPublicKeyInfoRef<'_>,
            issuer_spk: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            let mut exts = Vec::new();
            let ski = SubjectKeyIdentifier::try_from(spk)?;
            exts.push(SubjectKeyIdentifier(ski.0.clone()).to_extension(tbs.subject(), &exts)?);
            let issuer_ski = match &self.issuer_ski {
                Some(s) => s.clone(),
                None => SubjectKeyIdentifier::try_from(issuer_spk)?.0.clone(),
            };
            exts.push(
                AuthorityKeyIdentifier {
                    key_identifier: Some(issuer_ski),
                    ..Default::default()
                }
                .to_extension(tbs.subject(), &exts)?,
            );
            exts.push(
                KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                    .to_extension(tbs.subject(), &exts)?,
            );
            Ok(exts)
        }
    }

    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=no-bc,O=Celestia").expect("dn");
    let name = dn.as_name().clone();
    let spki = spki::SubjectPublicKeyInfoOwned::from_key(&key.verifying_key()).expect("spki");
    let ca: Certificate = CertificateBuilder::new(
        NoBasicConstraints {
            subject: name.clone(),
            issuer: name.clone(),
            issuer_ski: None,
        },
        SerialNumber::from(71u8),
        x509_cert::time::Validity::from_now(std::time::Duration::from_secs(86400))
            .expect("validity"),
        spki,
    )
    .expect("builder")
    .build::<_, p256::ecdsa::DerSignature>(&key)
    .expect("ca");
    // Sanity: the extension really is absent.
    assert!(ca
        .tbs_certificate()
        .get_extension::<x509_cert::ext::pkix::BasicConstraints>()
        .ok()
        .flatten()
        .is_none());

    let (_c, ca_ski) = ca
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("SKI");
    let leaf = issue(
        &key,
        &dn,
        Some(ca_ski.0.clone()),
        &IssueRequest {
            subject: DistinguishedName::parse("CN=under-no-bc,O=Celestia").expect("dn"),
            subject_public_key: SigningKey::generate(KeyType::P256).verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(72u8),
            self_signed: false,
        },
    )
    .expect("leaf");
    assert!(
        matches!(
            verify_chain(&leaf.cert, &ca),
            Err(VerificationError::IssuerNotCa)
        ),
        "an issuer with no BasicConstraints must be refused, not treated as a CA"
    );
}

/// The whole-name 253-octet cap is a check of its own, not a side effect of
/// the 63-octet label rule.
///
/// Closing-round review found `an_overlong_san_is_refused` uses a single
/// 254-octet label, which the label rule rejects first - so disabling the
/// `san.len() > 253` arm entirely left all 41 tests green. This case stays
/// under the label limit on every label and only the whole-name cap can
/// reject it.
#[test]
fn an_overlong_multi_label_san_is_refused_by_the_whole_name_cap() {
    let root = Issuer::new_root("CN=long-name,O=Celestia", KeyType::P256).expect("root");
    // 4 x 63 + 3 dots = 255 octets: every label is legal, the name is not.
    let long = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63)
    );
    assert_eq!(long.len(), 255);
    assert!(
        root.issue_leaf("CN=x", vec![long], None).is_err(),
        "a 255-octet DNS name must be refused by the whole-name cap"
    );
    // 63+63+63+62 + 3 dots = 254: one octet over the cap. Anchored separately so
    // the boundary itself is pinned - loosening the check to `> 254` leaves
    // the 255 case above green while a 254-octet name gets signed (a racer
    // reviewer measured exactly that against a mutated binary).
    let just_over = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    assert_eq!(just_over.len(), 254);
    assert!(
        root.issue_leaf("CN=z", vec![just_over], None).is_err(),
        "a 254-octet DNS name is one octet over the cap and must be refused"
    );
    // 3 x 63 + 3 dots + 61 = 253 octets: the longest legal name, accepted.
    let at_cap = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(at_cap.len(), 253);
    root.issue_leaf("CN=y", vec![at_cap], None)
        .expect("a 253-octet DNS name is the legal maximum");
}

/// An issuer with no SKI extension falls back to the SHA-1 of its SPKI for
/// the leaf's AKI.
///
/// Closing-round review found this fallback arm unpinned: replacing it with a
/// constant left all 41 tests green. The fallback is reachable in production -
/// `Issuer::from_pem` may load an external root that carries no SKI.
#[test]
fn an_issuer_with_no_ski_falls_back_to_the_spki_hash() {
    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=no-ski,O=Celestia").expect("dn");
    // issuer_ski = None drives the fallback arm.
    let root = issue(
        &key,
        &dn,
        None,
        &IssueRequest {
            subject: dn.clone(),
            subject_public_key: key.verifying_key(),
            purpose: Purpose::Ca,
            sans: vec![],
            ttl_secs: 86400,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(81u8),
            self_signed: true,
        },
    )
    .expect("root");

    let leaf_key = SigningKey::generate(KeyType::P256);
    let leaf = issue(
        &key,
        &dn,
        None, // <- no issuer SKI: the fallback must hash the SPKI
        &IssueRequest {
            subject: DistinguishedName::parse("CN=under-no-ski,O=Celestia").expect("dn"),
            subject_public_key: leaf_key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(82u8),
            self_signed: false,
        },
    )
    .expect("leaf");

    let (_c, aki) = leaf
        .cert
        .tbs_certificate()
        .get_extension::<AuthorityKeyIdentifier>()
        .expect("decodable")
        .expect("AKI");
    let aki_kid = aki
        .key_identifier
        .as_ref()
        .expect("AKI carries a key identifier")
        .as_bytes();
    // The root's own SKI is exactly the method-1 SPKI hash, so the fallback
    // must reproduce it.
    let (_c2, root_ski) = root
        .cert
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("SKI");
    assert_eq!(
        aki_kid,
        root_ski.0.as_bytes(),
        "with no issuer SKI the AKI must be the SPKI hash, not a constant"
    );
}

/// MUT:pki-malformed-basicconstraints-fail-closed — an issuer certificate whose
/// BasicConstraints extension (2.5.29.19) is present but undecodable must be
/// refused with `MalformedExtension`, never flattened to `IssuerNotCa` via
/// `.ok()`.
#[test]
fn a_malformed_issuer_basicconstraints_is_refused() {
    use x509_cert::{
        builder::{Builder as _, CertificateBuilder, Profile},
        ext::{
            pkix::{KeyUsage, KeyUsages, SubjectKeyIdentifier},
            Extension, ToExtension as _,
        },
        spki::SubjectPublicKeyInfoRef,
        Certificate, TbsCertificate,
    };

    struct BadBcProfile {
        subject: x509_cert::name::Name,
    }
    impl Profile for BadBcProfile {
        fn get_subject(&self) -> x509_cert::name::Name {
            self.subject.clone()
        }
        fn get_issuer(&self, s: &x509_cert::name::Name) -> x509_cert::name::Name {
            s.clone()
        }
        fn build_extensions(
            &self,
            spk: SubjectPublicKeyInfoRef<'_>,
            _issuer_spk: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            let mut exts = Vec::new();
            let ski = SubjectKeyIdentifier::try_from(spk)?;
            exts.push(SubjectKeyIdentifier(ski.0.clone()).to_extension(tbs.subject(), &exts)?);
            exts.push(
                KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                    .to_extension(tbs.subject(), &exts)?,
            );
            // BasicConstraints OID (2.5.29.19) with a NULL tag where a SEQUENCE
            // belongs: present but undecodable.
            exts.push(Extension {
                extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.19"),
                critical: true,
                extn_value: der::asn1::OctetString::new([0x05u8, 0x00]).expect("octet string"),
            });
            Ok(exts)
        }
    }

    let key = SigningKey::generate(KeyType::P256);
    let dn = DistinguishedName::parse("CN=bad-bc,O=Celestia").expect("dn");
    let spki = spki::SubjectPublicKeyInfoOwned::from_key(&key.verifying_key()).expect("spki");
    let bad: Certificate = CertificateBuilder::new(
        BadBcProfile {
            subject: dn.as_name().clone(),
        },
        SerialNumber::from(131u8),
        x509_cert::time::Validity::from_now(std::time::Duration::from_secs(86400))
            .expect("validity"),
        spki,
    )
    .expect("builder")
    .build::<_, p256::ecdsa::DerSignature>(&key)
    .expect("ca");

    assert!(
        bad.tbs_certificate()
            .get_extension::<x509_cert::ext::pkix::BasicConstraints>()
            .is_err(),
        "the fixture's BasicConstraints must be undecodable"
    );

    let (_c, ca_ski) = bad
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("SKI");
    let leaf_key = SigningKey::generate(KeyType::P256);
    let leaf = issue(
        &key,
        &dn,
        Some(ca_ski.0.clone()),
        &IssueRequest {
            subject: DistinguishedName::parse("CN=under-bad-bc,O=Celestia").expect("dn"),
            subject_public_key: leaf_key.verifying_key(),
            purpose: Purpose::Tls,
            sans: vec![],
            ttl_secs: 3600,
            not_before_offset_secs: 0,
            serial: SerialNumber::from(132u8),
            self_signed: false,
        },
    )
    .expect("leaf");

    assert!(
        matches!(
            verify_chain(&leaf.cert, &bad),
            Err(VerificationError::MalformedExtension)
        ),
        "a malformed BasicConstraints must return MalformedExtension, not IssuerNotCa"
    );

    // Issuer::from_pem must also refuse an issuer cert with malformed
    // BasicConstraints.
    use der::EncodePem as _;
    let key_pem = key.to_pkcs8_pem().expect("key pem");
    let bad_pem = bad.to_pem(der::pem::LineEnding::LF).expect("pem");
    assert!(
        matches!(
            Issuer::from_pem(&key_pem, &bad_pem),
            Err(CaError::MalformedExtension)
        ),
        "Issuer::from_pem must refuse malformed BasicConstraints"
    );
}

/// MUT:pki-from-pem-requires-ca — `Issuer::from_pem` must refuse a non-CA
/// leaf certificate even when the private key matches its SPKI.
#[test]
fn issuer_from_pem_refuses_non_ca_certificate() {
    let root = Issuer::new_root("CN=real-ca,O=Celestia", KeyType::P256).expect("root");
    let leaf = root
        .issue_leaf(
            "CN=leaf-not-ca,O=Celestia",
            vec!["leaf.internal".into()],
            None,
        )
        .expect("leaf");
    let leaf_key_pem = leaf.key.to_pkcs8_pem().expect("leaf key pem");
    let leaf_cert_pem = leaf.cert.to_pem().expect("leaf cert pem");

    assert!(
        matches!(
            Issuer::from_pem(&leaf_key_pem, &leaf_cert_pem),
            Err(CaError::NotACa)
        ),
        "Issuer::from_pem must refuse a non-CA certificate"
    );
}

/// MUT:pki-signature-algorithm-pinned — `verify_chain_at` must refuse a
/// certificate whose declared signatureAlgorithm disagrees with the algorithm
/// verified (e.g. a genuinely signed leaf declaring ecdsa-with-SHA1 instead of
/// ecdsa-with-SHA256, where the raw ECDSA math over SHA-256 still holds).
#[test]
fn mismatched_signature_algorithm_oid_is_refused() {
    use x509_cert::{
        builder::{Builder as _, CertificateBuilder, Profile},
        ext::{
            pkix::{
                AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier,
            },
            Extension, ToExtension as _,
        },
        spki::SubjectPublicKeyInfoRef,
        TbsCertificate,
    };

    let root = Issuer::new_root("CN=alg-pin,O=Celestia", KeyType::P256).expect("root");
    let leaf = root
        .issue_leaf("CN=leaf.internal", vec!["leaf.internal".into()], None)
        .expect("leaf");
    verify_chain(&leaf.cert.cert, &root.certificate().cert).expect("baseline verifies");

    struct SimpleLeafProfile {
        subject: x509_cert::name::Name,
        issuer: x509_cert::name::Name,
        issuer_ski: der::asn1::OctetString,
    }
    impl Profile for SimpleLeafProfile {
        fn get_subject(&self) -> x509_cert::name::Name {
            self.subject.clone()
        }
        fn get_issuer(&self, _: &x509_cert::name::Name) -> x509_cert::name::Name {
            self.issuer.clone()
        }
        fn build_extensions(
            &self,
            spk: SubjectPublicKeyInfoRef<'_>,
            _: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            let mut exts = Vec::new();
            let ski = SubjectKeyIdentifier::try_from(spk)?;
            exts.push(SubjectKeyIdentifier(ski.0).to_extension(tbs.subject(), &exts)?);
            exts.push(
                AuthorityKeyIdentifier {
                    key_identifier: Some(self.issuer_ski.clone()),
                    ..Default::default()
                }
                .to_extension(tbs.subject(), &exts)?,
            );
            exts.push(
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_extension(tbs.subject(), &exts)?,
            );
            exts.push(
                KeyUsage(KeyUsages::DigitalSignature | KeyUsages::KeyEncipherment)
                    .to_extension(tbs.subject(), &exts)?,
            );
            Ok(exts)
        }
    }

    // Wrapper signer that genuinely signs TBS bytes with P-256/SHA-256 while
    // declaring ecdsa-with-SHA1 (1.2.840.10045.4.3.1) as the certificate OID.
    struct MislabelledSigner(SigningKey);
    impl signature::Keypair for MislabelledSigner {
        type VerifyingKey = PublicKey;
        fn verifying_key(&self) -> PublicKey {
            self.0.verifying_key()
        }
    }
    impl signature::Signer<p256::ecdsa::DerSignature> for MislabelledSigner {
        fn try_sign(&self, msg: &[u8]) -> signature::Result<p256::ecdsa::DerSignature> {
            self.0.try_sign(msg)
        }
    }
    impl spki::DynSignatureAlgorithmIdentifier for MislabelledSigner {
        fn signature_algorithm_identifier(&self) -> spki::Result<spki::AlgorithmIdentifierOwned> {
            Ok(spki::AlgorithmIdentifierOwned {
                oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.1"),
                parameters: None,
            })
        }
    }

    let (_c, root_ski) = root
        .certificate()
        .cert
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .expect("decodable")
        .expect("root SKI");
    let mislabelled = MislabelledSigner(root.key().clone());
    let leaf_key = SigningKey::generate(KeyType::P256);
    let profile = SimpleLeafProfile {
        subject: DistinguishedName::parse("CN=sha1-oid.internal")
            .expect("dn")
            .as_name()
            .clone(),
        issuer: root.certificate().cert.tbs_certificate().subject().clone(),
        issuer_ski: root_ski.0.clone(),
    };
    let forged = CertificateBuilder::new(
        profile,
        SerialNumber::from(141u8),
        x509_cert::time::Validity::from_now(std::time::Duration::from_secs(3600))
            .expect("validity"),
        spki::SubjectPublicKeyInfoOwned::from_key(&leaf_key.verifying_key()).expect("spki"),
    )
    .expect("builder")
    .build::<_, p256::ecdsa::DerSignature>(&mislabelled)
    .expect("sign forged");

    assert_eq!(
        forged.signature_algorithm().oid,
        const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.1")
    );
    assert_eq!(
        forged.tbs_certificate().signature().oid,
        const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.1")
    );
    assert!(
        matches!(
            verify_chain(&forged, &root.certificate().cert),
            Err(VerificationError::BadSignature)
        ),
        "a leaf declaring ecdsa-with-SHA1 must be refused even when ECDSA math holds"
    );

    // Raw DER parsing path also verifies cleanly for an honest certificate.
    let parsed_der =
        kirino_pki::x509::verify::parse_cert(&leaf.cert.der).expect("parse raw DER cert");
    verify_chain(&parsed_der, &root.certificate().cert).expect("DER-parsed leaf verifies");
}

/// MUT:pki-signing-key-debug-redacted — formatting SigningKey, Issuer, or
/// IssuedLeaf with Debug must never reveal the PKCS#8 private key material.
#[test]
fn signing_key_debug_is_redacted() {
    let root = Issuer::new_root("CN=debug-check,O=Celestia", KeyType::P256).expect("root");
    let leaf = root
        .issue_leaf("CN=debug-leaf.internal", vec![], None)
        .expect("leaf");

    let key_pem = root.key().to_pkcs8_pem().expect("pem");
    let key_b64_body = key_pem
        .lines()
        .find(|l| !l.starts_with("-----") && !l.is_empty())
        .expect("base64 key body");

    let key_dbg = format!("{:?}", root.key());
    let issuer_dbg = format!("{root:?}");
    let leaf_dbg = format!("{leaf:?}");
    for rendered in [&key_dbg, &issuer_dbg, &leaf_dbg] {
        assert!(
            rendered.contains("<redacted>"),
            "expected redaction: {rendered}"
        );
        assert!(
            !rendered.contains(key_b64_body),
            "Debug output must not contain private key bytes"
        );
        assert!(
            !rendered.contains("BEGIN PRIVATE KEY"),
            "Debug output must not contain PEM header"
        );
    }
}

/// MUT:pki-single-label-wildcard-refused — single-label DNS names and
/// single-label wildcards must be refused with BadSan.
#[test]
fn single_label_and_shallow_wildcard_sans_are_refused() {
    let root = Issuer::new_root("CN=wild-check,O=Celestia", KeyType::P256).expect("root");
    for bad in ["*.com", "*.internal", "*.", "localhost"] {
        let err = root
            .issue_leaf("CN=x", vec![bad.to_string()], None)
            .expect_err(&format!("SAN {bad:?} must be refused"));
        assert!(
            matches!(err, CaError::X509(kirino_pki::x509::Error::BadSan(_))),
            "expected BadSan for {bad:?}, got {err:?}"
        );
    }
    // Two-label wildcard (*.a.b has 2 labels after *.) and multi-label wildcard succeed.
    root.issue_leaf(
        "CN=ok",
        vec!["*.a.b".to_string(), "*.svc.example.com".to_string()],
        None,
    )
    .expect("multi-label wildcard must succeed");
}
