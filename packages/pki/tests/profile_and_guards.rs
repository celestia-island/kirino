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
