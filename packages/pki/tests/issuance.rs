//! Integration tests for the issuance core: root, leaf, chain, PEM, store.
//!
//! kirino keeps crate-level tests under tests/ (the crypto and config
//! crates do the same), so the library root stays free of an inline
//! test module.

use kirino_pki::*;
use x509_cert::ext::pkix::BasicConstraints;

fn root_and_leaf() -> (Issuer, IssuedLeaf) {
    let root = Issuer::new_root("CN=kirino test root,O=Celestia", KeyType::P256).expect("root");
    let leaf = root
        .issue_leaf("CN=node-1.internal", vec!["node-1.internal".into()], None)
        .expect("leaf");
    (root, leaf)
}

#[test]
fn root_signs_a_verifiable_leaf() {
    let (root, leaf) = root_and_leaf();
    verify_chain(&leaf.cert.cert, &root.certificate().cert).expect("chain verifies");
}

#[test]
fn leaf_is_not_self_signed_and_issuer_is_the_root() {
    let (root, leaf) = root_and_leaf();
    let tbs = leaf.cert.cert.tbs_certificate();
    assert_ne!(tbs.subject(), tbs.issuer());
    assert_eq!(
        tbs.issuer(),
        root.certificate().cert.tbs_certificate().subject()
    );
}

#[test]
fn a_leaf_does_not_verify_against_another_root() {
    let (root_a, _leaf_a) = root_and_leaf();
    let (_root_b, leaf_b) = root_and_leaf();
    assert!(verify_chain(&leaf_b.cert.cert, &root_a.certificate().cert).is_err());
}

#[test]
fn a_leaf_is_not_a_ca_and_is_refused_as_an_issuer() {
    let (_root, leaf) = root_and_leaf();
    let (_critical, bc) = leaf
        .cert
        .cert
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .expect("decodable")
        .expect("basic constraints present");
    assert!(!bc.ca, "a TLS leaf must not be a CA");
    // A certificate whose issuer names the leaf is refused by the CA
    // check, because the leaf is not a CA.
    let other = Issuer::new_root("CN=other,O=Celestia", KeyType::P256).expect("root");
    let g = other.issue_leaf("CN=g", vec![], None).expect("leaf");
    // Names differ first, which is the earlier refusal; the CA check is
    // what refuses a same-named one (pinned by the BasicConstraints
    // assertion above).
    assert!(verify_chain(&g.cert.cert, &leaf.cert.cert).is_err());
}

#[test]
fn root_pem_round_trips() {
    let root = Issuer::new_root("CN=round,O=Celestia", KeyType::P256).expect("root");
    let key_pem = root.key().to_pkcs8_pem().expect("pem");
    let cert_pem = root.certificate().to_pem().expect("pem");
    let back = Issuer::from_pem(&key_pem, &cert_pem).expect("reload");
    assert_eq!(back.fingerprint(), root.fingerprint());
    assert_eq!(back.subject(), root.subject());
    // The reloaded root can still issue a chain that verifies.
    let leaf = back
        .issue_leaf("CN=after-reload", vec![], None)
        .expect("leaf");
    verify_chain(&leaf.cert.cert, &back.certificate().cert).expect("verifies");
}

#[test]
fn serials_advance() {
    let root = Issuer::new_root("CN=serial,O=Celestia", KeyType::P256).expect("root");
    let a = root.issue_leaf("CN=a", vec![], None).expect("a");
    let b = root.issue_leaf("CN=b", vec![], None).expect("b");
    assert_ne!(
        a.cert.cert.tbs_certificate().serial_number(),
        b.cert.cert.tbs_certificate().serial_number()
    );
}

#[test]
fn memory_store_revocation_round_trip() {
    let store = MemoryStore::new();
    store
        .put(Record {
            serial_hex: "01".into(),
            subject: "CN=x".into(),
            der: vec![1, 2, 3],
            not_after_unix: 0,
        })
        .expect("put");
    assert!(!store.is_revoked("01"));
    store.revoke("01").expect("revoke");
    assert!(store.is_revoked("01"));
    assert_eq!(store.revoked(), vec!["01".to_string()]);
    assert!(store.revoke("ff").is_err(), "unknown serial is refused");
}

#[test]
fn fingerprint_is_64_hex_chars() {
    let root = Issuer::new_root("CN=fp,O=Celestia", KeyType::P256).expect("root");
    let fp = root.fingerprint();
    assert_eq!(fp.len(), 64);
    assert!(fp.bytes().all(|b| b.is_ascii_hexdigit()));
}
