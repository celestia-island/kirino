//! End-to-end tests for the kirino-pki command line.
//!
//! The CLI's output contract (what it prints, what exit code it returns) is a
//! claim the PR body makes, so it has a test that runs the real binary.
//! `CARGO_BIN_EXE_<name>` is set by cargo test for the crate's own binaries;
//! no extra dev-dependency is needed.

use std::{fs, path::Path, process::Command};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kirino-pki"))
}

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("kirino-pki-cli-test-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).expect("temp dir");
    d
}

struct Out {
    stdout: String,
    stderr: String,
    code: i32,
}

fn run(args: &[&str]) -> Out {
    let o = bin().args(args).output().expect("spawn kirino-pki");
    Out {
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        code: o.status.code().unwrap_or(-1),
    }
}

#[cfg(unix)]
fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    fs::metadata(p).expect("stat").permissions().mode() & 0o777
}
#[cfg(not(unix))]
fn mode_of(_p: &Path) -> u32 {
    0o600
}

fn root(dir: &Path, cn: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let o = run(&["root", "--cn", cn, "--out-dir", dir.to_str().unwrap()]);
    assert_eq!(o.code, 0, "root failed: {}", o.stderr);
    (dir.join("root-key.pem"), dir.join("root-cert.pem"))
}

#[test]
fn root_writes_key_and_cert_and_prints_a_fingerprint() {
    let d = tmp("root");
    let (k, c) = root(&d, "CN=cli test root,O=Celestia");
    assert!(k.exists() && c.exists(), "both files must be written");
    let key = fs::read_to_string(&k).expect("key pem");
    assert!(
        key.starts_with("-----BEGIN PRIVATE KEY-----"),
        "PKCS#8 PEM, got: {key}"
    );
    let cert = fs::read_to_string(&c).expect("cert pem");
    assert!(cert.contains("-----BEGIN CERTIFICATE-----"));
    // Private key files are 0600 regardless of umask (round-2 review, S2-D).
    assert_eq!(mode_of(&k), 0o600, "root-key.pem must be 0600");
    // The fingerprint line is a documented output: sha256 = 64 hex chars.
    let o = run(&[
        "root",
        "--cn",
        "CN=again",
        "--out-dir",
        d.join("second").to_str().unwrap(),
    ]);
    let fp = o
        .stderr
        .lines()
        .find(|l| l.contains("fingerprint"))
        .and_then(|l| l.rsplit(':').next())
        .map(str::trim)
        .expect("a fingerprint line");
    assert_eq!(fp.len(), 64, "sha256 hex");
    assert!(fp.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn root_refuses_to_overwrite_an_existing_root() {
    let d = tmp("overwrite");
    let (_k, _c) = root(&d, "CN=first");
    let o = run(&[
        "root",
        "--cn",
        "CN=second",
        "--out-dir",
        d.to_str().unwrap(),
    ]);
    assert_eq!(
        o.code, 1,
        "a second root in the same dir must exit non-zero"
    );
    assert!(
        o.stderr.contains("refusing to overwrite"),
        "stderr: {}",
        o.stderr
    );
    // And the first root is untouched.
    let cert = fs::read_to_string(d.join("root-cert.pem")).expect("cert");
    assert!(cert.contains("-----BEGIN CERTIFICATE-----"));
}

#[cfg(unix)]
#[test]
fn a_dangling_symlink_in_the_out_dir_is_not_followed() {
    // round-3 review: the overwrite guard used follows symlinks, so a
    // dangling root-key.pem could aim the private key anywhere. It must be
    // refused, and nothing may appear where the link points.
    let d = tmp("symlink");
    fs::create_dir_all(&d).expect("dir");
    let elsewhere = d.join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("elsewhere");
    std::os::unix::fs::symlink(elsewhere.join("PWNED.pem"), d.join("root-key.pem"))
        .expect("symlink");
    let o = run(&["root", "--cn", "CN=x", "--out-dir", d.to_str().unwrap()]);
    assert_eq!(o.code, 1, "a dangling symlink must still count as taken");
    assert!(
        o.stderr.contains("refusing to overwrite"),
        "stderr: {}",
        o.stderr
    );
    assert!(
        !elsewhere.join("PWNED.pem").exists(),
        "nothing may be written through the link"
    );
}

#[test]
fn issue_then_verify_ok_then_verify_against_another_root_fails() {
    let d = tmp("issue");
    let (k, c) = root(&d, "CN=issuer,O=Celestia");
    let leaf_dir = d.join("leaf");
    let o = run(&[
        "issue",
        "--root-key",
        k.to_str().unwrap(),
        "--root-cert",
        c.to_str().unwrap(),
        "--cn",
        "CN=node-1.internal",
        "--san",
        "node-1.internal",
        "--out-dir",
        leaf_dir.to_str().unwrap(),
    ]);
    assert_eq!(o.code, 0, "issue failed: {}", o.stderr);
    let leaf = leaf_dir.join("leaf-cert.pem");
    assert!(leaf.exists(), "leaf written");
    // The leaf's private key is written too, and only the owner can read it
    // (round-2 review, S1-B / S2-D).
    let leaf_key = leaf_dir.join("leaf-key.pem");
    assert!(
        leaf_key.exists(),
        "leaf-key.pem must be written alongside the cert"
    );
    assert_eq!(mode_of(&leaf_key), 0o600, "leaf-key.pem must be 0600");
    let key_pem = fs::read_to_string(&leaf_key).expect("leaf key pem");
    assert!(key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));

    // Good chain: prints OK, exit 0.
    let good = run(&[
        "verify",
        "--leaf",
        leaf.to_str().unwrap(),
        "--root",
        c.to_str().unwrap(),
    ]);
    assert_eq!(good.code, 0, "verify should pass: {}", good.stderr);
    assert_eq!(good.stdout.trim(), "OK");

    // Wrong root: non-zero exit and a FAILED line naming the reason.
    let other = d.join("other");
    let (_, other_cert) = root(&other, "CN=someone else");
    let bad = run(&[
        "verify",
        "--leaf",
        leaf.to_str().unwrap(),
        "--root",
        other_cert.to_str().unwrap(),
    ]);
    assert_eq!(bad.code, 1, "a wrong root must exit non-zero");
    assert!(bad.stderr.contains("FAILED"), "stderr: {}", bad.stderr);
}

#[cfg(unix)]
#[test]
fn issue_refuses_to_overwrite_or_follow_a_symlink_in_its_out_dir() {
    // round-4 review: the issue path's overwrite/symlink guard had no test.
    let d = tmp("issue-guard");
    let (k, c) = root(&d, "CN=g");
    let out = d.join("leaf");
    fs::create_dir_all(&out).expect("out");
    std::os::unix::fs::symlink(d.join("PWNED-key.pem"), out.join("leaf-key.pem")).expect("symlink");
    let o = run(&[
        "issue",
        "--root-key",
        k.to_str().unwrap(),
        "--root-cert",
        c.to_str().unwrap(),
        "--cn",
        "CN=x",
        "--out-dir",
        out.to_str().unwrap(),
    ]);
    assert_eq!(o.code, 1, "a dangling symlink in --out-dir must be refused");
    assert!(
        o.stderr.contains("refusing to overwrite"),
        "stderr: {}",
        o.stderr
    );
    assert!(
        !d.join("PWNED-key.pem").exists(),
        "nothing may be written through the link"
    );
}

#[test]
fn the_leaf_key_written_by_issue_matches_the_certificate() {
    // round-4 review: the returned key had no test binding it to the cert.
    let d = tmp("pair");
    let (k, c) = root(&d, "CN=p");
    let out = d.join("leaf");
    run(&[
        "issue",
        "--root-key",
        k.to_str().unwrap(),
        "--root-cert",
        c.to_str().unwrap(),
        "--cn",
        "CN=pair.internal",
        "--out-dir",
        out.to_str().unwrap(),
    ]);
    let key_pem = fs::read_to_string(out.join("leaf-key.pem")).expect("leaf key");
    let cert_pem = fs::read_to_string(out.join("leaf-cert.pem")).expect("leaf cert");
    use der::Encode as _;
    use spki::EncodePublicKey as _;
    // Derive the verifying key from the PEM and compare it to the cert's SPKI.
    let key = kirino_pki::SigningKey::from_pkcs8_pem(&key_pem).expect("load key");
    let cert = kirino_pki::x509::verify::parse_cert(cert_pem.as_bytes()).expect("parse cert");
    let cert_spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("spki");
    let key_spki = key
        .verifying_key()
        .to_public_key_der()
        .expect("spki")
        .as_bytes()
        .to_vec();
    assert_eq!(
        cert_spki, key_spki,
        "leaf-key.pem must be the key leaf-cert.pem names"
    );
}

#[test]
fn issue_without_an_out_dir_is_refused_by_clap() {
    // The private key must never go to stdout (it would land in logs), so
    // --out-dir is required. That is a clap-level refusal, not a runtime
    // check, so it needs its own pin (round-5 review, M20).
    let d = tmp("no-outdir");
    let (k, c) = root(&d, "CN=n");
    let o = run(&[
        "issue",
        "--root-key",
        k.to_str().unwrap(),
        "--root-cert",
        c.to_str().unwrap(),
        "--cn",
        "CN=x",
    ]);
    assert_eq!(o.code, 2, "a missing --out-dir must be a clap usage error");
    assert!(
        o.stderr.contains("--out-dir"),
        "stderr must name the missing flag: {}",
        o.stderr
    );
    // Nothing was written to stdout: no certificate, and certainly no key.
    assert!(
        o.stdout.trim().is_empty(),
        "stdout must stay empty, got: {}",
        o.stdout
    );
}

#[test]
fn an_over_long_ttl_is_refused_without_panicking() {
    // A TTL near u64::MAX overflows SystemTime inside the certificate
    // builder; the CLI must turn that into an error, not a panic
    // (round-5 review, M24). rc=101 would mean a panic escaped.
    let d = tmp("ttl");
    let (k, c) = root(&d, "CN=t");
    for ttl in ["18446744073709551615", "3153600001"] {
        let o = run(&[
            "issue",
            "--root-key",
            k.to_str().unwrap(),
            "--root-cert",
            c.to_str().unwrap(),
            "--cn",
            "CN=x",
            "--ttl-secs",
            ttl,
            "--out-dir",
            d.join(format!("big{ttl}")).to_str().unwrap(),
        ]);
        assert_eq!(
            o.code, 1,
            "--ttl-secs {ttl} must exit 1, not panic (101): {}",
            o.stderr
        );
        assert!(
            o.stderr.contains("ceiling"),
            "stderr must name the ceiling: {}",
            o.stderr
        );
        assert!(
            !o.stderr.contains("panicked"),
            "must not panic: {}",
            o.stderr
        );
    }
    // The boundary itself is accepted.
    let ok = run(&[
        "issue",
        "--root-key",
        k.to_str().unwrap(),
        "--root-cert",
        c.to_str().unwrap(),
        "--cn",
        "CN=ok",
        "--ttl-secs",
        "3153600000",
        "--out-dir",
        d.join("edge").to_str().unwrap(),
    ]);
    assert_eq!(
        ok.code, 0,
        "the ceiling itself must be accepted: {}",
        ok.stderr
    );
}

#[test]
fn inspect_prints_json_with_subject_issuer_and_serial() {
    let d = tmp("inspect");
    let (k, c) = root(&d, "CN=issuer,O=Celestia");
    let leaf_dir = d.join("leaf");
    run(&[
        "issue",
        "--root-key",
        k.to_str().unwrap(),
        "--root-cert",
        c.to_str().unwrap(),
        "--cn",
        "CN=inspect.internal",
        "--out-dir",
        leaf_dir.to_str().unwrap(),
    ]);
    let o = run(&["inspect", leaf_dir.join("leaf-cert.pem").to_str().unwrap()]);
    assert_eq!(o.code, 0);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).expect("inspect prints JSON");
    assert_eq!(v["subject"], "CN=inspect.internal");
    assert_eq!(v["issuer"], "CN=issuer,O=Celestia");
    assert!(v["serial_hex"].as_str().is_some_and(|s| !s.is_empty()));
}

#[test]
fn a_mismatched_key_and_cert_are_refused_at_load() {
    // Two roots, then cross the key of one with the cert of the other: the
    // library must refuse the pair rather than issue leaves that verify
    // against neither root (round-1 review, S2).
    let d = tmp("mismatch");
    let (ka, _ca) = root(&d.join("a"), "CN=a");
    let (_kb, cb) = root(&d.join("b"), "CN=b");
    let o = run(&[
        "issue",
        "--root-key",
        ka.to_str().unwrap(),
        "--root-cert",
        cb.to_str().unwrap(),
        "--cn",
        "CN=x",
        "--out-dir",
        d.join("leaf").to_str().unwrap(),
    ]);
    assert_eq!(o.code, 1, "a mismatched key/cert pair must be refused");
    assert!(o.stderr.contains("does not match"), "stderr: {}", o.stderr);
}

#[test]
fn two_cli_invocations_do_not_reuse_a_serial() {
    // Regression for the first cut's S1: the CLI reloads the root from PEM on
    // every call, and a counter-based serial restarted at 1 each time.
    let d = tmp("serial");
    let (k, c) = root(&d, "CN=serial,O=Celestia");
    let serial_of = |tag: &str| -> String {
        let ld = d.join(tag);
        run(&[
            "issue",
            "--root-key",
            k.to_str().unwrap(),
            "--root-cert",
            c.to_str().unwrap(),
            "--cn",
            "CN=serial.internal",
            "--out-dir",
            ld.to_str().unwrap(),
        ]);
        let o = run(&["inspect", ld.join("leaf-cert.pem").to_str().unwrap()]);
        let v: serde_json::Value = serde_json::from_str(&o.stdout).expect("json");
        v["serial_hex"].as_str().unwrap().to_string()
    };
    let a = serial_of("a");
    let b = serial_of("b");
    assert_ne!(
        a, b,
        "two separate CLI invocations must not mint the same serial"
    );
}

#[test]
fn issue_refuses_a_non_ca_root_cert() {
    let d = tmp("non-ca-root");
    let (k, c) = root(&d, "CN=real-root,O=Celestia");
    let leaf_dir = d.join("leaf1");
    let first = run(&[
        "issue",
        "--root-key",
        k.to_str().unwrap(),
        "--root-cert",
        c.to_str().unwrap(),
        "--cn",
        "CN=leaf-as-fake-ca.internal",
        "--out-dir",
        leaf_dir.to_str().unwrap(),
    ]);
    assert_eq!(first.code, 0, "first leaf failed: {}", first.stderr);

    // Passing the issued non-CA leaf cert + its key as --root-cert/--root-key
    // must be refused by Issuer::from_pem rather than minting an unverifiable cert.
    let second = run(&[
        "issue",
        "--root-key",
        leaf_dir.join("leaf-key.pem").to_str().unwrap(),
        "--root-cert",
        leaf_dir.join("leaf-cert.pem").to_str().unwrap(),
        "--cn",
        "CN=broken.internal",
        "--out-dir",
        d.join("leaf2").to_str().unwrap(),
    ]);
    assert_eq!(second.code, 1, "non-CA issuer cert must be refused");
    assert!(
        second.stderr.contains("not a CA"),
        "stderr should name non-CA refusal: {}",
        second.stderr
    );
}

#[test]
fn inspect_and_verify_accept_der_encoded_certificate() {
    let d = tmp("inspect-der");
    let (k, c) = root(&d, "CN=der-root,O=Celestia");
    let pem = fs::read_to_string(&c).expect("read root pem");
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
        .collect();
    let der_bytes = decode_base64(&b64);
    let der_path = d.join("root-cert.der");
    fs::write(&der_path, &der_bytes).expect("write der");

    let o = run(&["inspect", der_path.to_str().unwrap()]);
    assert_eq!(o.code, 0, "inspect DER failed: {}", o.stderr);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).expect("json");
    assert_eq!(v["subject"], "CN=der-root,O=Celestia");

    // Also exercise `verify` on both DER leaf and DER root.
    let leaf_dir = d.join("leaf");
    let iss = run(&[
        "issue",
        "--root-key",
        k.to_str().unwrap(),
        "--root-cert",
        c.to_str().unwrap(),
        "--cn",
        "CN=der-leaf.internal",
        "--out-dir",
        leaf_dir.to_str().unwrap(),
    ]);
    assert_eq!(iss.code, 0, "issue failed: {}", iss.stderr);
    let leaf_pem = fs::read_to_string(leaf_dir.join("leaf-cert.pem")).expect("leaf pem");
    let leaf_b64: String = leaf_pem
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
        .collect();
    let leaf_der_path = d.join("leaf-cert.der");
    fs::write(&leaf_der_path, decode_base64(&leaf_b64)).expect("write leaf der");

    let ver = run(&[
        "verify",
        "--leaf",
        leaf_der_path.to_str().unwrap(),
        "--root",
        der_path.to_str().unwrap(),
    ]);
    assert_eq!(ver.code, 0, "verify DER failed: {}", ver.stderr);
    assert_eq!(ver.stdout.trim(), "OK");
}

fn decode_base64(input: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => panic!("unexpected base64 byte {b}"),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}
