//! kirino-pki: the openssl-shaped front end to the kirino-pki library.
//!
//!   kirino-pki root  --cn "CN=..." --out-dir <dir> [--curve p256]
//!   kirino-pki issue --root-key <pem> --root-cert <pem> --cn "CN=..." --out-dir <dir> [--san a.internal] [--ttl-secs N]
//!   kirino-pki inspect <cert.pem>
//!   kirino-pki verify --leaf <cert.pem> --root <cert.pem>

use std::{fs, path::PathBuf};
#[cfg(unix)]
use std::{fs::OpenOptions, io::Write as _, os::unix::fs::OpenOptionsExt as _};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use kirino_pki::{verify_chain, Issuer, KeyType, VerificationError};

#[derive(Parser)]
#[command(name = "kirino-pki", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new self-signed root: writes root-key.pem and root-cert.pem.
    Root {
        #[arg(long)]
        cn: String,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, value_enum, default_value_t = Curve::P256)]
        curve: Curve,
    },
    /// Issue a TLS leaf under an existing root.
    Issue {
        #[arg(long)]
        root_key: PathBuf,
        #[arg(long)]
        root_cert: PathBuf,
        #[arg(long)]
        cn: String,
        #[arg(long = "san")]
        sans: Vec<String>,
        #[arg(long)]
        ttl_secs: Option<u64>,
        /// Write the leaf key + cert here. Required: a certificate without
        /// its private key is unusable, and printing a key to stdout would
        /// leak it into logs.
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Print a certificate's subject, issuer, validity and serial as JSON.
    Inspect { cert: PathBuf },
    /// Verify that a leaf chains to a root.
    Verify {
        #[arg(long)]
        leaf: PathBuf,
        #[arg(long)]
        root: PathBuf,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Curve {
    /// ECDSA P-256 (ES256). Ed25519 and ML-DSA-65 arrive with the M2 line.
    P256,
}

impl From<Curve> for KeyType {
    fn from(c: Curve) -> Self {
        match c {
            Curve::P256 => KeyType::P256,
        }
    }
}

/// Write a private key so only the owner can read it, regardless of umask.
#[cfg(unix)]
fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        // `create_new` (O_EXCL) rather than `create`+`truncate`: the callers
        // already refuse a taken path with `symlink_metadata`, but that check
        // and this open are not atomic. A local attacker who can write the
        // output directory could otherwise drop a regular file (say 0666) in
        // between and have the key written into it - `mode(0o600)` only
        // applies to files this call creates. O_EXCL closes the window and is
        // what the "refusing to overwrite" contract actually promises
        // (closing-round review, S2).
        .create_new(true)
        .mode(0o600)
        // Never follow a symlink out of the output directory.
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Write a public file (a certificate) without following a symlink.
#[cfg(unix)]
fn write_public(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        // Same O_EXCL reasoning as `write_private`: the certificate path is
        // guarded by the same non-atomic pre-check, so create it exclusively
        // (closing-round review, S2).
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?
        .write_all(bytes)
        .with_context(|| format!("write {}", path.display()))
}

/// Non-unix fallback: no mode bit, but still refuse to follow a symlink.
#[cfg(not(unix))]
fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    // The same O_EXCL rule as the unix twin: pre-checking the path and then
    // writing leaves a window for something to be dropped in between, and on
    // this platform there is no mode bit to save the key afterwards. Windows
    // is the only target here and it honours `create_new` (a racer reviewer
    // flagged the asymmetric fix).
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?
        .write_all(bytes)
        .with_context(|| format!("write {}", path.display()))
}

#[cfg(not(unix))]
fn write_public(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    write_private(path, bytes)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Root { cn, out_dir, curve } => {
            fs::create_dir_all(&out_dir)
                .with_context(|| format!("create {}", out_dir.display()))?;
            // Never silently replace an existing root: leaves issued under
            // the old one stop verifying and the old key is gone (round-1
            // review, S2).
            for name in ["root-key.pem", "root-cert.pem"] {
                let p = out_dir.join(name);
                // symlink_metadata: a dangling symlink must still count as
                // taken, or the key gets written through it to wherever it
                // points (round-3 review).
                if std::fs::symlink_metadata(&p).is_ok() {
                    bail!(
                        "refusing to overwrite {} — pick another --out-dir",
                        p.display()
                    );
                }
            }
            let root = Issuer::new_root(&cn, curve.into())?;
            let key_pem = root.key().to_pkcs8_pem()?;
            write_private(&out_dir.join("root-key.pem"), key_pem.as_bytes())?;
            write_public(
                &out_dir.join("root-cert.pem"),
                root.certificate().to_pem()?.as_bytes(),
            )?;
            eprintln!("root fingerprint (sha256): {}", root.fingerprint());
            eprintln!(
                "wrote {} and {}",
                out_dir.join("root-key.pem").display(),
                out_dir.join("root-cert.pem").display()
            );
            Ok(())
        }
        Cmd::Issue {
            root_key,
            root_cert,
            cn,
            sans,
            ttl_secs,
            out_dir,
        } => {
            let key_pem = fs::read_to_string(&root_key)
                .with_context(|| format!("read {}", root_key.display()))?;
            let cert_pem = fs::read_to_string(&root_cert)
                .with_context(|| format!("read {}", root_cert.display()))?;
            let root = Issuer::from_pem(&key_pem, &cert_pem)?;
            // A TTL that overflows SystemTime would panic inside the
            // certificate builder; refuse it here with an error instead
            // (round-5 review). 100 years is far beyond any leaf we issue.
            const MAX_TTL_SECS: u64 = 100 * 365 * 24 * 3600;
            if let Some(t) = ttl_secs {
                if t > MAX_TTL_SECS {
                    bail!("--ttl-secs {t} is beyond the {MAX_TTL_SECS}s ceiling");
                }
            }
            let ttl = ttl_secs.map(std::time::Duration::from_secs);
            let leaf = root.issue_leaf(&cn, sans, ttl)?;
            let leaf_pem = leaf.cert.to_pem()?;
            fs::create_dir_all(&out_dir)?;
            for name in ["leaf-cert.pem", "leaf-key.pem"] {
                let p = out_dir.join(name);
                if std::fs::symlink_metadata(&p).is_ok() {
                    bail!(
                        "refusing to overwrite {} — pick another --out-dir",
                        p.display()
                    );
                }
            }
            write_public(&out_dir.join("leaf-cert.pem"), leaf_pem.as_bytes())?;
            let leaf_key_pem = leaf.key.to_pkcs8_pem()?;
            write_private(&out_dir.join("leaf-key.pem"), leaf_key_pem.as_bytes())?;
            eprintln!(
                "wrote {} and {}",
                out_dir.join("leaf-cert.pem").display(),
                out_dir.join("leaf-key.pem").display()
            );
            Ok(())
        }
        Cmd::Inspect { cert } => {
            let bytes = fs::read(&cert).with_context(|| format!("read {}", cert.display()))?;
            let c =
                kirino_pki::x509::verify::parse_cert(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
            let out = serde_json::json!({
                "subject": c.tbs_certificate().subject().to_string(),
                "issuer": c.tbs_certificate().issuer().to_string(),
                "not_before": c.tbs_certificate().validity().not_before.to_string(),
                "not_after": c.tbs_certificate().validity().not_after.to_string(),
                "serial_hex": c.tbs_certificate().serial_number().as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>(),
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        Cmd::Verify { leaf, root } => {
            let leaf_b = fs::read(&leaf).with_context(|| format!("read {}", leaf.display()))?;
            let root_b = fs::read(&root).with_context(|| format!("read {}", root.display()))?;
            let leaf_c = kirino_pki::x509::verify::parse_cert(&leaf_b)
                .map_err(|e| anyhow::anyhow!("leaf: {e}"))?;
            let root_c = kirino_pki::x509::verify::parse_cert(&root_b)
                .map_err(|e| anyhow::anyhow!("root: {e}"))?;
            match verify_chain(&leaf_c, &root_c) {
                Ok(()) => {
                    println!("OK");
                    Ok(())
                }
                Err(VerificationError::Expired) => bail!("FAILED: certificate has expired"),
                Err(VerificationError::NotYetValid) => {
                    bail!("FAILED: certificate is not yet valid")
                }
                Err(VerificationError::IssuerNotCa) => bail!("FAILED: issuer is not a CA"),
                Err(VerificationError::IssuerCannotSign) => {
                    bail!("FAILED: issuer KeyUsage lacks keyCertSign")
                }
                Err(VerificationError::MalformedExtension) => {
                    bail!("FAILED: issuer has a malformed KeyUsage or BasicConstraints extension")
                }
                Err(VerificationError::IssuerExpired) => {
                    bail!("FAILED: issuer certificate has expired")
                }
                Err(VerificationError::IssuerNotYetValid) => {
                    bail!("FAILED: issuer certificate is not yet valid")
                }
                Err(VerificationError::IssuerMismatch) => bail!("FAILED: issuer name mismatch"),
                Err(VerificationError::BadSignature) => bail!("FAILED: signature does not verify"),
                Err(VerificationError::UnsupportedKey) => {
                    bail!("FAILED: unsupported public-key algorithm")
                }
                Err(e) => bail!("FAILED: {e}"),
            }
        }
    }
}
