//! kirino-pki: the openssl-shaped front end to the kirino-pki library.
//!
//!   kirino-pki root  --cn "CN=..." --out-dir <dir> [--curve p256]
//!   kirino-pki issue --root-key <pem> --root-cert <pem> --cn "CN=..." --san a.internal [--ttl-secs N]
//!   kirino-pki inspect <cert.pem>
//!   kirino-pki verify --leaf <cert.pem> --root <cert.pem>

use std::{fs, path::PathBuf};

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
        /// Write the leaf key + cert here (prints to stdout when omitted).
        #[arg(long)]
        out_dir: Option<PathBuf>,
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

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Root { cn, out_dir, curve } => {
            fs::create_dir_all(&out_dir)
                .with_context(|| format!("create {}", out_dir.display()))?;
            let root = Issuer::new_root(&cn, curve.into())?;
            let key_pem = root.key().to_pkcs8_pem()?;
            fs::write(out_dir.join("root-key.pem"), key_pem.as_bytes())
                .context("write root-key.pem")?;
            fs::write(out_dir.join("root-cert.pem"), root.certificate().to_pem()?)
                .context("write root-cert.pem")?;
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
            let ttl = ttl_secs.map(std::time::Duration::from_secs);
            let leaf = root.issue_leaf(&cn, sans, ttl)?;
            let leaf_pem = leaf.to_pem()?;
            match out_dir {
                Some(dir) => {
                    fs::create_dir_all(&dir)?;
                    fs::write(dir.join("leaf-cert.pem"), &leaf_pem)?;
                    eprintln!("wrote {}", dir.join("leaf-cert.pem").display());
                }
                None => print!("{leaf_pem}"),
            }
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
