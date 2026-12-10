//! An agent's or client's identity key, kept in a private PEM (PKCS#8) file

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use aws_lc_rs::signature::{KeyPair as _, ML_DSA_87_SIGNING, PqdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oversight_core::config::TlsConfig;
use oversight_core::key::{KeyAlgorithm, KeyPin};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// A private key with the self-signed certificate presented for it
pub struct Identity {
    pkcs8: Vec<u8>,
    certificate: CertificateDer<'static>,
    pin: KeyPin,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity").field("pin", &self.pin.to_string()).finish_non_exhaustive()
    }
}

/// The signing half of an ML-DSA-87 key, for signing its certificate. rcgen can create these
/// keys but not read them back from PKCS#8, so aws-lc-rs does both.
struct MlDsa87(PqdsaKeyPair);

impl rcgen::PublicKeyData for MlDsa87 {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_87
    }
}

impl rcgen::SigningKey for MlDsa87 {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut signature = vec![0; self.0.algorithm().signature_len()];
        self.0.sign(msg, &mut signature).map_err(|_| rcgen::Error::RingUnspecified)?;
        Ok(signature)
    }
}

impl Identity {
    /// A new random key
    pub fn generate(algorithm: KeyAlgorithm) -> anyhow::Result<Self> {
        let pkcs8 = match algorithm {
            KeyAlgorithm::Mldsa87 => PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
                .and_then(|k| k.to_pkcs8v1())
                .map(|d| d.as_ref().to_vec())
                .map_err(|_| anyhow::anyhow!("generating an mldsa87 key failed"))?,
            KeyAlgorithm::P384 => {
                KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).context("generating a p384 key")?.serialize_der()
            }
        };
        Self::from_pkcs8(pkcs8)
    }

    /// Read a key file, refusing one that anyone but its owner may read
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mode = file.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            bail!("{} may be read by other users (mode {:o}), make it 0600", path.display(), mode & 0o777);
        }
        let mut pem = Vec::new();
        file.read_to_end(&mut pem)?;
        Self::from_pem(&pem).with_context(|| format!("reading the key in {}", path.display()))
    }

    /// Read this agent's key, creating it with the first of `tls.keyAlgorithms` if there is none.
    /// Also says whether it was created.
    pub fn load_or_create(path: &Path, tls: &TlsConfig) -> anyhow::Result<(Self, bool)> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                let identity = Self::load(path)?;
                let algorithm = identity.pin.algorithm;
                if !tls.key_algorithms.contains(&algorithm) {
                    bail!(
                        "the identity key in {} is {algorithm}, which tls.keyAlgorithms doesn't accept",
                        path.display()
                    );
                }
                Ok((identity, false))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let algorithm = *tls.key_algorithms.first().context("tls.keyAlgorithms is empty")?;
                let identity = Self::generate(algorithm)?;
                identity.save_new(path)?;
                Ok((identity, true))
            }
            Err(e) => Err(e).with_context(|| format!("checking {}", path.display())),
        }
    }

    /// Parse a PEM private key of any accepted algorithm
    pub fn from_pem(pem: &[u8]) -> anyhow::Result<Self> {
        let der = PrivatePkcs8KeyDer::from_pem_slice(pem).context("expected a PEM \"PRIVATE KEY\" (PKCS#8)")?;
        Self::from_pkcs8(der.secret_pkcs8_der().to_vec())
    }

    fn from_pkcs8(pkcs8: Vec<u8>) -> anyhow::Result<Self> {
        let params = CertificateParams::new(vec![crate::SERVER_NAME.to_owned()])?;
        let certificate = if let Ok(key) = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &pkcs8) {
            params.self_signed(&MlDsa87(key))
        } else if let Ok(key) =
            KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8.as_slice().into(), &rcgen::PKCS_ECDSA_P384_SHA384)
        {
            params.self_signed(&key)
        } else {
            bail!("not an ML-DSA-87 or P-384 key");
        };
        let certificate = certificate.context("signing the certificate")?.der().clone();
        let pin = crate::pin_of_certificate(&certificate).context("reading back the certificate")?;
        Ok(Self { pkcs8, certificate, pin })
    }

    /// Write the key to a new file only its owner can read. An existing file is never replaced.
    pub fn save_new(&self, path: &Path) -> anyhow::Result<()> {
        write_new(path, pem("PRIVATE KEY", &self.pkcs8).as_bytes())
    }

    pub fn pin(&self) -> KeyPin {
        self.pin
    }

    pub fn certificate(&self) -> CertificateDer<'static> {
        self.certificate.clone()
    }

    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.pkcs8.clone().into())
    }
}

/// PEM with 64-character lines
fn pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Write a file atomically with mode 0600, failing if it already exists
fn write_new(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    let mut tmp = PathBuf::from(path);
    tmp.as_mut_os_string().push(".tmp");
    // Left over from a crash while writing, never used
    let _ = std::fs::remove_file(&tmp);
    let written = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        // Unlike a rename, a hard link fails instead of replacing an existing key
        std::fs::hard_link(&tmp, path)
    })();
    let _ = std::fs::remove_file(&tmp);
    written.with_context(|| format!("writing {}", path.display()))?;
    if let Some(dir) = path.parent() {
        File::open(dir).and_then(|d| d.sync_all()).with_context(|| format!("syncing {}", dir.display()))?;
    }
    Ok(())
}
