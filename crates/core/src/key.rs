//! Identity key algorithms and key pins: how agents and clients name each other's keys. See
//! "Identity and trust" in `docs/design.md`.
//!
//! A pin is the key's algorithm and the SHA-384 digest of its DER `SubjectPublicKeyInfo`, written
//! as `<algorithm>:<digest in unpadded URL-safe base64>`, e.g. `mldsa87:3q2-7w...`. Naming the
//! algorithm in the pin lets a key be replaced by one of another algorithm with a config change.

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Bytes of a SHA-384 digest
pub const PIN_DIGEST_LEN: usize = 48;

/// Algorithm of an identity key. Only post-quantum ML-DSA and the CNSA 1.0 classical fallback
/// exist here, so Ed25519 or a 256-bit curve can't be configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum KeyAlgorithm {
    /// ML-DSA-87 (FIPS 204), as CNSA 2.0 requires
    Mldsa87,
    /// ECDSA on P-384 with SHA-384, the classical fallback
    P384,
}

impl KeyAlgorithm {
    pub const ALL: [Self; 2] = [Self::Mldsa87, Self::P384];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mldsa87 => "mldsa87",
            Self::P384 => "p384",
        }
    }
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KeyAlgorithm {
    type Err = KeyPinError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL.into_iter().find(|a| a.as_str() == s).ok_or_else(|| KeyPinError::Algorithm(s.to_owned()))
    }
}

/// A public key, named by its algorithm and digest
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyPin {
    pub algorithm: KeyAlgorithm,
    /// SHA-384 of the key's DER `SubjectPublicKeyInfo`
    pub digest: [u8; PIN_DIGEST_LEN],
}

/// Why a key pin didn't parse
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyPinError {
    #[error("key pin must look like <algorithm>:<digest>")]
    Format,
    #[error("unknown key algorithm {0:?}, expected one of mldsa87, p384")]
    Algorithm(String),
    #[error("key pin digest must be {PIN_DIGEST_LEN} bytes in unpadded URL-safe base64")]
    Digest,
}

impl fmt::Display for KeyPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm, URL_SAFE_NO_PAD.encode(self.digest))
    }
}

impl FromStr for KeyPin {
    type Err = KeyPinError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (algorithm, digest) = s.split_once(':').ok_or(KeyPinError::Format)?;
        let algorithm = algorithm.parse()?;
        let digest = URL_SAFE_NO_PAD
            .decode(digest)
            .ok()
            .and_then(|d| <[u8; PIN_DIGEST_LEN]>::try_from(d).ok())
            .ok_or(KeyPinError::Digest)?;
        Ok(Self { algorithm, digest })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_round_trip() {
        let pin = KeyPin { algorithm: KeyAlgorithm::Mldsa87, digest: [0xab; PIN_DIGEST_LEN] };
        let text = pin.to_string();
        assert!(text.starts_with("mldsa87:"), "{text}");
        assert_eq!(text.len(), "mldsa87:".len() + 64);
        assert_eq!(text.parse::<KeyPin>(), Ok(pin));
    }

    #[test]
    fn bad_pins_are_rejected() {
        let digest = URL_SAFE_NO_PAD.encode([1u8; PIN_DIGEST_LEN]);
        assert_eq!("nocolon".parse::<KeyPin>(), Err(KeyPinError::Format));
        assert_eq!(format!("ed25519:{digest}").parse::<KeyPin>(), Err(KeyPinError::Algorithm("ed25519".into())));
        assert_eq!("p384:AAAA".parse::<KeyPin>(), Err(KeyPinError::Digest));
        assert_eq!(format!("p384:{digest}=").parse::<KeyPin>(), Err(KeyPinError::Digest));
        assert!(format!("p384:{digest}").parse::<KeyPin>().is_ok());
    }
}
