//! Just enough DER to read the algorithm out of a `SubjectPublicKeyInfo`

use oversight_core::KeyAlgorithm;
use rustls::pki_types::{AlgorithmIdentifier, alg_id};

const SEQUENCE: u8 = 0x30;

/// The algorithm of a DER `SubjectPublicKeyInfo`, if it's one we accept at all
pub fn spki_algorithm(spki: &[u8]) -> Option<KeyAlgorithm> {
    let (SEQUENCE, body, []) = read_tlv(spki)? else { return None };
    let (SEQUENCE, alg, _) = read_tlv(body)? else { return None };
    KeyAlgorithm::ALL.into_iter().find(|a| alg == algorithm_identifier(*a).as_ref())
}

/// The algorithm's `AlgorithmIdentifier` contents, as webpki writes them (without the SEQUENCE)
fn algorithm_identifier(algorithm: KeyAlgorithm) -> AlgorithmIdentifier {
    match algorithm {
        KeyAlgorithm::Mldsa87 => alg_id::ML_DSA_87,
        KeyAlgorithm::P384 => alg_id::ECDSA_P384,
    }
}

/// One tag-length-value: the tag, the value and what follows
fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (len, rest) = rest.split_at(n);
        (len.iter().fold(0, |acc, &b| (acc << 8) | usize::from(b)), rest)
    };
    if rest.len() < len {
        return None;
    }
    let (value, rest) = rest.split_at(len);
    Some((tag, value, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_short_and_long_lengths() {
        assert_eq!(read_tlv(&[0x30, 2, 1, 2, 9]), Some((0x30, &[1u8, 2][..], &[9u8][..])));
        let mut long = vec![0x04, 0x82, 0x01, 0x00];
        long.extend([7; 256]);
        let (tag, value, rest) = read_tlv(&long).unwrap();
        assert_eq!((tag, value.len(), rest.len()), (0x04, 256, 0));
    }

    #[test]
    fn rejects_truncated_input() {
        assert_eq!(read_tlv(&[0x30, 3, 1, 2]), None);
        assert_eq!(read_tlv(&[0x30, 0x82, 1]), None);
        assert_eq!(read_tlv(&[0x30, 0x80]), None);
        assert_eq!(spki_algorithm(&[0x30, 0]), None);
    }
}
