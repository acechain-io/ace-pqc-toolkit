// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! Just enough DER to name the algorithm and size of a key: private keys in
//! PKCS#8, PKCS#1 and SEC1 form, and SubjectPublicKeyInfo.

use serde::{Deserialize, Serialize};

/// The algorithm of a key and, where it has one, its size in bits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyType {
    pub algorithm: String,
    pub bits: Option<u32>,
}

impl KeyType {
    fn new(algorithm: &str, bits: Option<u32>) -> Self {
        Self { algorithm: algorithm.to_string(), bits }
    }

    /// Keys that Shor's algorithm breaks: RSA, ECDSA and EdDSA.
    pub fn quantum_vulnerable(&self) -> bool {
        matches!(
            self.algorithm.as_str(),
            "RSA" | "RSA-PSS" | "P-256" | "P-384" | "P-521" | "EC" | "Ed25519" | "Ed448"
        )
    }

    pub fn label(&self) -> String {
        match (self.algorithm.as_str(), self.bits) {
            ("RSA" | "RSA-PSS", Some(bits)) => format!("{}-{bits}", self.algorithm),
            _ => self.algorithm.clone(),
        }
    }
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;

/// One element: its tag, its contents, and what follows it.
pub fn read(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        // Definite lengths of up to four bytes; nothing here is larger.
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |acc, &b| acc << 8 | b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The elements of a SEQUENCE that spans all of `input`.
fn sequence(input: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let (tag, mut body, rest) = read(input)?;
    if tag != SEQUENCE || !rest.is_empty() {
        return None;
    }
    let mut items = Vec::new();
    while !body.is_empty() {
        let (tag, content, next) = read(body)?;
        items.push((tag, content));
        body = next;
    }
    Some(items)
}

pub fn oid_string(content: &[u8]) -> String {
    let mut arcs = Vec::new();
    let mut value: u64 = 0;
    for &b in content {
        value = value << 7 | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (value / 40).min(2);
                arcs.push(first);
                arcs.push(value - first * 40);
            } else {
                arcs.push(value);
            }
            value = 0;
        }
    }
    arcs.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

/// Bits in an unsigned INTEGER's contents.
fn integer_bits(content: &[u8]) -> u32 {
    let digits: &[u8] = match content.iter().position(|&b| b != 0) {
        Some(start) => &content[start..],
        None => return 0,
    };
    (digits.len() as u32 - 1) * 8 + (8 - digits[0].leading_zeros())
}

fn curve(oid: &str) -> KeyType {
    match oid {
        "1.2.840.10045.3.1.7" => KeyType::new("P-256", Some(256)),
        "1.3.132.0.34" => KeyType::new("P-384", Some(384)),
        "1.3.132.0.35" => KeyType::new("P-521", Some(521)),
        _ => KeyType::new("EC", None),
    }
}

/// The key type that an AlgorithmIdentifier names. `key` is the key itself
/// (RSAPublicKey or RSAPrivateKey) when the size is only found there.
fn algorithm(identifier: &[u8], key: Option<&[u8]>) -> Option<KeyType> {
    let (tag, oid, params) = read(identifier)?;
    if tag != OID {
        return None;
    }
    let oid = oid_string(oid);
    let rsa_bits = || key.and_then(rsa_modulus_bits);
    Some(match oid.as_str() {
        "1.2.840.113549.1.1.1" => KeyType::new("RSA", rsa_bits()),
        "1.2.840.113549.1.1.10" => KeyType::new("RSA-PSS", rsa_bits()),
        "1.2.840.10045.2.1" => match read(params) {
            Some((OID, curve_oid, _)) => curve(&oid_string(curve_oid)),
            _ => KeyType::new("EC", None),
        },
        "1.3.101.112" => KeyType::new("Ed25519", Some(256)),
        "1.3.101.113" => KeyType::new("Ed448", Some(456)),
        "2.16.840.1.101.3.4.3.17" => KeyType::new("ML-DSA-44", None),
        "2.16.840.1.101.3.4.3.18" => KeyType::new("ML-DSA-65", None),
        "2.16.840.1.101.3.4.3.19" => KeyType::new("ML-DSA-87", None),
        other => KeyType::new(other, None),
    })
}

/// The modulus is the first INTEGER of RSAPublicKey and the second of
/// RSAPrivateKey.
fn rsa_modulus_bits(key: &[u8]) -> Option<u32> {
    let items = sequence(key)?;
    let first = items.first()?;
    let modulus = if items.len() >= 9 { items.get(1)? } else { first };
    (modulus.0 == INTEGER).then(|| integer_bits(modulus.1))
}

/// A SubjectPublicKeyInfo's key type and raw public key.
pub fn spki(der: &[u8]) -> Option<(KeyType, Vec<u8>)> {
    let items = sequence(der)?;
    let [(SEQUENCE, identifier), (BIT_STRING, bits)] = items.as_slice() else {
        return None;
    };
    let (_unused, key) = bits.split_first()?;
    Some((algorithm(identifier, Some(key))?, key.to_vec()))
}

/// A private key's type, from its PEM label, or by trying each form for DER.
pub fn private_key(label: Option<&str>, der: &[u8]) -> Option<KeyType> {
    match label {
        Some("PRIVATE KEY") => pkcs8(der),
        Some("RSA PRIVATE KEY") => pkcs1(der),
        Some("EC PRIVATE KEY") => sec1(der),
        Some("ENCRYPTED PRIVATE KEY") => Some(KeyType::new("encrypted", None)),
        Some(_) => None,
        None => pkcs8(der).or_else(|| pkcs1(der)).or_else(|| sec1(der)),
    }
}

/// PrivateKeyInfo / OneAsymmetricKey: version 0 or 1, the algorithm, the key.
fn pkcs8(der: &[u8]) -> Option<KeyType> {
    let items = sequence(der)?;
    match items.as_slice() {
        [(INTEGER, [0 | 1]), (SEQUENCE, identifier), (OCTET_STRING, key), ..] => algorithm(identifier, Some(key)),
        _ => None,
    }
}

/// RSAPrivateKey: version 0, then eight INTEGERs.
fn pkcs1(der: &[u8]) -> Option<KeyType> {
    let items = sequence(der)?;
    if items.len() < 9 || items.iter().any(|(tag, _)| *tag != INTEGER) || items[0].1 != [0] {
        return None;
    }
    Some(KeyType::new("RSA", Some(integer_bits(items[1].1))))
}

/// ECPrivateKey: version 1, the scalar, and the curve in [0] when present.
fn sec1(der: &[u8]) -> Option<KeyType> {
    let items = sequence(der)?;
    match items.as_slice() {
        [(INTEGER, [1]), (OCTET_STRING, _), rest @ ..] => {
            let named = rest.iter().find(|(tag, _)| *tag == 0xa0).and_then(|(_, p)| read(p));
            Some(match named {
                Some((OID, oid, _)) => curve(&oid_string(oid)),
                _ => KeyType::new("EC", None),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids_decode_to_dotted_form() {
        assert_eq!(oid_string(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]), "1.2.840.10045.3.1.7");
        assert_eq!(oid_string(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]), "2.16.840.1.101.3.4.3.18");
    }

    #[test]
    fn integer_bits_ignore_the_sign_byte() {
        assert_eq!(integer_bits(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(integer_bits(&[0x01]), 1);
        assert_eq!(integer_bits(&[0x00]), 0);
    }

    #[test]
    fn truncated_input_is_refused() {
        assert!(read(&[0x30, 0x05, 0x02, 0x01]).is_none());
        assert!(read(&[0x30, 0x85, 0, 0, 0, 0, 1]).is_none());
        assert!(private_key(None, b"not a key").is_none());
    }
}
