// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! The few DER structures PKCS#11 and the agents exchange: DigestInfo,
//! ECDSA-Sig-Value, RSA SubjectPublicKeyInfo, and OCTET STRING.

use crate::token::Hash;

/// DER DigestInfo up to the digest, for each accepted hash (RFC 8017, 9.2).
const DIGEST_INFO: [(Hash, &[u8]); 3] = [
    (Hash::Sha256, &[0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20]),
    (Hash::Sha384, &[0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30]),
    (Hash::Sha512, &[0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40]),
];

/// The hash and digest of a DigestInfo for SHA-256, SHA-384 or SHA-512.
pub fn parse_digest_info(input: &[u8]) -> Option<(Hash, &[u8])> {
    DIGEST_INFO.iter().find_map(|(hash, prefix)| {
        let digest = input.strip_prefix(*prefix)?;
        (digest.len() == hash.len()).then_some((*hash, digest))
    })
}

/// Splits off one TLV with tag `tag`; returns its contents and the rest.
fn take(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = input.split_first()?;
    if first != tag {
        return None;
    }
    let (&len, rest) = rest.split_first()?;
    let (len, rest) = match len {
        0..=0x7f => (len as usize, rest),
        0x81..=0x84 => {
            let n = (len & 0x7f) as usize;
            if rest.len() < n || rest[0] == 0 {
                return None;
            }
            let len = rest[..n].iter().fold(0usize, |acc, b| (acc << 8) | *b as usize);
            // Minimal encoding only.
            if len < 0x80 || (n > 1 && len < 1 << (8 * (n - 1))) {
                return None;
            }
            (len, &rest[n..])
        }
        _ => return None,
    };
    (rest.len() >= len).then(|| rest.split_at(len))
}

/// A positive INTEGER's magnitude, without leading zeros.
fn unsigned(content: &[u8]) -> Option<&[u8]> {
    if content.is_empty() || content[0] & 0x80 != 0 {
        return None;
    }
    let start = content.iter().position(|b| *b != 0)?;
    // A leading zero is allowed only before a byte with the top bit set.
    if start > 1 || (start == 1 && content[1] & 0x80 == 0) {
        return None;
    }
    Some(&content[start..])
}

/// DER ECDSA-Sig-Value to the fixed-length `r || s` PKCS#11 returns.
pub fn ecdsa_raw(der: &[u8], field_len: usize) -> Option<Vec<u8>> {
    let (seq, rest) = take(der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (r, seq) = take(seq, 0x02)?;
    let (s, seq) = take(seq, 0x02)?;
    if !seq.is_empty() {
        return None;
    }
    let mut out = vec![0u8; 2 * field_len];
    for (half, int) in out.chunks_mut(field_len).zip([r, s]) {
        let int = unsigned(int)?;
        if int.len() > field_len {
            return None;
        }
        half[field_len - int.len()..].copy_from_slice(int);
    }
    Some(out)
}

const RSA_ENCRYPTION: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];

/// Modulus and public exponent of an RSA SubjectPublicKeyInfo.
pub fn rsa_spki(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (spki, rest) = take(der, 0x30)?;
    let (alg, spki) = take(spki, 0x30)?;
    let (bits, spki) = take(spki, 0x03)?;
    if !rest.is_empty() || !spki.is_empty() || alg != RSA_ENCRYPTION {
        return None;
    }
    let key = bits.strip_prefix(&[0])?;
    let (key, rest) = take(key, 0x30)?;
    let (n, key) = take(key, 0x02)?;
    let (e, key) = take(key, 0x02)?;
    if !rest.is_empty() || !key.is_empty() {
        return None;
    }
    Some((unsigned(n)?.to_vec(), unsigned(e)?.to_vec()))
}

pub fn octet_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x04];
    let len = bytes.len();
    match len {
        0..=0x7f => out.push(len as u8),
        0x80..=0xff => out.extend([0x81, len as u8]),
        _ => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend_from_slice(bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_infos_for_sha2_only() {
        for (hash, prefix) in DIGEST_INFO {
            let mut info = prefix.to_vec();
            info.extend(vec![7u8; hash.len()]);
            assert_eq!(parse_digest_info(&info), Some((hash, &info[prefix.len()..])));
            assert_eq!(parse_digest_info(&info[..info.len() - 1]), None);
            info.push(0);
            assert_eq!(parse_digest_info(&info), None);
        }
        let sha1: &[u8] = &[0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14];
        let mut info = sha1.to_vec();
        info.extend([1u8; 20]);
        assert_eq!(parse_digest_info(&info), None);
        assert_eq!(parse_digest_info(&[7u8; 32]), None, "a bare digest is not a DigestInfo");
        // SHA-256 without the NULL parameters.
        let mut absent = vec![0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20];
        absent.extend([1u8; 32]);
        assert_eq!(parse_digest_info(&absent), None);
    }

    #[test]
    fn ecdsa_der_becomes_fixed_length_r_and_s() {
        // r with a sign byte, s short.
        let mut der = vec![0x30, 0x27, 0x02, 0x21, 0x00];
        der.extend([0x80u8; 32]);
        der.extend([0x02, 0x02, 0x01, 0x02]);
        let raw = ecdsa_raw(&der, 32).unwrap();
        assert_eq!(&raw[..32], &[0x80u8; 32]);
        assert_eq!(&raw[32..62], &[0u8; 30]);
        assert_eq!(&raw[62..], &[1, 2]);
        assert_eq!(ecdsa_raw(&der, 31), None, "r longer than the field");

        let mut long = vec![0x30, 0x66, 0x02, 0x31, 0x00];
        long.extend([0x90u8; 48]);
        long.extend([0x02, 0x31, 0x00]);
        long.extend([0xa0u8; 48]);
        let raw = ecdsa_raw(&long, 48).unwrap();
        assert_eq!(raw, [[0x90u8; 48], [0xa0u8; 48]].concat());

        for bad in [
            vec![0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x01], // negative r
            vec![0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01], // padded r
            vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00], // trailing data
            vec![0x30, 0x03, 0x02, 0x01, 0x01],                   // no s
            vec![0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01], // long form for a short length
            vec![0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00], // indefinite length
            vec![0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            vec![],
        ] {
            assert_eq!(ecdsa_raw(&bad, 32), None, "{bad:02x?}");
        }
    }

    #[test]
    fn rsa_public_keys_come_from_spki() {
        let n = [[0x00u8].as_slice(), &[0xc5u8; 256]].concat();
        let rsa_key = [&[0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01][..], &n, &[0x02, 0x03, 0x01, 0x00, 0x01]].concat();
        let bits = [&[0x03, 0x82, 0x01, 0x0f, 0x00][..], &rsa_key].concat();
        let body = [&[0x30, 0x0d][..], RSA_ENCRYPTION, &bits].concat();
        let spki = [&[0x30, 0x82, 0x01, 0x22][..], &body].concat();
        let (modulus, exponent) = rsa_spki(&spki).unwrap();
        assert_eq!(modulus, vec![0xc5u8; 256]);
        assert_eq!(exponent, vec![1, 0, 1]);
        assert_eq!(rsa_spki(&spki[..spki.len() - 1]), None);
        let mut ec = spki.clone();
        ec[10] = 0x2b;
        assert_eq!(rsa_spki(&ec), None);
    }

    #[test]
    fn octet_strings_use_minimal_lengths() {
        assert_eq!(octet_string(&[1, 2]), vec![4, 2, 1, 2]);
        assert_eq!(&octet_string(&[0; 97])[..2], &[4, 0x61]);
        assert_eq!(&octet_string(&[0; 200])[..3], &[4, 0x81, 200]);
        assert_eq!(&octet_string(&[0; 2592])[..4], &[4, 0x82, 0x0a, 0x20]);
    }
}
