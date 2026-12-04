// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! A derived private key encrypted to an HSM's RSA key, for import as a
//! non-extractable key. The layout is that of PKCS#11 `CKM_RSA_AES_KEY_WRAP`:
//! RSA-OAEP (SHA-256, MGF1-SHA-256, no label) of a fresh AES-256 key, then the
//! PKCS#8 private key wrapped with that AES key (RFC 5649, `CKM_AES_KEY_WRAP_PAD`).
//! An HSM without the combined mechanism unwraps the two parts separately.
//!
//! Only classical keys are offered. RSA protects the key in transit, and an
//! ML-DSA key sent this way would be no safer than RSA.

use aes_kw::KekAes256;
use rsa::pkcs8::DecodePublicKey;
use rsa::sha2::Sha256;
use rsa::traits::PublicKeyParts;
use rsa::PublicKey;
use zeroize::Zeroizing;

use crate::alg::Alg;
use crate::error::Error;
use crate::ops::{p256_signing, public_key, seed32};
use crate::session::Session;

/// RFC 8410 PKCS#8 header for a 32-byte Ed25519 seed.
const ED25519_PKCS8: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// PKCS#8 (RFC 5208) with an RFC 5915 ECPrivateKey on P-256, up to the scalar.
/// The scalar is followed by `P256_PUBLIC` and the uncompressed public key.
const P256_PKCS8: [u8; 36] = [
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20,
];
const P256_PUBLIC: [u8; 5] = [0xa1, 0x44, 0x03, 0x42, 0x00];

const MIN_RSA_BITS: usize = 3072;
const MAX_RSA_BITS: usize = 16384;

/// The wrapped key. Its first `rsa_len` bytes are the RSA-OAEP part.
pub struct WrappedKey {
    pub bytes: Vec<u8>,
    pub rsa_len: usize,
}

/// `wrapping_key` is a DER SubjectPublicKeyInfo of an RSA key of 3072 to
/// 16384 bits.
pub fn wrap_for_import(
    session: &Session,
    alg: Alg,
    domain: &str,
    index: u64,
    wrapping_key: &[u8],
) -> Result<WrappedKey, Error> {
    let rsa = PublicKey::from_public_key_der(wrapping_key).map_err(|_| Error::InvalidArg)?;
    let bits = rsa.n().bit_width() as usize;
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(Error::InvalidArg);
    }
    let pkcs8 = pkcs8(session, alg, domain, index)?;

    let mut aes_key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(aes_key.as_mut()).map_err(|_| Error::Internal)?;
    let mut bytes = rsa.oaep_encrypt::<Sha256>(aes_key.as_ref()).map_err(|_| Error::Internal)?;
    let rsa_len = bytes.len();
    let kek = KekAes256::from(*aes_key);
    bytes.extend(kek.wrap_with_padding_vec(&pkcs8).map_err(|_| Error::Internal)?);
    Ok(WrappedKey { bytes, rsa_len })
}

fn pkcs8(session: &Session, alg: Alg, domain: &str, index: u64) -> Result<Zeroizing<Vec<u8>>, Error> {
    // The final size, so the buffer never moves and leaves the key in freed memory.
    let mut out = Zeroizing::new(Vec::with_capacity(P256_PKCS8.len() + 32 + P256_PUBLIC.len() + 65));
    match alg {
        Alg::Ed25519 => {
            out.extend_from_slice(&ED25519_PKCS8);
            out.extend_from_slice(seed32(session.rev(), crate::kdf::AlgId::Ed25519, domain, index)?.as_ref());
        }
        Alg::P256 => {
            let public = public_key(session, alg, domain, index)?;
            if public.len() != 65 || public[0] != 0x04 {
                return Err(Error::Internal);
            }
            let scalar = Zeroizing::new(p256_signing(session.rev(), domain, index)?.to_bytes());
            out.extend_from_slice(&P256_PKCS8);
            out.extend_from_slice(scalar.as_slice());
            out.extend_from_slice(&P256_PUBLIC);
            out.extend_from_slice(&public);
        }
        _ => return Err(Error::UnsupportedAlg),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use getrandom04::SysRng;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::PrivateKey;

    fn session() -> Session {
        Session::from_rev(&[0x33; 32]).unwrap()
    }

    #[test]
    fn unwraps_to_the_derived_key() {
        let private = PrivateKey::new(&mut SysRng, 3072).unwrap();
        let der = private.to_public_key().to_public_key_der().unwrap();
        for alg in [Alg::Ed25519, Alg::P256] {
            let wrapped = wrap_for_import(&session(), alg, "signing", 3, der.as_bytes()).unwrap();
            assert_eq!(wrapped.rsa_len, 384);
            let (rsa_part, aes_part) = wrapped.bytes.split_at(wrapped.rsa_len);
            let aes_key = private.oaep_decrypt::<Sha256>(rsa_part).unwrap();
            let aes_key: [u8; 32] = aes_key.try_into().unwrap();
            let key = KekAes256::from(aes_key).unwrap_with_padding_vec(aes_part).unwrap();
            assert_eq!(key, *pkcs8(&session(), alg, "signing", 3).unwrap());
        }
    }

    #[test]
    fn pkcs8_holds_the_derived_key() {
        let ed = pkcs8(&session(), Alg::Ed25519, "signing", 3).unwrap();
        let seed: [u8; 32] = ed[16..].try_into().unwrap();
        let derived = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        assert_eq!(derived.to_vec(), public_key(&session(), Alg::Ed25519, "signing", 3).unwrap());

        let p = pkcs8(&session(), Alg::P256, "signing", 3).unwrap();
        assert_eq!(p.len(), 3 + 0x87);
        let scalar = p256::SecretKey::from_slice(&p[36..68]).unwrap();
        let derived = p256::Sec1Point::from(scalar.public_key());
        assert_eq!(&p[73..], public_key(&session(), Alg::P256, "signing", 3).unwrap());
        assert_eq!(derived.as_bytes(), &p[73..]);
    }

    #[test]
    fn weak_or_foreign_keys_and_other_algorithms_are_refused() {
        let small = PrivateKey::new(&mut SysRng, 2048).unwrap();
        let small = small.to_public_key().to_public_key_der().unwrap();
        assert_eq!(
            wrap_for_import(&session(), Alg::P256, "signing", 0, small.as_bytes()).err(),
            Some(Error::InvalidArg)
        );
        assert!(wrap_for_import(&session(), Alg::P256, "signing", 0, b"not a key").is_err());
        let private = PrivateKey::new(&mut SysRng, 3072).unwrap();
        let der = private.to_public_key().to_public_key_der().unwrap();
        for alg in [Alg::MlDsa65, Alg::MlKem768, Alg::X25519, Alg::X25519MlKem768] {
            assert_eq!(
                wrap_for_import(&session(), alg, "signing", 0, der.as_bytes()).err(),
                Some(Error::UnsupportedAlg),
                "{}",
                alg.spec_id()
            );
        }
    }
}
