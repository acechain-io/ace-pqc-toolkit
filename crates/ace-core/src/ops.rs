// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::alg::Alg;
use crate::error::Error;
use crate::kdf::{derive, AlgId};
use crate::session::Session;

pub(crate) fn seed32(
    rev: &[u8; 32],
    alg: AlgId,
    domain: &str,
    index: u64,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let derived = derive(rev, alg, domain, index)?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&derived);
    Ok(out)
}

/// The ML-KEM `d` and `z` seeds.
fn kem_seeds(
    rev: &[u8; 32],
    alg: AlgId,
    domain: &str,
    index: u64,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), Error> {
    let derived = derive(rev, alg, domain, index)?;
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&derived[..32]);
    z.copy_from_slice(&derived[32..]);
    Ok((d, z))
}

pub fn public_key(session: &Session, alg: Alg, domain: &str, index: u64) -> Result<Vec<u8>, Error> {
    match alg {
        Alg::X25519MlKem768 => {
            let mut out = public_key(session, Alg::MlKem768, domain, index)?;
            out.extend(public_key(session, Alg::X25519, domain, index)?);
            Ok(out)
        }
        Alg::Ed25519 => {
            let seed = seed32(session.rev(), AlgId::Ed25519, domain, index)?;
            let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes().to_vec();
            Ok(pk)
        }
        Alg::X25519 => {
            let seed = seed32(session.rev(), AlgId::X25519, domain, index)?;
            let pk = PublicKey::from(&StaticSecret::from(*seed)).to_bytes().to_vec();
            Ok(pk)
        }
        Alg::P256 => {
            let sk = p256_signing(session.rev(), domain, index)?;
            Ok(p256::Sec1Point::from(sk.verifying_key()).as_bytes().to_vec())
        }
        Alg::MlDsa44 => mldsa_public(session.rev(), alg, domain, index),
        Alg::MlDsa65 => mldsa_public(session.rev(), alg, domain, index),
        Alg::MlDsa87 => mldsa_public(session.rev(), alg, domain, index),
        Alg::MlKem512 => mlkem_public(session.rev(), alg, domain, index),
        Alg::MlKem768 => mlkem_public(session.rev(), alg, domain, index),
        Alg::MlKem1024 => mlkem_public(session.rev(), alg, domain, index),
        Alg::P384 | Alg::Rsa => Err(Error::UnsupportedAlg),
    }
}

/// Signature schemes over a digest, for keys that sign what a TLS stack or
/// another caller has already hashed: the scheme names the hash, which fixes
/// the digest length. RSA-PSS uses MGF1 with the same hash and a salt as
/// long as the digest, as TLS 1.3 requires.
pub const DIGEST_SCHEMES: [(&str, usize); 9] = [
    ("ecdsa-sha256", 32),
    ("ecdsa-sha384", 48),
    ("ecdsa-sha512", 64),
    ("rsa-pss-sha256", 32),
    ("rsa-pss-sha384", 48),
    ("rsa-pss-sha512", 64),
    ("rsa-pkcs1-sha256", 32),
    ("rsa-pkcs1-sha384", 48),
    ("rsa-pkcs1-sha512", 64),
];

/// Checks that `scheme` is known, fits `alg`, and that `digest` has its length.
pub fn check_digest_scheme(alg: Alg, scheme: &str, digest: &[u8]) -> Result<(), Error> {
    let (_, len) = DIGEST_SCHEMES.iter().find(|(name, _)| *name == scheme).ok_or(Error::InvalidArg)?;
    let fits = match alg {
        Alg::P256 | Alg::P384 => scheme.starts_with("ecdsa-"),
        Alg::Rsa => scheme.starts_with("rsa-"),
        _ => false,
    };
    if !fits {
        return Err(Error::UnsupportedAlg);
    }
    if digest.len() != *len {
        return Err(Error::InvalidArg);
    }
    Ok(())
}

/// Signs a digest. Of the derived keys only P-256 signs digests; the result
/// is a DER ECDSA signature. P-384 and RSA keys are held by agents, not
/// derived.
pub fn sign_digest(
    session: &Session,
    alg: Alg,
    domain: &str,
    index: u64,
    scheme: &str,
    digest: &[u8],
) -> Result<Vec<u8>, Error> {
    check_digest_scheme(alg, scheme, digest)?;
    if alg != Alg::P256 {
        return Err(Error::UnsupportedAlg);
    }
    let sk = p256_signing(session.rev(), domain, index)?;
    let sig: p256::ecdsa::Signature = sk.sign_prehash(digest).map_err(|_| Error::Internal)?;
    Ok(sig.to_der().as_bytes().to_vec())
}

fn mldsa_public(rev: &[u8; 32], alg: Alg, domain: &str, index: u64) -> Result<Vec<u8>, Error> {
    use fips204::traits::{KeyGen, SerDes};
    let seed = seed32(rev, alg.derived_id()?, domain, index)?;
    let pk = match alg {
        Alg::MlDsa44 => fips204::ml_dsa_44::KG::keygen_from_seed(&seed).0.into_bytes().to_vec(),
        Alg::MlDsa65 => fips204::ml_dsa_65::KG::keygen_from_seed(&seed).0.into_bytes().to_vec(),
        Alg::MlDsa87 => fips204::ml_dsa_87::KG::keygen_from_seed(&seed).0.into_bytes().to_vec(),
        _ => return Err(Error::UnsupportedAlg),
    };
    Ok(pk)
}

fn mlkem_public(rev: &[u8; 32], alg: Alg, domain: &str, index: u64) -> Result<Vec<u8>, Error> {
    use fips203::traits::{KeyGen, SerDes};
    let (d, z) = kem_seeds(rev, alg.derived_id()?, domain, index)?;
    let pk = match alg {
        Alg::MlKem512 => fips203::ml_kem_512::KG::keygen_from_seed(*d, *z).0.into_bytes().to_vec(),
        Alg::MlKem768 => fips203::ml_kem_768::KG::keygen_from_seed(*d, *z).0.into_bytes().to_vec(),
        Alg::MlKem1024 => fips203::ml_kem_1024::KG::keygen_from_seed(*d, *z).0.into_bytes().to_vec(),
        _ => return Err(Error::UnsupportedAlg),
    };
    Ok(pk)
}

pub fn sign(
    session: &Session,
    alg: Alg,
    domain: &str,
    index: u64,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, Error> {
    if ctx.len() > 255 {
        return Err(Error::InvalidArg);
    }
    match alg {
        Alg::Ed25519 => {
            if !ctx.is_empty() {
                return Err(Error::InvalidArg);
            }
            let seed = seed32(session.rev(), AlgId::Ed25519, domain, index)?;
            let sig = SigningKey::from_bytes(&seed).sign(msg).to_bytes().to_vec();
            Ok(sig)
        }
        Alg::P256 => {
            if !ctx.is_empty() {
                return Err(Error::InvalidArg);
            }
            let sk = p256_signing(session.rev(), domain, index)?;
            let digest = Sha256::digest(msg);
            let sig: p256::ecdsa::Signature =
                sk.sign_prehash(&digest).map_err(|_| Error::Internal)?;
            Ok(sig.to_bytes().to_vec())
        }
        Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => {
            mldsa_sign(session.rev(), alg, domain, index, msg, ctx)
        }
        _ => Err(Error::UnsupportedAlg),
    }
}

fn mldsa_sign(
    rev: &[u8; 32],
    alg: Alg,
    domain: &str,
    index: u64,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, Error> {
    use fips204::traits::{KeyGen, Signer};
    let seed = seed32(rev, alg.derived_id()?, domain, index)?;
    let rnd = [0u8; 32];
    let sig = match alg {
        Alg::MlDsa44 => fips204::ml_dsa_44::KG::keygen_from_seed(&seed)
            .1
            .try_sign_with_seed(&rnd, msg, ctx)
            .map_err(|_| Error::Internal)?
            .to_vec(),
        Alg::MlDsa65 => fips204::ml_dsa_65::KG::keygen_from_seed(&seed)
            .1
            .try_sign_with_seed(&rnd, msg, ctx)
            .map_err(|_| Error::Internal)?
            .to_vec(),
        Alg::MlDsa87 => fips204::ml_dsa_87::KG::keygen_from_seed(&seed)
            .1
            .try_sign_with_seed(&rnd, msg, ctx)
            .map_err(|_| Error::Internal)?
            .to_vec(),
        _ => return Err(Error::UnsupportedAlg),
    };
    Ok(sig)
}

pub fn verify(alg: Alg, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<(), Error> {
    if ctx.len() > 255 {
        return Err(Error::InvalidArg);
    }
    match alg {
        Alg::Ed25519 => {
            if !ctx.is_empty() {
                return Err(Error::InvalidArg);
            }
            let bytes: [u8; 32] = pk.try_into().map_err(|_| Error::InvalidArg)?;
            let vk = VerifyingKey::from_bytes(&bytes).map_err(|_| Error::InvalidArg)?;
            let signature = ed25519_dalek::Signature::from_slice(sig).map_err(|_| Error::InvalidArg)?;
            // Plain verify() accepts small-order keys, for which one signature
            // is valid for every message.
            vk.verify_strict(msg, &signature).map_err(|_| Error::AuthFailed)
        }
        Alg::P256 => {
            if !ctx.is_empty() {
                return Err(Error::InvalidArg);
            }
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(pk).map_err(|_| Error::InvalidArg)?;
            let signature = p256::ecdsa::Signature::from_slice(sig).map_err(|_| Error::InvalidArg)?;
            let digest = Sha256::digest(msg);
            vk.verify_prehash(&digest, &signature).map_err(|_| Error::AuthFailed)
        }
        Alg::MlDsa44 => mldsa_verify44(pk, msg, sig, ctx),
        Alg::MlDsa65 => mldsa_verify65(pk, msg, sig, ctx),
        Alg::MlDsa87 => mldsa_verify87(pk, msg, sig, ctx),
        _ => Err(Error::UnsupportedAlg),
    }
}

fn mldsa_verify44(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<(), Error> {
    use fips204::traits::{SerDes, Verifier};
    let pk = fips204::ml_dsa_44::PublicKey::try_from_bytes(
        pk.try_into().map_err(|_| Error::InvalidArg)?,
    )
    .map_err(|_| Error::InvalidArg)?;
    let sig: [u8; 2420] = sig.try_into().map_err(|_| Error::InvalidArg)?;
    if pk.verify(msg, &sig, ctx) {
        Ok(())
    } else {
        Err(Error::AuthFailed)
    }
}

fn mldsa_verify65(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<(), Error> {
    use fips204::traits::{SerDes, Verifier};
    let pk = fips204::ml_dsa_65::PublicKey::try_from_bytes(
        pk.try_into().map_err(|_| Error::InvalidArg)?,
    )
    .map_err(|_| Error::InvalidArg)?;
    let sig: [u8; 3309] = sig.try_into().map_err(|_| Error::InvalidArg)?;
    if pk.verify(msg, &sig, ctx) {
        Ok(())
    } else {
        Err(Error::AuthFailed)
    }
}

fn mldsa_verify87(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<(), Error> {
    use fips204::traits::{SerDes, Verifier};
    let pk = fips204::ml_dsa_87::PublicKey::try_from_bytes(
        pk.try_into().map_err(|_| Error::InvalidArg)?,
    )
    .map_err(|_| Error::InvalidArg)?;
    let sig: [u8; 4627] = sig.try_into().map_err(|_| Error::InvalidArg)?;
    if pk.verify(msg, &sig, ctx) {
        Ok(())
    } else {
        Err(Error::AuthFailed)
    }
}

pub fn kem_encapsulate(alg: Alg, ek: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    use fips203::traits::{Encaps, SerDes};
    match alg {
        Alg::MlKem512 => {
            let ek: [u8; 800] = ek.try_into().map_err(|_| Error::InvalidArg)?;
            let ek = fips203::ml_kem_512::EncapsKey::try_from_bytes(ek).map_err(|_| Error::InvalidArg)?;
            let (ss, ct) = ek.try_encaps().map_err(|_| Error::Internal)?;
            Ok((ct.into_bytes().to_vec(), ss.into_bytes().to_vec()))
        }
        Alg::MlKem768 => {
            let ek: [u8; 1184] = ek.try_into().map_err(|_| Error::InvalidArg)?;
            let ek = fips203::ml_kem_768::EncapsKey::try_from_bytes(ek).map_err(|_| Error::InvalidArg)?;
            let (ss, ct) = ek.try_encaps().map_err(|_| Error::Internal)?;
            Ok((ct.into_bytes().to_vec(), ss.into_bytes().to_vec()))
        }
        Alg::MlKem1024 => {
            let ek: [u8; 1568] = ek.try_into().map_err(|_| Error::InvalidArg)?;
            let ek = fips203::ml_kem_1024::EncapsKey::try_from_bytes(ek).map_err(|_| Error::InvalidArg)?;
            let (ss, ct) = ek.try_encaps().map_err(|_| Error::Internal)?;
            Ok((ct.into_bytes().to_vec(), ss.into_bytes().to_vec()))
        }
        Alg::X25519MlKem768 => hybrid_encaps(ek),
        _ => Err(Error::UnsupportedAlg),
    }
}

pub fn kem_decapsulate(
    session: &Session,
    alg: Alg,
    domain: &str,
    index: u64,
    ct: &[u8],
) -> Result<Vec<u8>, Error> {
    match alg {
        Alg::MlKem512 | Alg::MlKem768 | Alg::MlKem1024 => {
            mlkem_decap(session.rev(), alg, domain, index, ct)
        }
        Alg::X25519MlKem768 => hybrid_decap(session, domain, index, ct),
        _ => Err(Error::UnsupportedAlg),
    }
}

fn mlkem_decap(
    rev: &[u8; 32],
    alg: Alg,
    domain: &str,
    index: u64,
    ct: &[u8],
) -> Result<Vec<u8>, Error> {
    use fips203::traits::{Decaps, KeyGen, SerDes};
    let (d, z) = kem_seeds(rev, alg.derived_id()?, domain, index)?;
    let ss = match alg {
        Alg::MlKem512 => {
            let dk = fips203::ml_kem_512::KG::keygen_from_seed(*d, *z).1;
            let ct: [u8; 768] = ct.try_into().map_err(|_| Error::InvalidArg)?;
            let ct = fips203::ml_kem_512::CipherText::try_from_bytes(ct).map_err(|_| Error::InvalidArg)?;
            dk.try_decaps(&ct).map_err(|_| Error::Internal)?.into_bytes().to_vec()
        }
        Alg::MlKem768 => {
            let dk = fips203::ml_kem_768::KG::keygen_from_seed(*d, *z).1;
            let ct: [u8; 1088] = ct.try_into().map_err(|_| Error::InvalidArg)?;
            let ct = fips203::ml_kem_768::CipherText::try_from_bytes(ct).map_err(|_| Error::InvalidArg)?;
            dk.try_decaps(&ct).map_err(|_| Error::Internal)?.into_bytes().to_vec()
        }
        Alg::MlKem1024 => {
            let dk = fips203::ml_kem_1024::KG::keygen_from_seed(*d, *z).1;
            let ct: [u8; 1568] = ct.try_into().map_err(|_| Error::InvalidArg)?;
            let ct = fips203::ml_kem_1024::CipherText::try_from_bytes(ct).map_err(|_| Error::InvalidArg)?;
            dk.try_decaps(&ct).map_err(|_| Error::Internal)?.into_bytes().to_vec()
        }
        _ => return Err(Error::UnsupportedAlg),
    };
    Ok(ss)
}

pub fn x25519_agree(
    session: &Session,
    domain: &str,
    index: u64,
    peer_pub: &[u8; 32],
) -> Result<[u8; 32], Error> {
    let seed = seed32(session.rev(), AlgId::X25519, domain, index)?;
    let secret = StaticSecret::from(*seed);
    Ok(*contributory(secret.diffie_hellman(&PublicKey::from(*peer_pub)))?.as_bytes())
}

/// Rejects low-order peer points, which force an all-zero secret (RFC 7748, 6.1).
fn contributory(shared: SharedSecret) -> Result<SharedSecret, Error> {
    if shared.was_contributory() {
        Ok(shared)
    } else {
        Err(Error::InvalidArg)
    }
}

fn hybrid_encaps(ek: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    if ek.len() != 1184 + 32 {
        return Err(Error::InvalidArg);
    }
    let (kem_ct, kem_ss) = kem_encapsulate(Alg::MlKem768, &ek[..1184])?;
    let mut eph_seed = [0u8; 32];
    getrandom::getrandom(&mut eph_seed).map_err(|_| Error::Internal)?;
    let eph = StaticSecret::from(eph_seed);
    eph_seed.zeroize();
    let eph_pub = PublicKey::from(&eph);
    let mut peer = [0u8; 32];
    peer.copy_from_slice(&ek[1184..]);
    let x_ss = contributory(eph.diffie_hellman(&PublicKey::from(peer)))?;
    let mut ct = kem_ct;
    ct.extend_from_slice(eph_pub.as_bytes());
    Ok((ct, joined(kem_ss, x_ss.as_bytes())))
}

fn hybrid_decap(session: &Session, domain: &str, index: u64, ct: &[u8]) -> Result<Vec<u8>, Error> {
    if ct.len() != 1088 + 32 {
        return Err(Error::InvalidArg);
    }
    let kem_ss = kem_decapsulate(session, Alg::MlKem768, domain, index, &ct[..1088])?;
    let mut peer = [0u8; 32];
    peer.copy_from_slice(&ct[1088..]);
    let mut x_ss = x25519_agree(session, domain, index, &peer)?;
    let ss = joined(kem_ss, &x_ss);
    x_ss.zeroize();
    Ok(ss)
}

/// The hybrid shared secret, ML-KEM's then X25519's, in a vector allocated
/// once at its full size: growing the ML-KEM secret in place would leave a
/// copy of it in the freed block.
fn joined(mut kem_ss: Vec<u8>, x_ss: &[u8]) -> Vec<u8> {
    let mut ss = Vec::with_capacity(kem_ss.len() + x_ss.len());
    ss.extend_from_slice(&kem_ss);
    ss.extend_from_slice(x_ss);
    kem_ss.zeroize();
    ss
}

/// The P-256 key: d = (OKM mod (n - 1)) + 1, FIPS 186-5 A.2.1, over the
/// 48-byte OKM.
pub(crate) fn p256_signing(rev: &[u8; 32], domain: &str, index: u64) -> Result<p256::ecdsa::SigningKey, Error> {
    use crypto_bigint::{NonZero, U256, U384};
    const N_MINUS_1: NonZero<U256> =
        NonZero::<U256>::new_unwrap(U256::from_be_hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550"));
    let okm = derive(rev, AlgId::P256, domain, index)?;
    let mut c = U384::from_be_slice(&okm);
    let mut d = c.rem(&N_MINUS_1).wrapping_add(&U256::ONE);
    let mut bytes = d.to_be_bytes();
    let key = p256::SecretKey::from_slice(bytes.as_ref()).map(p256::ecdsa::SigningKey::from);
    c.zeroize();
    d.zeroize();
    bytes.as_mut().zeroize();
    key.map_err(|_| Error::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::{seal_known, unseal, Profile};

    fn session_from_fixture() -> Session {
        let rev = [0x11u8; 32];
        let salt = [0x22u8; 16];
        let sa = seal_known(Profile::Mobile, 0, b"ops-cred", &salt, &rev).unwrap();
        unseal(&sa, b"ops-cred").unwrap()
    }

    #[test]
    fn signatures_and_kem_round_trip() {
        let session = session_from_fixture();
        for alg in [Alg::MlDsa65, Alg::MlDsa44, Alg::Ed25519, Alg::P256] {
            let pk = public_key(&session, alg, "tls-server", 0).unwrap();
            assert_eq!(pk.len(), alg.public_len());
            let msg = b"ace-pqc-toolkit";
            let sig = sign(&session, alg, "tls-server", 0, msg, &[]).unwrap();
            let sig2 = sign(&session, alg, "tls-server", 0, msg, &[]).unwrap();
            assert_eq!(sig, sig2, "{}", alg.spec_id());
            verify(alg, &pk, msg, &sig, &[]).unwrap();
            assert!(verify(alg, &pk, b"other", &sig, &[]).is_err());
        }

        let ek = public_key(&session, Alg::MlKem768, "encryption", 0).unwrap();
        let (ct, ss) = kem_encapsulate(Alg::MlKem768, &ek).unwrap();
        let opened = kem_decapsulate(&session, Alg::MlKem768, "encryption", 0, &ct).unwrap();
        assert_eq!(ss, opened);

        let hek = public_key(&session, Alg::X25519MlKem768, "encryption", 0).unwrap();
        assert_eq!(hek.len(), 1216);
        let (hct, hss) = kem_encapsulate(Alg::X25519MlKem768, &hek).unwrap();
        assert_eq!(hct.len(), 1120);
        assert_eq!(hss.len(), 64);
        let hopen = kem_decapsulate(&session, Alg::X25519MlKem768, "encryption", 0, &hct).unwrap();
        assert_eq!(hss, hopen);

        let xpub = public_key(&session, Alg::X25519, "encryption", 1).unwrap();
        let mut peer = [0u8; 32];
        peer.copy_from_slice(&xpub);
        let shared = x25519_agree(&session, "encryption", 1, &peer).unwrap();
        assert_ne!(shared, [0u8; 32]);
    }

    /// Recorded when derivation moved to ACE-GF Derive. A change here
    /// changes every deployed identity.
    #[test]
    fn keys_and_signatures_match_recorded_values() {
        let short = |bytes: &[u8]| hex::encode(&Sha256::digest(bytes)[..16]);
        let session = Session::from_rev(&[0x11; 32]).unwrap();
        for (name, key, signature) in [
            ("ML-DSA-44", "8ec34cd1c6e838a8b3c4bdc86ab47630", "68014025ca234aba96606124b4099c82"),
            ("ML-DSA-65", "e40364404241f7c86be38ff960bde376", "e0636552920e713bd248c99fadc315a8"),
            ("ML-DSA-87", "0e9b3e6d96ac6925fdf4380ae05c7916", "90ebe94a3a902a674ec342f47a16bd7b"),
            ("ML-KEM-512", "36f2d069dcd36688a433cba8ab889423", ""),
            ("ML-KEM-768", "05ace84f34329464b55126514c8668aa", ""),
            ("ML-KEM-1024", "078fc43d37432999ea92e388e1943799", ""),
            ("Ed25519", "7d928b184bc16e7a985e82af5abeb77c", "c880621a03d33d79cb3467ee1130422d"),
            ("X25519", "370af1d9fffc836fb2e4951bbdbab6a2", ""),
            ("P-256", "e1c8405262460bbbbd443d93b14f0f69", "897223b34d14a5d2d2bafcc530f0b938"),
        ] {
            let alg = Alg::parse(name).unwrap();
            assert_eq!(short(&public_key(&session, alg, if alg.is_kem() || alg == Alg::X25519 { "encryption" } else { "signing" }, 7).unwrap()), key, "{name}");
            let signed = sign(&session, alg, "signing", 7, b"golden", b"");
            assert_eq!(signed.map(|s| short(&s)).unwrap_or_default(), signature, "{name}");
        }
    }

    #[test]
    fn a_context_is_never_silently_ignored() {
        let session = session_from_fixture();
        for alg in [Alg::P256, Alg::Ed25519] {
            let pk = public_key(&session, alg, "signing", 0).unwrap();
            let sig = sign(&session, alg, "signing", 0, b"m", b"").unwrap();
            assert_eq!(sign(&session, alg, "signing", 0, b"m", b"ctx"), Err(Error::InvalidArg));
            assert_eq!(verify(alg, &pk, b"m", &sig, b"ctx"), Err(Error::InvalidArg));
        }
        let pk = public_key(&session, Alg::MlDsa65, "signing", 0).unwrap();
        let sig = sign(&session, Alg::MlDsa65, "signing", 0, b"m", b"a").unwrap();
        verify(Alg::MlDsa65, &pk, b"m", &sig, b"a").unwrap();
        assert!(verify(Alg::MlDsa65, &pk, b"m", &sig, b"b").is_err());
    }

    #[test]
    fn low_order_points_are_rejected() {
        let session = session_from_fixture();
        let mut one = [0u8; 32];
        one[0] = 1;
        for point in [[0u8; 32], one] {
            assert!(x25519_agree(&session, "encryption", 0, &point).is_err());
            let mut ek = public_key(&session, Alg::X25519MlKem768, "encryption", 0).unwrap();
            let (mut ct, _) = kem_encapsulate(Alg::X25519MlKem768, &ek).unwrap();
            ct[1088..].copy_from_slice(&point);
            assert!(kem_decapsulate(&session, Alg::X25519MlKem768, "encryption", 0, &ct).is_err());
            ek[1184..].copy_from_slice(&point);
            assert!(kem_encapsulate(Alg::X25519MlKem768, &ek).is_err());
        }
        // Identity public key with R = identity and S = 0.
        let mut sig = [0u8; 64];
        sig[0] = 1;
        assert!(verify(Alg::Ed25519, &one, b"any message", &sig, b"").is_err());
    }

    /// Derived P-256 keys sign digests (DER ECDSA); schemes must fit the
    /// algorithm and the digest length; keys that are never derived refuse.
    #[test]
    fn p256_signs_digests_and_schemes_are_checked() {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        let session = session_from_fixture();
        let pk = public_key(&session, Alg::P256, "tls-server", 0).unwrap();
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&pk).unwrap();
        for (scheme, digest) in [("ecdsa-sha256", vec![7u8; 32]), ("ecdsa-sha384", vec![7u8; 48])] {
            let der = sign_digest(&session, Alg::P256, "tls-server", 0, scheme, &digest).unwrap();
            let sig = p256::ecdsa::Signature::from_der(&der).unwrap();
            vk.verify_prehash(&digest, &sig).unwrap();
        }
        for (alg, scheme, len, err) in [
            (Alg::P256, "ecdsa-sha256", 48, Error::InvalidArg),
            (Alg::P256, "rsa-pss-sha256", 32, Error::UnsupportedAlg),
            (Alg::P256, "ecdsa-sha1", 20, Error::InvalidArg),
            (Alg::Ed25519, "ecdsa-sha256", 32, Error::UnsupportedAlg),
            (Alg::P384, "ecdsa-sha384", 48, Error::UnsupportedAlg),
            (Alg::Rsa, "rsa-pss-sha256", 32, Error::UnsupportedAlg),
        ] {
            assert_eq!(
                sign_digest(&session, alg, "tls-server", 0, scheme, &vec![1; len]),
                Err(err),
                "{} {scheme}",
                alg.spec_id()
            );
        }
        for alg in [Alg::P384, Alg::Rsa] {
            assert_eq!(public_key(&session, alg, "tls-server", 0), Err(Error::UnsupportedAlg));
        }
    }

    /// The P-256 scalar of the ACE-GF Derive vector: d = (OKM mod (n - 1)) + 1.
    #[test]
    fn p256_matches_the_acegf_vector() {
        let rev: [u8; 32] =
            hex::decode("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
                .unwrap()
                .try_into()
                .unwrap();
        let sk = p256_signing(&rev, "signing", 0).unwrap();
        assert_eq!(
            hex::encode(sk.to_bytes()),
            "568c84a80b832bd8b93b3033d8cd3fa9d552a96c10a8dc34bcd07deb2dea12d0"
        );
    }
}
