// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

use aes_gcm_siv::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce, Tag};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::Engine;
use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;
use crate::session::Session;

/// The ACE-GF sealed artifact (draft-acelabs-acegf-protocol), version 0x01:
/// magic, version, profile, auth_index, salt, ciphertext, tag.
pub const SA_LEN: usize = 74;
pub const MAGIC: [u8; 4] = [0x41, 0x43, 0x45, 0x00];
pub const VERSION: u8 = 0x01;
pub const N_FIXED: [u8; 12] = [0u8; 12];
pub const PEM_BEGIN: &str = "-----BEGIN ACEGF SEALED ARTIFACT-----";
pub const PEM_END: &str = "-----END ACEGF SEALED ARTIFACT-----";
/// Magic, version, profile and auth_index: the AAD.
const HEADER_LEN: usize = 10;

/// The ACE-GF Sealing Profiles: Argon2id memory (MiB), passes, lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Mobile,
    Standard,
    Paranoid,
}

impl Profile {
    pub fn id(self) -> u8 {
        match self {
            Self::Mobile => 0x01,
            Self::Standard => 0x02,
            Self::Paranoid => 0x03,
        }
    }

    pub fn from_id(id: u8) -> Result<Self, Error> {
        match id {
            0x01 => Ok(Self::Mobile),
            0x02 => Ok(Self::Standard),
            0x03 => Ok(Self::Paranoid),
            _ => Err(Error::InvalidArg),
        }
    }

    pub fn parse(name: &str) -> Result<Self, Error> {
        match name {
            "mobile" => Ok(Self::Mobile),
            "standard" => Ok(Self::Standard),
            "paranoid" => Ok(Self::Paranoid),
            _ => Err(Error::InvalidArg),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Mobile => "mobile",
            Self::Standard => "standard",
            Self::Paranoid => "paranoid",
        }
    }

    /// (memory in KiB, passes, lanes)
    pub fn argon2(self) -> (u32, u32, u32) {
        match self {
            Self::Mobile => (64 * 1024, 3, 1),
            Self::Standard => (256 * 1024, 4, 2),
            Self::Paranoid => (1024 * 1024, 8, 4),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SealedArtifact {
    pub bytes: [u8; SA_LEN],
}

impl SealedArtifact {
    pub fn profile(&self) -> Profile {
        Profile::from_id(self.bytes[5]).expect("checked when parsed or sealed")
    }

    pub fn auth_index(&self) -> u32 {
        u32::from_be_bytes(self.bytes[6..10].try_into().unwrap())
    }

    pub fn to_pem(&self) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(self.bytes);
        let mut body = String::new();
        for (i, chunk) in b64.as_bytes().chunks(64).enumerate() {
            if i > 0 {
                body.push('\n');
            }
            body.push_str(std::str::from_utf8(chunk).unwrap());
        }
        format!("{PEM_BEGIN}\n{body}\n{PEM_END}\n")
    }
}

pub fn parse_sa(bytes: &[u8]) -> Result<SealedArtifact, Error> {
    if bytes.len() != SA_LEN {
        return Err(Error::InvalidArg);
    }
    if bytes[0..4] != MAGIC || bytes[4] != VERSION {
        return Err(Error::InvalidMagic);
    }
    Profile::from_id(bytes[5])?;
    Ok(SealedArtifact { bytes: bytes.try_into().unwrap() })
}

pub fn parse_sa_bytes(input: &[u8]) -> Result<SealedArtifact, Error> {
    // Binary is matched before trimming: its last byte may be whitespace.
    if input.len() == SA_LEN && input.starts_with(&MAGIC) {
        return parse_sa(input);
    }
    let trimmed = trim_ascii(input);
    let text = std::str::from_utf8(trimmed).map_err(|_| Error::InvalidArg)?;
    if text.contains(PEM_BEGIN) {
        let start = text.find(PEM_BEGIN).ok_or(Error::InvalidArg)? + PEM_BEGIN.len();
        let end = text.find(PEM_END).ok_or(Error::InvalidArg)?;
        if end < start {
            return Err(Error::InvalidArg);
        }
        let body: String = text[start..end].chars().filter(|c| !c.is_whitespace()).collect();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|_| Error::InvalidArg)?;
        return parse_sa(&raw);
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&compact) {
        if raw.len() == SA_LEN {
            return parse_sa(&raw);
        }
    }
    Err(Error::InvalidArg)
}

fn trim_ascii(input: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = input.len();
    while s < e && input[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && input[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    &input[s..e]
}

/// The credential as Argon2id takes it: NFKC-normalized UTF-8, so that one
/// visible credential opens the artifact on every platform.
fn encode_credential(cred: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    use unicode_normalization::UnicodeNormalization;
    let text = std::str::from_utf8(cred).map_err(|_| Error::InvalidArg)?;
    if text.is_empty() {
        return Err(Error::InvalidArg);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut buf = [0u8; 4];
    for c in text.nfkc() {
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
    buf.zeroize();
    Ok(out)
}

fn k_seal(profile: Profile, cred: &[u8], salt: &[u8], auth_index: u32) -> Result<Zeroizing<[u8; 32]>, Error> {
    if salt.len() != 16 {
        return Err(Error::InvalidArg);
    }
    let password = encode_credential(cred)?;
    let mut argon_salt = [0u8; 20];
    argon_salt[..16].copy_from_slice(salt);
    argon_salt[16..].copy_from_slice(&auth_index.to_be_bytes());
    let (m, t, p) = profile.argon2();
    let argon = Params::new(m, t, p, Some(32)).map_err(|_| Error::InvalidArg)?;
    // The key is computed from the last blocks, so the memory is wiped too.
    let mut blocks = Zeroizing::new(vec![Block::default(); argon.block_count()]);
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into_with_memory(&password, &argon_salt, &mut *key, blocks.as_mut_slice())
        .map_err(|_| Error::Internal)?;
    Ok(key)
}

fn header(profile: Profile, auth_index: u32) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[0..4].copy_from_slice(&MAGIC);
    out[4] = VERSION;
    out[5] = profile.id();
    out[6..10].copy_from_slice(&auth_index.to_be_bytes());
    out
}

pub fn seal(profile: Profile, cred: &[u8]) -> Result<SealedArtifact, Error> {
    let mut rev = Zeroizing::new([0u8; 32]);
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut *rev).map_err(|_| Error::Internal)?;
    getrandom::getrandom(&mut salt).map_err(|_| Error::Internal)?;
    seal_known(profile, 0, cred, &salt, &rev)
}

pub fn seal_known(
    profile: Profile,
    auth_index: u32,
    cred: &[u8],
    salt: &[u8; 16],
    rev: &[u8; 32],
) -> Result<SealedArtifact, Error> {
    let key = k_seal(profile, cred, salt, auth_index)?;
    let head = header(profile, auth_index);
    let cipher = Aes256GcmSiv::new_from_slice(&*key).map_err(|_| Error::Internal)?;
    let sealed = cipher
        .encrypt(Nonce::from_slice(&N_FIXED), Payload { msg: rev, aad: &head })
        .map_err(|_| Error::Internal)?;
    let mut bytes = [0u8; SA_LEN];
    bytes[..HEADER_LEN].copy_from_slice(&head);
    bytes[10..26].copy_from_slice(salt);
    bytes[26..].copy_from_slice(&sealed);
    Ok(SealedArtifact { bytes })
}

/// REV is decrypted in place inside the session's locked page. Returning it
/// by value would leave copies in the stack frames it passes through.
pub fn unseal(sa: &SealedArtifact, cred: &[u8]) -> Result<Session, Error> {
    let profile = Profile::from_id(sa.bytes[5])?;
    let (ct, tag) = sa.bytes[26..].split_at(32);
    let key = k_seal(profile, cred, &sa.bytes[10..26], sa.auth_index())?;
    let cipher = Aes256GcmSiv::new_from_slice(&*key).map_err(|_| Error::Internal)?;
    Session::fill(|rev| {
        rev.copy_from_slice(ct);
        cipher
            .decrypt_in_place_detached(Nonce::from_slice(&N_FIXED), &sa.bytes[..HEADER_LEN], rev, Tag::from_slice(tag))
            .map_err(|_| Error::AuthFailed)
    })
}

/// Re-seals the REV under a new credential and profile, keeping auth_index:
/// every key stays the same.
pub fn rotate(sa: &SealedArtifact, cred_old: &[u8], cred_new: &[u8], profile: Profile) -> Result<SealedArtifact, Error> {
    let session = unseal(sa, cred_old)?;
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|_| Error::Internal)?;
    seal_known(profile, sa.auth_index(), cred_new, &salt, session.rev())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(profile: Profile, auth_index: u32, cred: &str, salt: &str, rev: &str) -> SealedArtifact {
        let salt: [u8; 16] = hex::decode(salt).unwrap().try_into().unwrap();
        let rev: [u8; 32] = hex::decode(rev).unwrap().try_into().unwrap();
        seal_known(profile, auth_index, cred.as_bytes(), &salt, &rev).unwrap()
    }

    /// The sealing vectors of draft-acelabs-acegf-protocol, byte for byte.
    #[test]
    fn sealing_matches_the_acegf_vectors() {
        let sa = sealed(
            Profile::Standard,
            1,
            "password123",
            "0102030405060708090a0b0c0d0e0f10",
            "f0e1d2c3b4a5968778695a4b3c2d1e0f00112233445566778899aabbccddeeff",
        );
        assert_eq!(
            hex::encode(sa.bytes),
            "41434500010200000001\
             0102030405060708090a0b0c0d0e0f10\
             2e0c00adf3e1072722810983a8023f51ca14ec9b534439808f5a2dcc37eef085\
             22b0f34412f52535b72bb1559f602b22"
        );
        let rev = unseal(&parse_sa(&sa.bytes).unwrap(), b"password123").unwrap();
        assert_eq!(hex::encode(rev.rev()), "f0e1d2c3b4a5968778695a4b3c2d1e0f00112233445566778899aabbccddeeff");

        let sa = sealed(
            Profile::Mobile,
            0,
            "\u{5bc6}\u{7801}123",
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        );
        assert_eq!(
            hex::encode(sa.bytes),
            "41434500010100000000\
             f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff\
             5dc59b61d5913ce21217872d96c85dd03bd73d1e06006d3d6d8a73683f3692eb\
             0cc855fdc1a0645742caadc28bbeae30"
        );
    }

    #[test]
    fn credentials_are_nfkc_normalized() {
        let salt = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let decomposed = k_seal(Profile::Mobile, "Cafe\u{301}".as_bytes(), &salt, 0).unwrap();
        let composed = k_seal(Profile::Mobile, "Caf\u{e9}".as_bytes(), &salt, 0).unwrap();
        assert_eq!(hex::encode(*decomposed), "7624b2f0ae76df42aacc1bd25a68088b119694acc3fc096e7b94b8d23f4dad55");
        assert_eq!(*decomposed, *composed);
        assert_eq!(k_seal(Profile::Mobile, b"\xff", &salt, 0), Err(Error::InvalidArg));
        assert_eq!(k_seal(Profile::Mobile, b"", &salt, 0), Err(Error::InvalidArg));
    }

    #[test]
    fn header_fields_are_authenticated() {
        let sa = seal(Profile::Mobile, b"c").unwrap();
        assert!(unseal(&sa, b"c").is_ok());
        for i in [5usize, 9] {
            let mut bytes = sa.bytes;
            bytes[i] ^= 1;
            if let Ok(changed) = parse_sa(&bytes) {
                assert!(unseal(&changed, b"c").is_err(), "byte {i}");
            }
        }
        assert!(unseal(&sa, b"d").is_err());
    }

    #[test]
    fn rotate_preserves_rev_and_auth_index() {
        let rev = [7u8; 32];
        let sa = seal_known(Profile::Mobile, 5, b"old", &[1; 16], &rev).unwrap();
        let sa2 = rotate(&sa, b"old", b"new", Profile::Mobile).unwrap();
        assert_eq!(sa2.auth_index(), 5);
        assert_eq!(unseal(&sa2, b"new").unwrap().rev(), &rev);
        assert!(unseal(&sa2, b"old").is_err());
    }

    #[test]
    fn pem_and_raw_forms_parse() {
        let sa = seal(Profile::Mobile, b"pem-cred").unwrap();
        assert_eq!(parse_sa_bytes(sa.to_pem().as_bytes()).unwrap().bytes, sa.bytes);
        let mut raw = sa.bytes;
        for last in *b" \t\n\r\x0c" {
            raw[SA_LEN - 1] = last;
            assert_eq!(parse_sa_bytes(&raw).unwrap().bytes, raw);
        }
    }

    #[test]
    fn other_formats_and_profiles_are_refused() {
        let mut raw = seal(Profile::Mobile, b"c").unwrap().bytes;
        raw[3] = 0x02;
        assert_eq!(parse_sa(&raw), Err(Error::InvalidMagic));
        raw[3] = 0x00;
        raw[4] = 0x02;
        assert_eq!(parse_sa(&raw), Err(Error::InvalidMagic));
        raw[4] = 0x01;
        for profile in [0x00, 0x04] {
            raw[5] = profile;
            assert_eq!(parse_sa(&raw), Err(Error::InvalidArg));
        }
        assert_eq!(parse_sa(&[0; 80]), Err(Error::InvalidArg));
    }
}
