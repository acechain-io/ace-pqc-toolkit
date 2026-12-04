// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! An implementation of ACE-GF (draft-acelabs-acegf-protocol): the sealed
//! artifact (Argon2id with the ACE-GF Sealing Profiles, AES-256-GCM-SIV) and
//! Derive (HKDF-SHA256 with the 23-byte context), with ML-DSA (`fips204`),
//! ML-KEM (`fips203`), SLH-DSA (`fips205`), Ed25519, X25519 and P-256.

pub mod agent;
pub mod anchor;
mod alg;
mod artifact;
mod credential;
mod error;
mod file;
mod kdf;
mod ops;
mod session;
mod wrap;

pub use alg::Alg;
pub use artifact::{
    parse_sa, parse_sa_bytes, rotate, seal, seal_known, unseal, Profile, SealedArtifact, MAGIC,
    SA_LEN,
};
pub use credential::{load_new_credential, load_process_credential};
pub use error::Error;
pub use file::{create_artifact, read_artifact, replace_artifact};
pub use kdf::{derive, domain_code, encode_ctx, AlgId, DOMAINS};
pub use ops::{
    check_digest_scheme, kem_decapsulate, kem_encapsulate, public_key, sign, sign_digest, verify,
    x25519_agree, DIGEST_SCHEMES,
};
pub use session::{harden_process, Session};
pub use wrap::{wrap_for_import, WrappedKey};

use std::path::Path;

pub fn unseal_file(path: &Path) -> Result<Session, Error> {
    let bytes = read_artifact(path).map_err(|_| Error::InvalidArg)?;
    let sa = parse_sa_bytes(&bytes)?;
    let cred = load_process_credential()?;
    unseal(&sa, &cred)
}
