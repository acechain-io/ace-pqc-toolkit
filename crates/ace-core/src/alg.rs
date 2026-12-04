// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

use crate::error::Error;
use crate::kdf::AlgId;

/// Algorithm names, plus the hybrid name used by OpenSSL / TLS.
/// `X25519MLKEM768` has no ACE-GF AlgID: it derives `ML-KEM-768` and
/// `X25519` under the same domain and index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    MlKem512,
    MlKem768,
    MlKem1024,
    Ed25519,
    X25519,
    P256,
    X25519MlKem768,
    /// ECDSA P-384 and RSA are never derived. An agent that holds such a
    /// key signs digests with it (`Op::SignDigest`).
    P384,
    Rsa,
}

impl Alg {
    pub fn parse(id: &str) -> Result<Self, Error> {
        Ok(match id {
            "ML-DSA-44" => Self::MlDsa44,
            "ML-DSA-65" => Self::MlDsa65,
            "ML-DSA-87" => Self::MlDsa87,
            "ML-KEM-512" => Self::MlKem512,
            "ML-KEM-768" => Self::MlKem768,
            "ML-KEM-1024" => Self::MlKem1024,
            "Ed25519" => Self::Ed25519,
            "X25519" => Self::X25519,
            "P-256" => Self::P256,
            "X25519MLKEM768" => Self::X25519MlKem768,
            "P-384" => Self::P384,
            "RSA" => Self::Rsa,
            _ => return Err(Error::UnsupportedAlg),
        })
    }

    pub fn spec_id(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
            Self::Ed25519 => "Ed25519",
            Self::X25519 => "X25519",
            Self::P256 => "P-256",
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::P384 => "P-384",
            Self::Rsa => "RSA",
        }
    }

    /// Algorithms whose keys only an agent holds: nothing derives them.
    pub fn is_held_only(self) -> bool {
        matches!(self, Self::P384 | Self::Rsa)
    }

    /// The ACE-GF AlgID the key is derived under; the hybrid has none and
    /// derives its two parts.
    pub(crate) fn derived_id(self) -> Result<AlgId, Error> {
        Ok(match self {
            Self::MlDsa44 => AlgId::MlDsa44,
            Self::MlDsa65 => AlgId::MlDsa65,
            Self::MlDsa87 => AlgId::MlDsa87,
            Self::MlKem512 => AlgId::MlKem512,
            Self::MlKem768 => AlgId::MlKem768,
            Self::MlKem1024 => AlgId::MlKem1024,
            Self::Ed25519 => AlgId::Ed25519,
            Self::X25519 => AlgId::X25519,
            Self::P256 => AlgId::P256,
            Self::X25519MlKem768 | Self::P384 | Self::Rsa => return Err(Error::UnsupportedAlg),
        })
    }

    /// Whether ACE-GF permits keys of this algorithm in `domain`: signature
    /// algorithms in signature domains, the others in encryption domains.
    pub fn permitted_in(self, domain: &str) -> bool {
        let signature = !(self.is_kem() || self == Self::X25519);
        crate::kdf::DOMAINS.iter().any(|(name, _, s)| *name == domain && *s == signature)
    }

    /// Name OpenSSL's keymgmt fetch expects in a store object.
    pub fn openssl_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ED25519",
            Self::P256 | Self::P384 => "EC",
            other => other.spec_id(),
        }
    }

    pub fn seed_len(self) -> usize {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => 64,
            Self::X25519MlKem768 | Self::P384 | Self::Rsa => 0,
            _ => 32,
        }
    }

    pub fn public_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::MlKem512 => 800,
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
            Self::Ed25519 | Self::X25519 => 32,
            Self::P256 => 65,
            Self::X25519MlKem768 => 1184 + 32,
            Self::P384 => 97,
            // DER SubjectPublicKeyInfo of any size, as the agent returns it.
            Self::Rsa => 0,
        }
    }

    pub fn signature_len(self) -> Option<usize> {
        Some(match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::Ed25519 => 64,
            Self::P256 => 64,
            _ => return None,
        })
    }

    pub fn ciphertext_len(self) -> Option<usize> {
        Some(match self {
            Self::MlKem512 => 768,
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
            Self::X25519MlKem768 => 1088 + 32,
            _ => return None,
        })
    }

    pub fn shared_secret_len(self) -> Option<usize> {
        Some(match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 | Self::X25519 => 32,
            Self::X25519MlKem768 => 64,
            _ => return None,
        })
    }

    pub fn security_bits(self) -> i32 {
        match self {
            Self::MlDsa44 | Self::MlKem512 | Self::Ed25519 | Self::X25519 | Self::P256 => 128,
            Self::MlDsa65 | Self::MlKem768 | Self::X25519MlKem768 | Self::P384 => 192,
            Self::MlDsa87 | Self::MlKem1024 => 256,
            // At least RSA-2048; agents refuse smaller keys.
            Self::Rsa => 112,
        }
    }

    pub fn is_pure_signature(self) -> bool {
        matches!(
            self,
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 | Self::Ed25519
        )
    }

    pub fn is_kem(self) -> bool {
        matches!(
            self,
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 | Self::X25519MlKem768
        )
    }
}
