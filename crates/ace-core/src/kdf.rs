// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! ACE-GF Derive (draft-acelabs-acegf-protocol): HKDF-SHA256 over the REV with
//! a 32-byte zero salt and the 23-byte context "ACE-GF v1 derive" || AlgID
//! || Domain || Index. The AlgID fixes the output length, so no context is
//! ever expanded to two lengths.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::Error;

pub const HKDF_SALT: [u8; 32] = [0u8; 32];
pub const LABEL: &[u8; 16] = b"ACE-GF v1 derive";

/// The ACE-GF algorithms this implementation derives keys for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgId {
    Ed25519,
    X25519,
    MlDsa44,
    MlKem768,
    MlDsa65,
    MlDsa87,
    MlKem512,
    MlKem1024,
    P256,
    SlhDsaSha2_128s,
}

impl AlgId {
    pub fn code(self) -> u16 {
        match self {
            Self::Ed25519 => 0x0001,
            Self::X25519 => 0x0003,
            Self::MlDsa44 => 0x0004,
            Self::MlKem768 => 0x0005,
            Self::MlDsa65 => 0x0006,
            Self::MlDsa87 => 0x0007,
            Self::MlKem512 => 0x0008,
            Self::MlKem1024 => 0x0009,
            Self::P256 => 0x000B,
            Self::SlhDsaSha2_128s => 0x000E,
        }
    }

    /// The HKDF output length L of the AlgID.
    pub fn output_len(self) -> usize {
        match self {
            Self::Ed25519 | Self::X25519 | Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => 32,
            Self::P256 | Self::SlhDsaSha2_128s => 48,
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => 64,
        }
    }

    fn is_signature(self) -> bool {
        !matches!(self, Self::X25519 | Self::MlKem512 | Self::MlKem768 | Self::MlKem1024)
    }
}

/// The ACE-GF Usage Domains, by the names used in URIs, policies, proof
/// records and the command line, and whether they are for signature
/// algorithms (otherwise key agreement and encapsulation).
pub const DOMAINS: [(&str, u8, bool); 7] = [
    ("signing", 0x01, true),
    ("encryption", 0x02, false),
    ("authentication", 0x03, true),
    ("key-wrapping", 0x04, false),
    ("tls-server", 0x05, true),
    ("tls-client", 0x06, true),
    ("key-anchor", 0x07, true),
];

/// The code of a domain name, if it is registered.
pub fn domain_code(name: &str) -> Option<u8> {
    DOMAINS.iter().find(|(n, _, _)| *n == name).map(|(_, code, _)| *code)
}

/// The context string: fails with `InvalidArg` for an unregistered domain,
/// a domain not permitted for the algorithm, or an index beyond 32 bits.
pub fn encode_ctx(alg: AlgId, domain: &str, index: u64) -> Result<[u8; 23], Error> {
    let (_, code, signature) = DOMAINS.iter().find(|(n, _, _)| *n == domain).ok_or(Error::InvalidArg)?;
    if *signature != alg.is_signature() {
        return Err(Error::InvalidArg);
    }
    let index = u32::try_from(index).map_err(|_| Error::InvalidArg)?;
    let mut info = [0u8; 23];
    info[..16].copy_from_slice(LABEL);
    info[16..18].copy_from_slice(&alg.code().to_be_bytes());
    info[18] = *code;
    info[19..].copy_from_slice(&index.to_be_bytes());
    Ok(info)
}

/// Derive: the OKM of `alg` for `domain` and `index`.
pub fn derive(rev: &[u8; 32], alg: AlgId, domain: &str, index: u64) -> Result<Zeroizing<Vec<u8>>, Error> {
    let info = encode_ctx(alg, domain, index)?;
    let hk = Hkdf::<Sha256>::new(Some(&HKDF_SALT), rev);
    let mut out = Zeroizing::new(vec![0u8; alg.output_len()]);
    hk.expand(&info, &mut out).map_err(|_| Error::Internal)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HKDF keeps the PRK in an HMAC state, and AES keeps round keys; both
    /// can derive or open what they protect, so they must wipe on drop.
    /// `hmac::Hmac` does not carry the marker itself: its state is two
    /// SHA-256 cores and a block buffer, and those are what wipe.
    #[test]
    fn key_holding_states_wipe_on_drop() {
        use sha2::digest::block_api::{Buffer, CoreProxy};
        fn wiped<T: zeroize::ZeroizeOnDrop>() {}
        type Core = <Sha256 as CoreProxy>::Core;
        wiped::<Core>();
        wiped::<Buffer<Core>>();
        wiped::<aes::Aes256>();
    }

    const REV: &str = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";

    fn okm(alg: AlgId, domain: &str, index: u64) -> String {
        let rev: [u8; 32] = hex::decode(REV).unwrap().try_into().unwrap();
        hex::encode(&*derive(&rev, alg, domain, index).unwrap())
    }

    /// The Derive vectors of draft-acelabs-acegf-protocol, for every AlgID
    /// implemented here that the draft gives a vector for.
    #[test]
    fn derive_matches_the_acegf_vectors() {
        assert_eq!(
            okm(AlgId::Ed25519, "signing", 0),
            "9e8c2ae52daf1a8402383b3e32f55d0841646618f5d7e441d5ee9b1701e47364"
        );
        assert_eq!(
            okm(AlgId::Ed25519, "signing", 1),
            "51017116b5f9ed9f2152880767b11e69787b7b25cb8c327265edc2a6a4ad6f80"
        );
        assert_eq!(
            okm(AlgId::X25519, "encryption", 0),
            "f600e9f7e550f821dbfd1b4e4c9d12949af6f695a72188e53f0bb85de6c37c0c"
        );
        assert_eq!(
            okm(AlgId::MlDsa44, "signing", 0),
            "26f7c1b38d357d58478d71240f40bd93e44869cf7cb0116f0400b978d257d26c"
        );
        assert_eq!(
            okm(AlgId::MlKem768, "encryption", 0),
            "c7bf4cfa1519a69ce1884250deeacf26c6ea448c6f60ad2ca5ebdaf510cfd322\
             7bc58afe267e1e675fb373e0ceb2b699490fd58c38f31393f048a271e3543f4a"
        );
        // The application domains registered with ACE PQC Toolkit.
        assert_eq!(
            okm(AlgId::MlDsa65, "tls-server", 0),
            "f91a1dcf4fb69aaffb2a77b0f8758a48543797bfa568c3a9e5bb5f50840f8881"
        );
        assert_eq!(
            okm(AlgId::MlDsa65, "tls-client", 0),
            "c76631e5da378500c1a6882675709f02b60b1b9ed35423142ac1fdf2d54bedf1"
        );
        assert_eq!(
            okm(AlgId::SlhDsaSha2_128s, "key-anchor", 5),
            "5081c3386b562229443a5fb60f5002a3ebaced49ea87a4cf6137d2aa40545228\
             152872bfbeca5cc50f5dc84ee2aab1db"
        );
        assert_eq!(
            okm(AlgId::P256, "signing", 0),
            "3e5d8802c909cb1ce796746f2417e47f29836041e251d58a346f8aeddac4a6d0\
             8b3ad0e3634ec7feb02a4246243e533f"
        );
    }

    #[test]
    fn contexts_outside_the_registry_are_refused() {
        let ok = encode_ctx(AlgId::MlDsa65, "tls-server", 7).unwrap();
        assert_eq!(hex::encode(ok), "4143452d474620763120646572697665000605 00000007".replace(' ', ""));
        for (alg, domain, index) in [
            (AlgId::MlDsa65, "tls", 0),
            (AlgId::MlDsa65, "", 0),
            (AlgId::MlDsa65, "encryption", 0),
            (AlgId::MlKem768, "tls-server", 0),
            (AlgId::X25519, "signing", 0),
            (AlgId::Ed25519, "signing", u64::from(u32::MAX) + 1),
        ] {
            assert_eq!(encode_ctx(alg, domain, index), Err(Error::InvalidArg), "{alg:?} {domain} {index}");
        }
        assert!(encode_ctx(AlgId::Ed25519, "signing", u64::from(u32::MAX)).is_ok());
    }
}
