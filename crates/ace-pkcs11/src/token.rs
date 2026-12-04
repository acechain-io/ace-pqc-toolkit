// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! The token's keys, their objects and attributes, and signing.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use ace_core::agent::{AgentClient, CallerKey, Op, Request, Target, MAX_FRAME};
use ace_core::{unseal_file, Alg, Error, Session};
use cryptoki_sys::*;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use crate::config::{KeySpec, Source};
use crate::der;

/// Where signatures are made: in this process from an unsealed artifact,
/// or by an agent. Only the agent's policy limits what may be signed.
pub enum Backend {
    Local(Session),
    Agent(AgentClient),
}

impl Backend {
    fn run(&self, request: &Request) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self {
            Backend::Local(session) => request.execute(session),
            Backend::Agent(client) => client.call(request),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    fn of_len(len: usize) -> Option<Self> {
        [Hash::Sha256, Hash::Sha384, Hash::Sha512].into_iter().find(|h| h.len() == len)
    }

    fn name(self) -> &'static str {
        match self {
            Hash::Sha256 => "sha256",
            Hash::Sha384 => "sha384",
            Hash::Sha512 => "sha512",
        }
    }

    pub fn from_mechanism(mechanism: CK_MECHANISM_TYPE) -> Option<Self> {
        match mechanism {
            CKM_SHA256 => Some(Hash::Sha256),
            CKM_SHA384 => Some(Hash::Sha384),
            CKM_SHA512 => Some(Hash::Sha512),
            _ => None,
        }
    }

    pub fn mgf(self) -> CK_RSA_PKCS_MGF_TYPE {
        match self {
            Hash::Sha256 => CKG_MGF1_SHA256,
            Hash::Sha384 => CKG_MGF1_SHA384,
            Hash::Sha512 => CKG_MGF1_SHA512,
        }
    }
}

const P256_PARAMS: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384_PARAMS: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// id-Ed25519 (RFC 8410), the form PKCS#11 3.1 and later name edwards25519 by.
const ED25519_PARAMS: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

pub enum Public {
    Ec { params: &'static [u8], point: Vec<u8> },
    Ed25519(Vec<u8>),
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    MlDsa { parameter_set: CK_ULONG, value: Vec<u8> },
}

impl Public {
    /// What an agent returns is checked as the provider checks it: EC
    /// points on their curves, RSA moduli of at least 2048 bits.
    fn parse(alg: Alg, bytes: &[u8]) -> Option<Self> {
        let point = |len| (bytes.len() == len && bytes[0] == 4).then(|| bytes.to_vec());
        Some(match alg {
            Alg::P256 => {
                p256::PublicKey::from_sec1_bytes(bytes).ok()?;
                Public::Ec { params: P256_PARAMS, point: point(65)? }
            }
            Alg::P384 => {
                p384::PublicKey::from_sec1_bytes(bytes).ok()?;
                Public::Ec { params: P384_PARAMS, point: point(97)? }
            }
            Alg::Ed25519 if bytes.len() == 32 => Public::Ed25519(bytes.to_vec()),
            Alg::Rsa => {
                let (modulus, exponent) = der::rsa_spki(bytes)?;
                let bits = modulus.len() * 8 - modulus.first()?.leading_zeros() as usize;
                if bits < 2048 {
                    return None;
                }
                Public::Rsa { modulus, exponent }
            }
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 if bytes.len() == alg.public_len() => {
                let parameter_set = match alg {
                    Alg::MlDsa44 => CKP_ML_DSA_44,
                    Alg::MlDsa65 => CKP_ML_DSA_65,
                    _ => CKP_ML_DSA_87,
                };
                Public::MlDsa { parameter_set, value: bytes.to_vec() }
            }
            _ => return None,
        })
    }

    fn key_type(&self) -> CK_KEY_TYPE {
        match self {
            Public::Ec { .. } => CKK_EC,
            Public::Ed25519(_) => CKK_EC_EDWARDS,
            Public::Rsa { .. } => CKK_RSA,
            Public::MlDsa { .. } => CKK_ML_DSA,
        }
    }

    /// The bytes PKCS#11 tools hash into CKA_ID: the EC point, the RSA
    /// modulus, or the raw public key.
    fn id_source(&self) -> &[u8] {
        match self {
            Public::Ec { point, .. } => point,
            Public::Ed25519(pk) => pk,
            Public::Rsa { modulus, .. } => modulus,
            Public::MlDsa { value, .. } => value,
        }
    }
}

pub struct Key {
    pub label: String,
    pub id: Vec<u8>,
    alg: Alg,
    domain: String,
    index: u64,
    backend: Arc<Backend>,
    pub public: Public,
}

impl Key {
    fn request<'a>(&'a self, op: Op, ctx: &'a [u8], data: &'a [u8]) -> Request<'a> {
        Request { op, alg: self.alg, domain: &self.domain, index: self.index, ctx, data }
    }

    /// Length of every signature this key makes.
    fn signature_len(&self) -> usize {
        match &self.public {
            Public::Ec { point, .. } => point.len() - 1,
            Public::Ed25519(_) => 64,
            Public::Rsa { modulus, .. } => modulus.len(),
            Public::MlDsa { .. } => self.alg.signature_len().unwrap_or(0),
        }
    }
}

/// Opens every configured key and reads its public key. Each artifact is
/// unsealed once, however many keys it has.
pub fn open_keys(specs: Vec<KeySpec>) -> Result<Vec<Arc<Key>>, String> {
    let mut sessions: HashMap<PathBuf, Arc<Backend>> = HashMap::new();
    let mut keys = Vec::new();
    for spec in specs {
        let backend = match spec.source {
            Source::Artifact(path) => match sessions.get(&path) {
                Some(backend) => backend.clone(),
                None => {
                    let session = unseal_file(&path)
                        .map_err(|err| format!("{}: unseal {} failed ({err})", spec.label, path.display()))?;
                    let backend = Arc::new(Backend::Local(session));
                    sessions.insert(path, backend.clone());
                    backend
                }
            },
            Source::Agent { target, id, key } => {
                let fail = |err: Error| format!("{}: agent ({err})", spec.label);
                let target = Target::parse(&target).map_err(fail)?;
                let key = key.map(|path| CallerKey::load(&path)).transpose().map_err(fail)?;
                Arc::new(Backend::Agent(AgentClient::new(target, id, key).map_err(fail)?))
            }
        };
        let request = Request {
            op: Op::PublicKey,
            alg: spec.alg,
            domain: &spec.domain,
            index: spec.index,
            ctx: &[],
            data: &[],
        };
        let bytes = backend
            .run(&request)
            .map_err(|err| format!("{}: public key failed ({err})", spec.label))?;
        let public = Public::parse(spec.alg, &bytes)
            .ok_or_else(|| format!("{}: not a {} public key", spec.label, spec.alg.spec_id()))?;
        let id = Sha1::digest(public.id_source()).to_vec();
        let key = Key { label: spec.label, id, alg: spec.alg, domain: spec.domain, index: spec.index, backend, public };
        keys.push(Arc::new(key));
    }
    Ok(keys)
}

/// What a C_GetAttributeValue on one attribute finds.
#[derive(Debug, PartialEq, Eq)]
pub enum Attr {
    Value(Vec<u8>),
    Sensitive,
    Invalid,
}

fn ulong(value: CK_ULONG) -> Attr {
    Attr::Value(value.to_ne_bytes().to_vec())
}

fn flag(value: bool) -> Attr {
    Attr::Value(vec![if value { CK_TRUE } else { CK_FALSE }])
}

/// Attribute `kind` of the private (`private` true) or public key object of `key`.
pub fn attribute(key: &Key, private: bool, kind: CK_ATTRIBUTE_TYPE) -> Attr {
    let bytes = |b: &[u8]| Attr::Value(b.to_vec());
    match (kind, &key.public) {
        (CKA_CLASS, _) => ulong(if private { CKO_PRIVATE_KEY } else { CKO_PUBLIC_KEY }),
        (CKA_KEY_TYPE, public) => ulong(public.key_type()),
        (CKA_ID, _) => bytes(&key.id),
        (CKA_LABEL, _) => bytes(key.label.as_bytes()),
        (CKA_TOKEN, _) => flag(true),
        // Access is decided by aced's policy (or by who can unseal the
        // artifact), not by a PIN: no object is private in PKCS#11 terms.
        (CKA_PRIVATE | CKA_MODIFIABLE | CKA_COPYABLE | CKA_DESTROYABLE | CKA_LOCAL | CKA_DERIVE, _) => {
            flag(false)
        }
        (CKA_EC_PARAMS, Public::Ec { params, .. }) => bytes(params),
        (CKA_EC_PARAMS, Public::Ed25519(_)) => bytes(ED25519_PARAMS),
        (CKA_MODULUS, Public::Rsa { modulus, .. }) => bytes(modulus),
        (CKA_PUBLIC_EXPONENT, Public::Rsa { exponent, .. }) => bytes(exponent),
        (CKA_PARAMETER_SET, Public::MlDsa { parameter_set, .. }) => ulong(*parameter_set),
        _ if private => private_attribute(kind),
        _ => public_attribute(key, kind),
    }
}

fn private_attribute(kind: CK_ATTRIBUTE_TYPE) -> Attr {
    match kind {
        CKA_SIGN | CKA_SENSITIVE | CKA_ALWAYS_SENSITIVE | CKA_NEVER_EXTRACTABLE => flag(true),
        CKA_SIGN_RECOVER | CKA_DECRYPT | CKA_UNWRAP | CKA_EXTRACTABLE | CKA_ALWAYS_AUTHENTICATE
        | CKA_WRAP_WITH_TRUSTED => flag(false),
        CKA_VALUE | CKA_PRIVATE_EXPONENT | CKA_PRIME_1 | CKA_PRIME_2 | CKA_EXPONENT_1 | CKA_EXPONENT_2
        | CKA_COEFFICIENT | CKA_SEED => Attr::Sensitive,
        _ => Attr::Invalid,
    }
}

fn public_attribute(key: &Key, kind: CK_ATTRIBUTE_TYPE) -> Attr {
    match (kind, &key.public) {
        (CKA_VERIFY, _) => flag(true),
        (CKA_VERIFY_RECOVER | CKA_ENCRYPT | CKA_WRAP | CKA_TRUSTED, _) => flag(false),
        (CKA_EC_POINT, Public::Ec { point, .. }) => Attr::Value(der::octet_string(point)),
        (CKA_EC_POINT, Public::Ed25519(pk)) => Attr::Value(der::octet_string(pk)),
        (CKA_MODULUS_BITS, Public::Rsa { modulus, .. }) => {
            let bits = modulus.len() * 8 - modulus[0].leading_zeros() as usize;
            ulong(bits as CK_ULONG)
        }
        (CKA_VALUE, Public::MlDsa { value, .. }) => Attr::Value(value.clone()),
        _ => Attr::Invalid,
    }
}

/// A signature mechanism with its checked parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mech {
    /// CKM_ECDSA: the input is a digest.
    Ecdsa,
    EcdsaHash(Hash),
    /// CKM_RSA_PKCS: the input is a DigestInfo.
    RsaPkcs,
    RsaPkcsHash(Hash),
    /// CKM_RSA_PKCS_PSS: the input is a digest of this hash.
    Pss(Hash),
    PssHash(Hash),
    /// Ed25519, pure.
    EdDsa,
    /// ML-DSA, pure, deterministic, with this context.
    MlDsa(Vec<u8>),
}

/// The mechanisms, with their key sizes and flags for C_GetMechanismInfo.
pub const MECHANISMS: [(CK_MECHANISM_TYPE, CK_ULONG, CK_ULONG); 14] = [
    (CKM_ECDSA, 256, 384),
    (CKM_ECDSA_SHA256, 256, 384),
    (CKM_ECDSA_SHA384, 256, 384),
    (CKM_ECDSA_SHA512, 256, 384),
    (CKM_RSA_PKCS, 2048, 16384),
    (CKM_SHA256_RSA_PKCS, 2048, 16384),
    (CKM_SHA384_RSA_PKCS, 2048, 16384),
    (CKM_SHA512_RSA_PKCS, 2048, 16384),
    (CKM_RSA_PKCS_PSS, 2048, 16384),
    (CKM_SHA256_RSA_PKCS_PSS, 2048, 16384),
    (CKM_SHA384_RSA_PKCS_PSS, 2048, 16384),
    (CKM_SHA512_RSA_PKCS_PSS, 2048, 16384),
    (CKM_EDDSA, 255, 255),
    // PKCS#11 3.2 gives ML-DSA sizes as parameter sets.
    (CKM_ML_DSA, CKP_ML_DSA_44, CKP_ML_DSA_87),
];

pub fn mechanism_flags(mechanism: CK_MECHANISM_TYPE) -> CK_FLAGS {
    match mechanism {
        CKM_ECDSA | CKM_ECDSA_SHA256 | CKM_ECDSA_SHA384 | CKM_ECDSA_SHA512 => {
            CKF_SIGN | CKF_EC_F_P | CKF_EC_NAMEDCURVE | CKF_EC_UNCOMPRESS
        }
        _ => CKF_SIGN,
    }
}

impl Mech {
    fn fits(&self, public: &Public) -> bool {
        matches!(
            (self, public),
            (Mech::Ecdsa | Mech::EcdsaHash(_), Public::Ec { .. })
                | (Mech::RsaPkcs | Mech::RsaPkcsHash(_) | Mech::Pss(_) | Mech::PssHash(_), Public::Rsa { .. })
                | (Mech::EdDsa, Public::Ed25519(_))
                | (Mech::MlDsa(_), Public::MlDsa { .. })
        )
    }

    fn hash(&self) -> Option<Hash> {
        match self {
            Mech::EcdsaHash(h) | Mech::RsaPkcsHash(h) | Mech::PssHash(h) => Some(*h),
            _ => None,
        }
    }
}

enum Input {
    Raw(Vec<u8>),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

/// An active C_SignInit.
pub struct SignOp {
    key: Arc<Key>,
    mech: Mech,
    input: Input,
    updated: bool,
}

impl SignOp {
    pub fn new(key: Arc<Key>, mech: Mech) -> Result<Self, CK_RV> {
        if !mech.fits(&key.public) {
            return Err(CKR_KEY_TYPE_INCONSISTENT);
        }
        let input = match mech.hash() {
            None => Input::Raw(Vec::new()),
            Some(Hash::Sha256) => Input::Sha256(Sha256::new()),
            Some(Hash::Sha384) => Input::Sha384(Sha384::new()),
            Some(Hash::Sha512) => Input::Sha512(Sha512::new()),
        };
        Ok(Self { key, mech, input, updated: false })
    }

    pub fn signature_len(&self) -> usize {
        self.key.signature_len()
    }

    pub fn updated(&self) -> bool {
        self.updated
    }

    /// Takes input from C_SignUpdate (`multi_part`) or C_Sign. Input that is
    /// a digest or DigestInfo is buffered too, as pkcs11-tool feeds
    /// CKM_RSA_PKCS through C_SignUpdate; it is checked whole in `finish`.
    pub fn update(&mut self, data: &[u8], multi_part: bool) -> Result<(), CK_RV> {
        self.updated |= multi_part;
        match &mut self.input {
            Input::Raw(buffer) => {
                if buffer.len() + data.len() > MAX_FRAME {
                    return Err(CKR_DATA_LEN_RANGE);
                }
                buffer.extend_from_slice(data);
            }
            Input::Sha256(h) => h.update(data),
            Input::Sha384(h) => h.update(data),
            Input::Sha512(h) => h.update(data),
        }
        Ok(())
    }

    /// Makes the signature. Signs exactly the requested scheme or refuses.
    pub fn finish(self) -> Result<Vec<u8>, CK_RV> {
        let key = &self.key;
        let input = match self.input {
            Input::Raw(buffer) => buffer,
            Input::Sha256(h) => h.finalize().to_vec(),
            Input::Sha384(h) => h.finalize().to_vec(),
            Input::Sha512(h) => h.finalize().to_vec(),
        };
        let scheme = |kind: &str, hash: Hash| format!("{kind}-{}", hash.name()).into_bytes();
        let (op, ctx, data): (Op, Vec<u8>, &[u8]) = match &self.mech {
            Mech::Ecdsa => {
                let hash = Hash::of_len(input.len()).ok_or(CKR_DATA_LEN_RANGE)?;
                (Op::SignDigest, scheme("ecdsa", hash), &input)
            }
            Mech::EcdsaHash(h) => (Op::SignDigest, scheme("ecdsa", *h), &input),
            Mech::RsaPkcs => {
                let (hash, digest) = der::parse_digest_info(&input).ok_or(CKR_DATA_INVALID)?;
                (Op::SignDigest, scheme("rsa-pkcs1", hash), digest)
            }
            Mech::RsaPkcsHash(h) => (Op::SignDigest, scheme("rsa-pkcs1", *h), &input),
            Mech::Pss(h) => {
                if input.len() != h.len() {
                    return Err(CKR_DATA_LEN_RANGE);
                }
                (Op::SignDigest, scheme("rsa-pss", *h), &input)
            }
            Mech::PssHash(h) => (Op::SignDigest, scheme("rsa-pss", *h), &input),
            Mech::EdDsa => (Op::Sign, Vec::new(), &input),
            Mech::MlDsa(context) => (Op::Sign, context.clone(), &input),
        };
        let signature = key.backend.run(&key.request(op, &ctx, data)).map_err(|err| {
            eprintln!("ace-pkcs11: signing with {} failed ({err})", key.label);
            match err {
                Error::Denied => CKR_FUNCTION_REJECTED,
                Error::Agent => CKR_DEVICE_ERROR,
                _ => CKR_GENERAL_ERROR,
            }
        })?;
        let signature = match &key.public {
            Public::Ec { .. } => der::ecdsa_raw(&signature, key.signature_len() / 2),
            _ => Some(signature.to_vec()),
        };
        // The length was promised before signing; an agent cannot change it.
        signature.filter(|s| s.len() == key.signature_len()).ok_or(CKR_DEVICE_ERROR)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A key whose artifact this process holds: the REV of the fixture.
    pub fn local_key(alg: Alg, label: &str) -> Arc<Key> {
        let session = Session::from_rev(&[0x11; 32]).unwrap();
        let backend = Arc::new(Backend::Local(session));
        let request = Request { op: Op::PublicKey, alg, domain: "signing", index: 0, ctx: &[], data: &[] };
        let public = Public::parse(alg, &backend.run(&request).unwrap()).unwrap();
        let id = Sha1::digest(public.id_source()).to_vec();
        Arc::new(Key { label: label.into(), id, alg, domain: "signing".into(), index: 0, backend, public })
    }

    /// An agent's public key is refused when no provider would use it: a
    /// point off the curve, or an RSA modulus below 2048 bits.
    #[test]
    fn agent_public_keys_are_checked() {
        let mut off_curve = vec![4u8; 65];
        off_curve[1..].fill(1);
        assert!(Public::parse(Alg::P256, &off_curve).is_none());
        let good = local_key(Alg::P256, "p");
        let Public::Ec { point, .. } = &good.public else { panic!() };
        assert!(Public::parse(Alg::P256, point).is_some());
        // A DER SubjectPublicKeyInfo of a 1024-bit modulus.
        let modulus = [&[0x00, 0xc0][..], &[0x55; 127][..]].concat();
        let rsa = |n: &[u8]| {
            let mut key = vec![0x02, 0x81, n.len() as u8];
            key.extend_from_slice(n);
            key.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
            let mut seq = vec![0x30, 0x81, key.len() as u8];
            seq.extend(key);
            let mut bits = vec![0x03, 0x81, (seq.len() + 1) as u8, 0x00];
            bits.extend(seq);
            let alg = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
            let mut body = alg.to_vec();
            body.extend(bits);
            let mut spki = vec![0x30, 0x81, body.len() as u8];
            spki.extend(body);
            spki
        };
        assert!(der::rsa_spki(&rsa(&modulus)).is_some(), "the test SPKI must parse");
        assert!(Public::parse(Alg::Rsa, &rsa(&modulus)).is_none());
    }

    #[test]
    fn private_values_are_sensitive_and_public_ones_readable() {
        let key = local_key(Alg::MlDsa65, "pq");
        assert_eq!(attribute(&key, true, CKA_VALUE), Attr::Sensitive);
        let Attr::Value(value) = attribute(&key, false, CKA_VALUE) else { panic!() };
        assert_eq!(value.len(), 1952);
        assert_eq!(attribute(&key, false, CKA_KEY_TYPE), ulong(CKK_ML_DSA));
        assert_eq!(attribute(&key, true, CKA_PARAMETER_SET), ulong(CKP_ML_DSA_65));
        assert_eq!(attribute(&key, true, CKA_EXTRACTABLE), flag(false));
        assert_eq!(attribute(&key, true, CKA_NEVER_EXTRACTABLE), flag(true));
        assert_eq!(attribute(&key, false, CKA_SIGN), Attr::Invalid);
        assert_eq!(attribute(&key, true, CKA_EC_POINT), Attr::Invalid);
        assert_eq!(attribute(&key, true, CKA_ID), Attr::Value(Sha1::digest(&value).to_vec()));

        let ec = local_key(Alg::P256, "ec");
        assert_eq!(attribute(&ec, true, CKA_EC_PARAMS), Attr::Value(P256_PARAMS.to_vec()));
        let Attr::Value(point) = attribute(&ec, false, CKA_EC_POINT) else { panic!() };
        assert_eq!(&point[..3], &[0x04, 0x41, 0x04]);
        let ed = local_key(Alg::Ed25519, "ed");
        assert_eq!(attribute(&ed, false, CKA_KEY_TYPE), ulong(CKK_EC_EDWARDS));
        assert_eq!(attribute(&ed, false, CKA_EC_PARAMS), Attr::Value(ED25519_PARAMS.to_vec()));
    }

    #[test]
    fn mechanisms_only_fit_their_key_types() {
        let ed = local_key(Alg::Ed25519, "ed");
        for mech in [Mech::Ecdsa, Mech::RsaPkcs, Mech::Pss(Hash::Sha256), Mech::MlDsa(Vec::new())] {
            assert_eq!(SignOp::new(ed.clone(), mech).err(), Some(CKR_KEY_TYPE_INCONSISTENT));
        }
        assert!(SignOp::new(ed, Mech::EdDsa).is_ok());
    }

    #[test]
    fn ecdsa_maps_digest_lengths_to_schemes_and_returns_raw_signatures() {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        let key = local_key(Alg::P256, "ec");
        let Public::Ec { point, .. } = &key.public else { panic!() };
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).unwrap();
        for len in [32, 48, 64] {
            let mut op = SignOp::new(key.clone(), Mech::Ecdsa).unwrap();
            op.update(&vec![5u8; len], false).unwrap();
            let raw = op.finish().unwrap();
            assert_eq!(raw.len(), 64);
            let sig = p256::ecdsa::Signature::from_slice(&raw).unwrap();
            vk.verify_prehash(&vec![5u8; len], &sig).unwrap();
        }
        for len in [0, 20, 33] {
            let mut op = SignOp::new(key.clone(), Mech::Ecdsa).unwrap();
            op.update(&vec![5u8; len], false).unwrap();
            assert_eq!(op.finish(), Err(CKR_DATA_LEN_RANGE), "{len}");
        }
        let mut op = SignOp::new(key.clone(), Mech::Ecdsa).unwrap();
        op.update(&[5u8; 16], true).unwrap();
        op.update(&[5u8; 16], true).unwrap();
        let sig = p256::ecdsa::Signature::from_slice(&op.finish().unwrap()).unwrap();
        vk.verify_prehash(&[5u8; 32], &sig).unwrap();
        let mut op = SignOp::new(key.clone(), Mech::Ecdsa).unwrap();
        assert_eq!(op.update(&vec![0u8; MAX_FRAME + 1], true), Err(CKR_DATA_LEN_RANGE));

        let mut op = SignOp::new(key, Mech::EcdsaHash(Hash::Sha256)).unwrap();
        op.update(b"multi ", true).unwrap();
        op.update(b"part", true).unwrap();
        let sig = p256::ecdsa::Signature::from_slice(&op.finish().unwrap()).unwrap();
        vk.verify_prehash(&Sha256::digest(b"multi part"), &sig).unwrap();
    }

    #[test]
    fn ml_dsa_signs_with_its_context() {
        let key = local_key(Alg::MlDsa65, "pq");
        let Public::MlDsa { value, .. } = &key.public else { panic!() };
        let mut op = SignOp::new(key.clone(), Mech::MlDsa(b"ctx".to_vec())).unwrap();
        op.update(b"message", true).unwrap();
        let sig = op.finish().unwrap();
        ace_core::verify(Alg::MlDsa65, value, b"message", &sig, b"ctx").unwrap();
        assert!(ace_core::verify(Alg::MlDsa65, value, b"message", &sig, b"").is_err());
    }
}
