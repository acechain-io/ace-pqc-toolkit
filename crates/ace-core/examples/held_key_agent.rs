// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! A test agent that holds keys ACE does not derive: RSA and P-384 keys read
//! from PKCS#8 DER files. It speaks the `aced` protocol on a Unix socket and
//! answers PublicKey and SignDigest, which is all the provider needs to use
//! such a key. It has no policy and is for tests only.
//!
//! usage: held_key_agent SOCKET ALG=FILE...   (ALG is RSA or P-384)
//! A key is addressed as `domain=tls-server`, `index` = its position among
//! the keys of its algorithm, starting at 0.

use std::os::unix::net::UnixListener;
use std::time::Instant;

use ace_core::agent::{encode_reply, read_frame, write_frame, Op, Request, IO_TIMEOUT};
use ace_core::{check_digest_scheme, Alg, Error};
use getrandom04::SysRng;
use p384::ecdsa::signature::hazmat::PrehashSigner;
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rsa::sha2::{Sha256, Sha384, Sha512};
use rsa::{Pkcs1v15Sign, Pss};
use zeroize::Zeroizing;

enum Held {
    Rsa(rsa::PrivateKey),
    P384(p384::ecdsa::SigningKey),
}

impl Held {
    fn alg(&self) -> Alg {
        match self {
            Held::Rsa(_) => Alg::Rsa,
            Held::P384(_) => Alg::P384,
        }
    }

    fn public(&self) -> Result<Vec<u8>, Error> {
        match self {
            Held::Rsa(key) => Ok(key
                .to_public_key()
                .to_public_key_der()
                .map_err(|_| Error::Internal)?
                .as_bytes()
                .to_vec()),
            Held::P384(key) => Ok(key.verifying_key().to_sec1_point(false).as_bytes().to_vec()),
        }
    }

    fn sign_digest(&self, scheme: &str, digest: &[u8]) -> Result<Vec<u8>, Error> {
        check_digest_scheme(self.alg(), scheme, digest)?;
        match self {
            Held::P384(key) => {
                let sig: p384::ecdsa::Signature = key.sign_prehash(digest).map_err(|_| Error::Internal)?;
                Ok(sig.to_der().as_bytes().to_vec())
            }
            Held::Rsa(key) => match scheme {
                "rsa-pss-sha256" => key.sign_with_rng(&mut SysRng, Pss::<Sha256>::new(), digest),
                "rsa-pss-sha384" => key.sign_with_rng(&mut SysRng, Pss::<Sha384>::new(), digest),
                "rsa-pss-sha512" => key.sign_with_rng(&mut SysRng, Pss::<Sha512>::new(), digest),
                "rsa-pkcs1-sha256" => key.sign(Pkcs1v15Sign::new::<Sha256>(), digest),
                "rsa-pkcs1-sha384" => key.sign(Pkcs1v15Sign::new::<Sha384>(), digest),
                _ => key.sign(Pkcs1v15Sign::new::<Sha512>(), digest),
            }
            .map_err(|_| Error::Internal),
        }
    }
}

fn load(spec: &str) -> Held {
    let (alg, path) = spec.split_once('=').expect("ALG=FILE");
    let der = Zeroizing::new(std::fs::read(path).expect("key file"));
    match alg {
        "RSA" => Held::Rsa(rsa::PrivateKey::from_pkcs8_der(&der).expect("RSA PKCS#8 DER")),
        "P-384" => Held::P384(p384::ecdsa::SigningKey::from_pkcs8_der(&der).expect("P-384 PKCS#8 DER")),
        _ => panic!("ALG is RSA or P-384"),
    }
}

fn answer(keys: &[Held], request: &Request) -> Result<Zeroizing<Vec<u8>>, Error> {
    if request.domain != "tls-server" {
        return Err(Error::Denied);
    }
    let key = keys
        .iter()
        .filter(|k| k.alg() == request.alg)
        .nth(usize::try_from(request.index).map_err(|_| Error::Denied)?)
        .ok_or(Error::Denied)?;
    let out = match request.op {
        Op::PublicKey => key.public()?,
        Op::SignDigest => {
            let scheme = std::str::from_utf8(request.ctx).map_err(|_| Error::InvalidArg)?;
            key.sign_digest(scheme, request.data)?
        }
        _ => return Err(Error::UnsupportedAlg),
    };
    Ok(Zeroizing::new(out))
}

fn main() {
    let mut args = std::env::args().skip(1);
    let socket = args.next().expect("usage: held_key_agent SOCKET ALG=FILE...");
    let keys: Vec<Held> = args.map(|spec| load(&spec)).collect();
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).expect("bind");
    println!("serving");
    for stream in listener.incoming().flatten() {
        let deadline = Instant::now() + IO_TIMEOUT;
        let Ok(body) = read_frame(&stream, deadline) else { continue };
        let result = Request::decode(&body).and_then(|(_, request)| answer(&keys, &request));
        let _ = write_frame(&stream, &encode_reply(&result), deadline);
    }
}
