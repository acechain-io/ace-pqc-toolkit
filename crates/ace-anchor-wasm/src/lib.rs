// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! The client side of the hash-only DANE trust anchor for JavaScript:
//! browser extensions, Electron or Tauri apps, and web pages. It reads the
//! server key and DNS names from a certificate, checks a first pin against
//! a CA-issued certificate, and verifies a key against the client's pin.

use ace_anchor::{
    bound_by_names, check_key, parse_anchor_record, parse_proof_record, verify_key, Accepted,
    Error, Pin,
};
use wasm_bindgen::prelude::*;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::Certificate;

/// What a certificate says about its server.
#[wasm_bindgen(getter_with_clone)]
pub struct CertificateKey {
    /// The ACE name of the key's algorithm, or "" when it is not one ACE uses.
    pub alg: String,
    /// The raw public key, as `ace inspect` prints it.
    pub public_key: Vec<u8>,
    /// DNS names from the subject alternative name extension.
    pub dns_names: Vec<String>,
}

/// The outcome of `verify`. `pin` is what the client stores from now on,
/// or empty when there is nothing to store. With a held pin it is set
/// whenever the statements are accepted, even if the key is refused, as it
/// may carry a revocation; a first pin is set only for an accepted key.
#[wasm_bindgen(getter_with_clone)]
pub struct Verdict {
    pub accepted: bool,
    pub reason: String,
    pub pin: String,
}

#[wasm_bindgen]
pub fn certificate_key(der: &[u8]) -> Result<CertificateKey, JsError> {
    let cert = Certificate::from_der(der).map_err(|e| JsError::new(&format!("not a DER certificate: {e}")))?;
    let tbs = &cert.tbs_certificate;
    let spki = &tbs.subject_public_key_info;
    let oid = spki.algorithm.oid.to_string();
    let parameter = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<x509_cert::der::asn1::ObjectIdentifier>().ok())
        .map(|o| o.to_string());
    let alg = match (oid.as_str(), parameter.as_deref()) {
        ("2.16.840.1.101.3.4.3.17", None) => "ML-DSA-44",
        ("2.16.840.1.101.3.4.3.18", None) => "ML-DSA-65",
        ("2.16.840.1.101.3.4.3.19", None) => "ML-DSA-87",
        ("1.3.101.112", None) => "Ed25519",
        ("1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => "P-256",
        _ => "",
    };
    let public_key = spki.subject_public_key.raw_bytes().to_vec();
    let mut dns_names = Vec::new();
    if let Ok(Some((_, san))) = tbs.get::<SubjectAltName>() {
        for name in san.0 {
            if let GeneralName::DnsName(dns) = name {
                dns_names.push(dns.to_string());
            }
        }
    }
    Ok(CertificateKey { alg: alg.to_string(), public_key, dns_names })
}

/// Whether one of `names` is the anchor's label under `server_name`: a first
/// pin that rests on a CA-issued, logged certificate.
#[wasm_bindgen]
pub fn bound(anchor_record: &str, server_name: &str, names: Vec<String>) -> bool {
    let Ok(anchor) = parse_anchor_record(anchor_record) else {
        return false;
    };
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    bound_by_names(&anchor, server_name, &names)
}

/// Checks `public_key` against the client's pin, or against `anchor_record`
/// for a first pin. `proof_records` are the site's proof records, of which
/// one must prove the key; with none, `alg`, `domain` and `index` name a key
/// that `statement` authorizes. `statement` is the site's statement bundle;
/// the statements that continue from the pin are applied in order, following
/// hand-overs. The bundle is walked once, whatever the number of proofs.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn verify(
    pin: Option<String>,
    anchor_record: Option<String>,
    proof_records: Vec<String>,
    alg: Option<String>,
    domain: Option<String>,
    index: Option<u64>,
    public_key: &[u8],
    statement: Option<Vec<u8>>,
) -> Verdict {
    let refused = |err: Error| match err {
        Error::Denied => "revoked, or a refused statement or anchor",
        Error::AuthFailed => "neither in the anchor's tree nor authorized",
        Error::InvalidArg => "malformed input",
    };
    match check(pin, anchor_record, proof_records, alg, domain, index, public_key, statement) {
        Ok((verdict, store)) => Verdict {
            accepted: verdict.is_ok(),
            reason: match verdict {
                Ok(Accepted::InTree) => "in the anchor's tree".into(),
                Ok(Accepted::Authorized { seq }) => format!("authorized by statement seq {seq}"),
                Err(err) => refused(err).into(),
            },
            pin: store.map(|pin| pin.to_text()).unwrap_or_default(),
        },
        Err(err) => Verdict { accepted: false, reason: refused(err).into(), pin: String::new() },
    }
}

#[allow(clippy::too_many_arguments)]
fn check(
    pin: Option<String>,
    anchor_record: Option<String>,
    proof_records: Vec<String>,
    alg: Option<String>,
    domain: Option<String>,
    index: Option<u64>,
    public_key: &[u8],
    statement: Option<Vec<u8>>,
) -> Result<(Result<Accepted, Error>, Option<Pin>), Error> {
    let first = pin.is_none();
    let pin = match (pin, anchor_record) {
        // A held pin is what is trusted: the anchor record, which DNS can
        // forge and which names the next anchor before a client has followed
        // the hand-over, counts only for a first pin.
        (Some(text), _) => Pin::from_text(&text)?,
        (None, Some(record)) => Pin::new(parse_anchor_record(&record)?)?,
        (None, None) => return Err(Error::InvalidArg),
    };
    let checked = check_key(&pin, first, statement.as_deref(), |pin, statement| {
        if proof_records.is_empty() {
            let (alg, domain, index) =
                (alg.ok_or(Error::InvalidArg)?, domain.ok_or(Error::InvalidArg)?, index.ok_or(Error::InvalidArg)?);
            return verify_key(pin, &alg, &domain, index, public_key, None, statement);
        }
        // The first proof that proves the key; otherwise the last refusal.
        let mut result = Err(Error::AuthFailed);
        for record in &proof_records {
            result = parse_proof_record(record).and_then(|p| {
                verify_key(pin, &p.alg, &p.domain, p.index, public_key, Some((p.leaf, &p.path)), statement)
            });
            if result.is_ok() {
                break;
            }
        }
        result
    })?;
    Ok((checked.verdict, checked.store))
}
