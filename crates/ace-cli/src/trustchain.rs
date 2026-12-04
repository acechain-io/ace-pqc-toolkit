// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! Trust chain: `ace dns`, its TLSA output, and the `_xid` HTTPS record format.

use std::path::Path;

use ace_core::{public_key, unseal_file, Alg};

use super::{fingerprint, parse_flags};

const DEFAULT_PORT: u16 = 443;

pub(crate) fn cmd_dns(args: &mut impl Iterator<Item = String>) -> Result<(), u8> {
    let flags = parse_flags(args)?;
    if flags.profile.is_some() || flags.output.is_some() || flags.csr || flags.days.is_some() || flags.provider.is_some()
    {
        eprintln!("ace dns: only FILE, -n, -a, -d, -i, --port, --xid, and --epoch are accepted");
        return Err(2);
    }
    if flags.xid && flags.port.is_some() {
        eprintln!("ace dns: --port does not apply to --xid");
        return Err(2);
    }
    if !flags.xid && flags.epoch.is_some() {
        eprintln!("ace dns: --epoch needs --xid");
        return Err(2);
    }
    if flags.positional.len() != 1 {
        eprintln!("ace dns: expected one FILE");
        return Err(2);
    }
    if flags.algs.len() > 1 {
        eprintln!("ace dns: pass one -a, or omit it for ML-DSA-65");
        return Err(2);
    }
    let name = flags.cn.as_deref().ok_or_else(|| {
        eprintln!("ace dns: -n NAME is the DNS name, for example example.com");
        2
    })?;
    if !dns_name_ok(name) || !dns_name_ok(&flags.domain) {
        eprintln!("ace dns: name and domain must not contain spaces or quotes");
        return Err(2);
    }
    if flags.domain.is_empty() {
        eprintln!("ace dns: domain is empty");
        return Err(2);
    }
    let alg = Alg::parse(flags.algs.first().map(String::as_str).unwrap_or("ML-DSA-65")).map_err(|_| {
        eprintln!("ace dns: unknown algorithm");
        2
    })?;
    if alg.signature_len().is_none() {
        eprintln!("ace dns: {} is not a signature identity", alg.spec_id());
        return Err(2);
    }
    let path = &flags.positional[0];
    let session = unseal_file(Path::new(path)).map_err(|err| {
        eprintln!("ace: unseal failed ({err})");
        1
    })?;
    let pk = public_key(&session, alg, &flags.domain, flags.index).map_err(|err| {
        eprintln!("ace: public key {} failed ({err})", alg.spec_id());
        1
    })?;
    if !flags.xid {
        let spki = spki(alg, &pk).ok_or_else(|| {
            eprintln!("ace dns: {} has no TLSA encoding", alg.spec_id());
            2
        })?;
        println!("{}", tlsa(name, flags.port.unwrap_or(DEFAULT_PORT), &fingerprint(&spki)));
        return Ok(());
    }
    let epoch = flags.epoch.unwrap_or(0);
    println!(
        "{}",
        dnssec_https(name, &fingerprint(&pk), alg.spec_id(), &flags.domain, flags.index, epoch)
    );
    Ok(())
}

pub(crate) fn dns_name_ok(value: &str) -> bool {
    !value.is_empty()
        && !value.chars().any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | ';'))
}

/// DANE-EE(3) SPKI(1) SHA2-256(1), RFC 6698 and RFC 7671.
pub(crate) fn tlsa(name: &str, port: u16, spki_sha256: &str) -> String {
    let name = name.strip_suffix('.').unwrap_or(name);
    format!("_{port}._tcp.{name}. IN TLSA 3 1 1 {spki_sha256}")
}

/// DER SubjectPublicKeyInfo, the bytes that TLSA selector 1 covers.
pub(crate) fn spki(alg: Alg, pk: &[u8]) -> Option<Vec<u8>> {
    // Contents of AlgorithmIdentifier: the OID, and the curve for P-256.
    let algorithm: &[u8] = match alg {
        Alg::Ed25519 => b"\x06\x03\x2b\x65\x70",
        Alg::P256 => b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07",
        Alg::MlDsa44 => b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11",
        Alg::MlDsa65 => b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12",
        Alg::MlDsa87 => b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13",
        _ => return None,
    };
    let mut body = der(0x30, algorithm);
    body.extend(der(0x03, &[&[0], pk].concat()));
    Some(der(0x30, &body))
}

/// Lengths up to 65535, which covers every public key here.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len() as u16;
    let mut out = match len {
        0..=0x7f => vec![tag, len as u8],
        0x80..=0xff => vec![tag, 0x81, len as u8],
        _ => vec![tag, 0x82, (len >> 8) as u8, len as u8],
    };
    out.extend_from_slice(content);
    out
}

pub(crate) fn dnssec_https(name: &str, fp: &str, sig: &str, domain: &str, index: u64, epoch: u64) -> String {
    format!(
        "_xid.{name}. IN HTTPS 1 . xid-fp=\"{fp}\" xid-alg=\"acegf-v1\" xid-sig=\"{sig}\" xid-context=\"{domain}:{index}\" xid-epoch=\"{epoch}\""
    )
}
