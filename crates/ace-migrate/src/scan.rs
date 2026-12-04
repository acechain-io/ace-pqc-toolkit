// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! Certificates and private keys in PEM or DER files, and the findings for
//! each.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::pem::Pem;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::der::{self, KeyType};

pub const QUANTUM_VULNERABLE: &str = "quantum-vulnerable";
pub const CHROME_P256_CA: &str = "chrome-p256-ca";
pub const P256_SERVER_KEY: &str = "p256-server-key";
pub const EXPIRES_SOON: &str = "expires-soon";
pub const KEY_FILE_EXPOSED: &str = "key-file-exposed";
pub const KEY_FILE_ON_DISK: &str = "key-file-on-disk";

/// Certificates that expire within this many days are flagged.
const SOON_DAYS: i64 = 30;
/// Larger files are not certificates or keys.
const MAX_FILE: u64 = 1 << 20;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub not_after: String,
    pub days_left: i64,
    pub key: KeyType,
    pub signature_algorithm: String,
    pub ca: bool,
    pub self_signed: bool,
    /// SHA-256 of the DER SubjectPublicKeyInfo, as TLSA 3 1 1 has it.
    pub spki_sha256: String,
    /// SHA-256 of the raw public key, as `ace inspect` prints it.
    pub key_fingerprint: String,
}

/// The certificates of one file or one endpoint, leaf first.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Chain {
    pub source: String,
    pub certificates: Vec<Certificate>,
    pub findings: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyFile {
    pub path: String,
    pub key: KeyType,
    pub mode: String,
    pub spki_sha256: Option<String>,
    /// The certificate file whose leaf has this key.
    pub certificate: Option<String>,
    pub findings: Vec<String>,
}

/// What one file holds.
#[derive(Default)]
pub struct Contents {
    pub certificates: Vec<Vec<u8>>,
    pub keys: Vec<KeyType>,
}

/// Reads PEM blocks, or else the whole file as one DER certificate or key.
pub fn read_file(path: &Path) -> Result<Contents, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // Opened without blocking (a FIFO would block in open itself) and checked
    // as opened: a device or FIFO reports no size and would be read without
    // end, and the path may change in between.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| format!("{}: {err}", path.display()))?;
    let meta = file.metadata().map_err(|err| format!("{}: {err}", path.display()))?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Ok(Contents::default());
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes).map_err(|err| format!("{}: {err}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE {
        return Ok(Contents::default());
    }
    Ok(parse_bytes(&bytes))
}

pub fn parse_bytes(bytes: &[u8]) -> Contents {
    let mut contents = Contents::default();
    if bytes.windows(11).any(|w| w == b"-----BEGIN ") {
        for pem in Pem::iter_from_buffer(bytes).flatten() {
            match pem.label.as_str() {
                "CERTIFICATE" | "TRUSTED CERTIFICATE" => contents.certificates.push(pem.contents),
                label => contents.keys.extend(der::private_key(Some(label), &pem.contents)),
            }
        }
    } else if X509Certificate::from_der(bytes).is_ok_and(|(rest, _)| rest.is_empty()) {
        contents.certificates.push(bytes.to_vec());
    } else {
        contents.keys.extend(der::private_key(None, bytes));
    }
    contents
}

pub fn certificate(der: &[u8], now: i64) -> Result<Certificate, String> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|err| format!("certificate: {err}"))?;
    let spki_der = cert.public_key().raw;
    let (key, raw) = der::spki(spki_der).ok_or("certificate: unreadable public key")?;
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => sans.push(dns.to_string()),
                GeneralName::IPAddress(ip) => sans.push(ip_string(ip)),
                _ => {}
            }
        }
    }
    let not_after = cert.validity().not_after.timestamp();
    Ok(Certificate {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        sans,
        not_after: rfc3339(not_after),
        days_left: (not_after - now).div_euclid(86400),
        key,
        signature_algorithm: signature_name(&cert.signature_algorithm.algorithm.to_id_string()),
        ca: cert.is_ca(),
        self_signed: cert.subject().as_raw() == cert.issuer().as_raw(),
        spki_sha256: sha256_hex(spki_der),
        key_fingerprint: sha256_hex(&raw),
    })
}

/// `served` says the first certificate is a server's, as for one nginx
/// names or an endpoint sends. Otherwise only one without the CA flag is:
/// a file found on disk may be a CA bundle, while self-signed server
/// certificates from `openssl req -x509` carry the CA flag too.
pub fn chain(source: &str, ders: &[Vec<u8>], now: i64, served: bool) -> Result<Chain, String> {
    let certificates = ders.iter().map(|der| certificate(der, now)).collect::<Result<Vec<_>, _>>()?;
    let findings = chain_findings(&certificates, served);
    Ok(Chain { source: source.to_string(), certificates, findings })
}

/// The server's certificate comes first; the ones after it issue.
pub fn chain_findings(certificates: &[Certificate], served: bool) -> Vec<String> {
    let mut findings = Vec::new();
    for (i, cert) in certificates.iter().enumerate() {
        if i > 0 || (cert.ca && !served) {
            // Chrome intends to distrust CAs with P-256 keys from 2027-03-15.
            if cert.key.algorithm == "P-256" {
                push(&mut findings, CHROME_P256_CA);
            }
        } else {
            server_key_findings(&cert.key, &mut findings);
        }
        if cert.days_left < SOON_DAYS {
            push(&mut findings, EXPIRES_SOON);
        }
    }
    findings
}

pub fn key_file(path: &Path, key: KeyType, mode: u32) -> KeyFile {
    let mut findings = Vec::new();
    server_key_findings(&key, &mut findings);
    if mode & 0o044 != 0 {
        push(&mut findings, KEY_FILE_EXPOSED);
    }
    // Every key file is what ACE replaces with a key derived on use.
    push(&mut findings, KEY_FILE_ON_DISK);
    KeyFile {
        path: path.display().to_string(),
        key,
        mode: format!("{:04o}", mode & 0o7777),
        spki_sha256: None,
        certificate: None,
        findings,
    }
}

pub fn file_mode(path: &Path) -> u32 {
    std::fs::metadata(path).map(|m| m.permissions().mode()).unwrap_or(0)
}

fn server_key_findings(key: &KeyType, findings: &mut Vec<String>) {
    if key.quantum_vulnerable() {
        push(findings, QUANTUM_VULNERABLE);
    }
    if key.algorithm == "P-256" {
        push(findings, P256_SERVER_KEY);
    }
}

pub fn push(findings: &mut Vec<String>, finding: &str) {
    if !findings.iter().any(|f| f == finding) {
        findings.push(finding.to_string());
    }
}

fn signature_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        other => other,
    }
    .to_string()
}

fn ip_string(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
        16 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap()).to_string(),
        _ => String::new(),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Seconds since 1970 as an RFC 3339 UTC time.
pub fn rfc3339(seconds: i64) -> String {
    let days = seconds.div_euclid(86400);
    let secs = seconds.rem_euclid(86400);
    // Civil date from days, Howard Hinnant's algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const P256_KEY: &[u8] = include_bytes!("testdata/p256.key");

    /// Devices and FIFOs report no size; they are skipped, not read forever.
    #[test]
    fn only_regular_files_are_read() {
        let started = std::time::Instant::now();
        let contents = read_file(Path::new("/dev/zero")).unwrap();
        assert!(contents.certificates.is_empty() && contents.keys.is_empty());
        let dir = std::env::temp_dir().join(format!("scan-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let contents = read_file(&fifo).unwrap();
        assert!(contents.certificates.is_empty() && contents.keys.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
    const P256_SEC1: &[u8] = include_bytes!("testdata/p256-sec1.key");
    const RSA_KEY: &[u8] = include_bytes!("testdata/rsa.key");
    const RSA_PKCS1_DER: &[u8] = include_bytes!("testdata/rsa-pkcs1.der");
    const ED25519_KEY: &[u8] = include_bytes!("testdata/ed25519.key");
    const MLDSA_KEY: &[u8] = include_bytes!("testdata/mldsa65.key");
    const CHAIN: &[u8] = include_bytes!("testdata/chain.pem");
    const LEAF_DER: &[u8] = include_bytes!("testdata/rsa.der");

    fn key_of(bytes: &[u8]) -> KeyType {
        let contents = parse_bytes(bytes);
        assert_eq!(contents.keys.len(), 1);
        contents.keys[0].clone()
    }

    #[test]
    fn private_keys_in_every_form() {
        assert_eq!(key_of(P256_KEY), KeyType { algorithm: "P-256".into(), bits: Some(256) });
        assert_eq!(key_of(P256_SEC1), KeyType { algorithm: "P-256".into(), bits: Some(256) });
        assert_eq!(key_of(RSA_KEY), KeyType { algorithm: "RSA".into(), bits: Some(2048) });
        assert_eq!(key_of(RSA_PKCS1_DER), KeyType { algorithm: "RSA".into(), bits: Some(2048) });
        assert_eq!(key_of(ED25519_KEY).algorithm, "Ed25519");
        assert_eq!(key_of(MLDSA_KEY).algorithm, "ML-DSA-65");
    }

    #[test]
    fn a_pem_chain_and_a_der_certificate() {
        let pem = parse_bytes(CHAIN);
        assert_eq!(pem.certificates.len(), 2);
        assert!(pem.keys.is_empty());
        let chain = chain("chain.pem", &pem.certificates, 0, true).unwrap();
        let leaf = &chain.certificates[0];
        assert_eq!(leaf.subject, "CN=www.example.test");
        assert_eq!(leaf.issuer, "CN=Example P-256 CA");
        assert_eq!(leaf.sans, ["www.example.test", "example.test"]);
        assert_eq!(leaf.key.algorithm, "P-256");
        assert_eq!(leaf.signature_algorithm, "ecdsa-with-SHA256");
        assert!(!leaf.ca && !leaf.self_signed);
        assert!(chain.certificates[1].ca && chain.certificates[1].self_signed);

        let der = parse_bytes(LEAF_DER);
        assert_eq!(der.certificates.len(), 1);
        let cert = certificate(&der.certificates[0], 0).unwrap();
        assert_eq!(cert.key, KeyType { algorithm: "RSA".into(), bits: Some(2048) });
        assert_eq!(cert.signature_algorithm, "sha256WithRSAEncryption");
    }

    #[test]
    fn chain_findings_separate_server_and_ca_keys() {
        let pem = parse_bytes(CHAIN);
        let chain = chain("chain.pem", &pem.certificates, 0, true).unwrap();
        assert_eq!(chain.findings, [QUANTUM_VULNERABLE, P256_SERVER_KEY, CHROME_P256_CA]);
        // Self-signed by openssl req -x509, so marked CA: a server's only
        // when served.
        let rsa = [certificate(LEAF_DER, 0).unwrap()];
        assert!(rsa[0].ca);
        assert_eq!(chain_findings(&rsa, true), [QUANTUM_VULNERABLE]);
        assert!(chain_findings(&rsa, false).is_empty());
    }

    #[test]
    fn expiry_is_counted_from_now() {
        let pem = parse_bytes(CHAIN);
        let leaf = certificate(&pem.certificates[0], 0).unwrap();
        let expiry = leaf.days_left * 86400;
        let near = certificate(&pem.certificates[0], expiry - 10 * 86400).unwrap();
        assert_eq!(near.days_left, 10);
        assert!(chain_findings(&[near], true).iter().any(|f| f == EXPIRES_SOON));
        let far = certificate(&pem.certificates[0], expiry - 40 * 86400).unwrap();
        assert!(!chain_findings(&[far], true).iter().any(|f| f == EXPIRES_SOON));
    }

    #[test]
    fn key_file_findings_follow_the_mode() {
        let p256 = KeyType { algorithm: "P-256".into(), bits: Some(256) };
        let exposed = key_file(Path::new("/k"), p256.clone(), 0o100640);
        assert_eq!(exposed.mode, "0640");
        assert_eq!(exposed.findings, [QUANTUM_VULNERABLE, P256_SERVER_KEY, KEY_FILE_EXPOSED, KEY_FILE_ON_DISK]);
        let private = key_file(Path::new("/k"), p256, 0o100600);
        assert_eq!(private.findings, [QUANTUM_VULNERABLE, P256_SERVER_KEY, KEY_FILE_ON_DISK]);
        let mldsa = key_file(Path::new("/k"), KeyType { algorithm: "ML-DSA-65".into(), bits: None }, 0o600);
        assert_eq!(mldsa.findings, [KEY_FILE_ON_DISK]);
    }

    #[test]
    fn rfc3339_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_803_000_000), "2027-02-19T01:20:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }
}
