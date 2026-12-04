// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! The configuration file named by `ACE_PKCS11_CONFIG`: one key per line,
//! `label=NAME uri=URI`, where URI is an `ace://` key URI as the OpenSSL
//! provider takes it. Blank lines and lines starting with `#` are skipped.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use ace_core::Alg;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `ace://sa=PATH`: this process unseals the artifact.
    Artifact(PathBuf),
    /// `ace://agent=TARGET?id=ID[&key=PATH]`: `aced` or another agent holds the key.
    Agent { target: OsString, id: String, key: Option<PathBuf> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySpec {
    pub label: String,
    pub source: Source,
    pub alg: Alg,
    pub domain: String,
    pub index: u64,
}

/// Algorithms that sign; ML-KEM and X25519 keys have no use here.
const SIGNING: [Alg; 7] =
    [Alg::P256, Alg::P384, Alg::Rsa, Alg::Ed25519, Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87];

pub fn parse_config(text: &str) -> Result<Vec<KeySpec>, String> {
    let mut keys: Vec<KeySpec> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let key = parse_line(line).map_err(|err| format!("line {}: {err}", number + 1))?;
        if keys.iter().any(|k| k.label == key.label) {
            return Err(format!("line {}: label {} is repeated", number + 1, key.label));
        }
        keys.push(key);
    }
    Ok(keys)
}

fn parse_line(line: &str) -> Result<KeySpec, String> {
    let mut label = None;
    let mut uri = None;
    for field in line.split_ascii_whitespace() {
        let slot = if let Some(value) = field.strip_prefix("label=") {
            (&mut label, value)
        } else if let Some(value) = field.strip_prefix("uri=") {
            (&mut uri, value)
        } else {
            return Err(format!("unknown field {field}"));
        };
        if slot.0.replace(slot.1).is_some() {
            return Err("repeated field".into());
        }
    }
    let label = label.filter(|l| !l.is_empty()).ok_or("missing label")?;
    let uri = uri.ok_or("missing uri")?;
    let (source, alg, domain, index) = parse_uri(uri)?;
    if !SIGNING.contains(&alg) {
        return Err(format!("{} keys do not sign", alg.spec_id()));
    }
    if alg.is_held_only() && matches!(source, Source::Artifact(_)) {
        return Err(format!("{} keys are held by agents and never derived", alg.spec_id()));
    }
    Ok(KeySpec { label: label.to_string(), source, alg, domain, index })
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// None on a malformed escape or an encoded NUL, as in store_uri.c.
fn percent_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'%' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let hi = input.get(i + 1).copied().and_then(hex_nibble)?;
        let lo = input.get(i + 2).copied().and_then(hex_nibble)?;
        let byte = (hi << 4) | lo;
        if byte == 0 {
            return None;
        }
        out.push(byte);
        i += 3;
    }
    Some(out)
}

const QUERY_KEYS: [&str; 5] = ["alg", "domain", "index", "id", "key"];

/// Every field must be known and appear once, so text inserted into one
/// value cannot override another field.
fn parse_query(query: &str) -> Result<[Option<Vec<u8>>; 5], String> {
    let mut values: [Option<Vec<u8>>; 5] = Default::default();
    for part in query.split('&') {
        let (name, value) = part.split_once('=').ok_or("unknown, repeated or empty URI field")?;
        let i = QUERY_KEYS
            .iter()
            .position(|k| *k == name)
            .ok_or("unknown, repeated or empty URI field")?;
        if values[i].is_some() {
            return Err("unknown, repeated or empty URI field".into());
        }
        values[i] = Some(percent_decode(value.as_bytes()).ok_or(format!("bad escape in URI field {name}"))?);
    }
    Ok(values)
}

fn text(value: Vec<u8>, name: &str) -> Result<String, String> {
    String::from_utf8(value).map_err(|_| format!("{name} is not UTF-8"))
}

/// Parses a key URI exactly as providers/openssl/src/store_uri.c does.
pub fn parse_uri(uri: &str) -> Result<(Source, Alg, String, u64), String> {
    let body = uri.strip_prefix("ace://").ok_or("URI must start with ace://")?;
    let (path, query) = body.split_once('?').ok_or("URI is missing a query")?;
    let (is_agent, path) = if let Some(rest) = path.strip_prefix("agent=") {
        (true, rest)
    } else if let Some(rest) = path.strip_prefix("sa=") {
        (false, rest)
    } else {
        return Err("URI source must be sa= or agent=".into());
    };
    let path = percent_decode(path.as_bytes()).ok_or("bad escape in URI path")?;
    let [alg, domain, index, id, key] = parse_query(query)?;
    let alg = alg.map(|a| text(a, "alg")).transpose()?;
    let alg = alg.and_then(|a| Alg::parse(&a).ok()).ok_or("missing or unknown alg")?;
    let domain = text(domain.ok_or("missing domain")?, "domain")?;
    if domain.is_empty() {
        return Err("missing domain".into());
    }
    let index = index.ok_or("missing index")?;
    if index.is_empty() || !index.iter().all(u8::is_ascii_digit) {
        return Err("index is not an integer".into());
    }
    let index = std::str::from_utf8(&index)
        .ok()
        .and_then(|i| i.parse::<u64>().ok())
        .ok_or("index is not an integer")?;
    let source = if is_agent {
        let id = text(id.ok_or("missing id")?, "id")?;
        let key = key.map(|k| PathBuf::from(OsString::from_vec(k)));
        Source::Agent { target: OsString::from_vec(path), id, key }
    } else {
        if id.is_some() {
            return Err("id= belongs to ace://agent= URIs".into());
        }
        if key.is_some() {
            return Err("key= belongs to ace://agent= URIs".into());
        }
        Source::Artifact(PathBuf::from(OsString::from_vec(path)))
    };
    Ok((source, alg, domain, index))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uris_parse_like_the_provider() {
        let (source, alg, domain, index) =
            parse_uri("ace://agent=/run/ace/aced%20x.sock?id=default&alg=P-256&domain=tls-server&index=007").unwrap();
        assert_eq!(
            source,
            Source::Agent { target: "/run/ace/aced x.sock".into(), id: "default".into(), key: None }
        );
        assert_eq!((alg, domain.as_str(), index), (Alg::P256, "tls-server", 7));

        let (source, ..) =
            parse_uri("ace://agent=vsock:16:5000?id=a&key=/etc/k&alg=ML-DSA-65&domain=signing&index=0").unwrap();
        assert_eq!(
            source,
            Source::Agent { target: "vsock:16:5000".into(), id: "a".into(), key: Some("/etc/k".into()) }
        );
        let (source, ..) = parse_uri("ace://sa=/opt/ace/identity.sa?alg=Ed25519&domain=tls-server&index=0").unwrap();
        assert_eq!(source, Source::Artifact("/opt/ace/identity.sa".into()));
    }

    #[test]
    fn malformed_uris_are_rejected() {
        let ok = "ace://sa=/x?alg=Ed25519&domain=signing&index=0";
        assert!(parse_uri(ok).is_ok());
        for bad in [
            "ace:sa=/x?alg=Ed25519&domain=signing&index=0",
            "ace://sa=/x",
            "ace://file=/x?alg=Ed25519&domain=signing&index=0",
            "ace://sa=/x?",
            "ace://sa=/x?alg=Ed25519&domain=signing&index=0&",
            "ace://sa=/x?alg=Ed25519&domain=signing&index=0&alg=P-256",
            "ace://sa=/x?alg=Ed25519&domain=signing&index=0&extra=1",
            "ace://sa=/x?alg=Ed25519&domain=signing&index",
            "ace://sa=/x?alg=Ed25519&domain=&index=0",
            "ace://sa=/x?alg=Ed25519&index=0",
            "ace://sa=/x?alg=Nope&domain=signing&index=0",
            "ace://sa=/x?domain=signing&index=0",
            "ace://sa=/x?alg=Ed25519&domain=signing&index=-1",
            "ace://sa=/x?alg=Ed25519&domain=signing&index=+1",
            "ace://sa=/x?alg=Ed25519&domain=signing&index= 1",
            "ace://sa=/x?alg=Ed25519&domain=signing&index=",
            "ace://sa=/x?alg=Ed25519&domain=signing&index=18446744073709551616",
            "ace://sa=/x%00y?alg=Ed25519&domain=signing&index=0",
            "ace://sa=/x%4?alg=Ed25519&domain=signing&index=0",
            "ace://sa=/x?alg=Ed25519&domain=sign%zzing&index=0",
            "ace://sa=/x?alg=Ed25519&domain=signing&index=0&id=default",
            "ace://sa=/x?alg=Ed25519&domain=signing&index=0&key=/k",
            "ace://agent=/s?alg=Ed25519&domain=signing&index=0",
            "ace://sa=/x?alg=Ed25519&domain=sign%FFing&index=0",
        ] {
            assert!(parse_uri(bad).is_err(), "{bad}");
        }
        // An escaped '&' stays inside its value.
        let (_, _, domain, _) = parse_uri("ace://sa=/x?alg=Ed25519&domain=a%26index%3D1&index=0").unwrap();
        assert_eq!(domain, "a&index=1");
    }

    #[test]
    fn config_lines_name_one_signing_key_each() {
        let text = "# keys\n\n\
            label=web uri=ace://agent=/s?id=default&alg=P-256&domain=tls-server&index=0\n\
            uri=ace://agent=/h?id=default&alg=RSA&domain=tls-server&index=0   label=rsa\n";
        let keys = parse_config(text).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!((keys[0].label.as_str(), keys[0].alg), ("web", Alg::P256));
        assert_eq!((keys[1].label.as_str(), keys[1].alg), ("rsa", Alg::Rsa));

        let line = |l: &str| parse_config(l);
        let uri = "uri=ace://sa=/x?alg=Ed25519&domain=signing&index=0";
        assert!(line(&format!("label=a {uri}")).is_ok());
        for bad in [
            uri.to_string(),
            format!("label= {uri}"),
            format!("label=a label=b {uri}"),
            format!("label=a {uri} {uri}"),
            format!("label=a {uri} extra=1"),
            "label=a".to_string(),
            "label=a uri=ace://sa=/x?alg=ML-KEM-768&domain=encryption&index=0".to_string(),
            "label=a uri=ace://sa=/x?alg=X25519&domain=encryption&index=0".to_string(),
            "label=a uri=ace://sa=/x?alg=RSA&domain=tls-server&index=0".to_string(),
            "label=a uri=ace://sa=/x?alg=P-384&domain=tls-server&index=0".to_string(),
            format!("label=a {uri}\nlabel=a {uri}"),
        ] {
            assert!(line(&bad).is_err(), "{bad}");
        }
    }
}
