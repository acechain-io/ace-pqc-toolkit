// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! `ace-migrate plan`: one entry per key file that nginx serves, with the
//! ACE key that replaces it and where its certificate comes from.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::inventory::{canonical, Inventory};
use crate::nginx::{Reference, Server};

/// The algorithms a plan may name: P-256 is what public CAs and browsers
/// accept today; ML-DSA-65 and Ed25519 are for services whose clients
/// are under the operator's control.
pub const ALGORITHMS: &[&str] = &["P-256", "ML-DSA-65", "Ed25519"];

#[derive(Debug, Serialize, Deserialize)]
pub struct Plan {
    pub version: u32,
    pub artifact: String,
    pub alg: String,
    pub domain: String,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Source {
    SelfSigned,
    /// A request for an external CA; apply installs the certificate once it
    /// is placed at the entry's new_certificate path.
    Csr,
    /// ACME with http-01, answered from a webroot nginx already serves at
    /// /.well-known/acme-challenge/.
    Acme { directory: String, webroot: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub server_names: Vec<String>,
    pub root_config: String,
    pub key: Reference,
    pub certificate: Reference,
    pub index: u32,
    pub key_uri: String,
    pub new_certificate: String,
    pub csr: String,
    pub source: Source,
    /// Where the server answers, for verification, and its port for TLSA.
    pub connect: String,
    pub port: u16,
}

pub struct Options {
    pub artifact: String,
    pub alg: String,
    pub domain: String,
    pub agent: Option<(String, String)>,
    pub acme: Option<(String, String)>,
    pub cert_dir: Option<String>,
}

pub fn build(inv: &Inventory, opts: &Options) -> Result<Plan, String> {
    let mut used = used_indices(&inv.servers, &opts.alg, &opts.domain);
    let mut entries: Vec<Entry> = Vec::new();
    for server in &inv.servers {
        // nginx pairs the n-th certificate with the n-th key.
        for (key, cert) in server.keys.iter().zip(&server.certificates) {
            if !key.is_file() {
                continue;
            }
            // A key set once at http level serves several blocks: one entry.
            if let Some(entry) = entries.iter_mut().find(|e| e.key.config == key.config && e.key.line == key.line) {
                for name in &server.server_names {
                    if !entry.server_names.contains(name) {
                        entry.server_names.push(name.clone());
                    }
                }
                continue;
            }
            let Some((connect, port)) = server.listen.iter().find_map(|l| connect_address(l)) else {
                continue;
            };
            let index = (0..).find(|i| !used.contains(i)).expect("an index below 2^32 is free");
            used.insert(index);
            let names: Vec<String> = server.server_names.iter().filter(|n| usable_name(n)).cloned().collect();
            let label = names.first().map_or_else(|| format!("server-{index}"), |n| n.replace('*', "_wildcard"));
            let dir = match &opts.cert_dir {
                Some(dir) => dir.clone(),
                None => Path::new(&canonical(&cert.value)).parent().map_or("/".into(), |p| p.display().to_string()),
            };
            let base = format!("{}/{label}.ace-{index}", dir.trim_end_matches('/'));
            let self_signed = inv
                .certificates
                .iter()
                .find(|c| c.source == canonical(&cert.value))
                .and_then(|c| c.certificates.first())
                .is_some_and(|leaf| leaf.self_signed);
            entries.push(Entry {
                id: format!("{index}-{label}"),
                server_names: server.server_names.clone(),
                root_config: server.root_config.clone(),
                key: key.clone(),
                certificate: cert.clone(),
                index,
                key_uri: key_uri(opts, index),
                new_certificate: format!("{base}.pem"),
                csr: format!("{base}.csr"),
                source: source(opts, self_signed, &names),
                connect,
                port,
            });
        }
    }
    Ok(Plan {
        version: 1,
        artifact: opts.artifact.clone(),
        alg: opts.alg.clone(),
        domain: opts.domain.clone(),
        entries,
    })
}

/// Like for like: a self-signed certificate stays self-signed; a CA-issued
/// one comes from ACME when a directory is given and the key is one that
/// public CAs accept, and otherwise from a request for the operator's CA.
fn source(opts: &Options, self_signed: bool, names: &[String]) -> Source {
    match &opts.acme {
        _ if self_signed => Source::SelfSigned,
        Some((directory, webroot)) if opts.alg == "P-256" && !names.is_empty() && !names.iter().any(|n| n.starts_with("*.")) => {
            Source::Acme { directory: directory.clone(), webroot: webroot.clone() }
        }
        _ => Source::Csr,
    }
}

/// Indices that keys of this algorithm and domain already use, through
/// `ace://` URIs in the inventory, so that no two servers share a key.
fn used_indices(servers: &[Server], alg: &str, domain: &str) -> BTreeSet<u32> {
    let mut used = BTreeSet::new();
    for key in servers.iter().flat_map(|s| &s.keys).filter(|k| k.raw.starts_with("ace://")) {
        let query = key.raw.split_once('?').map_or("", |(_, q)| q);
        let param = |name: &str| query.split('&').find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='));
        if param("alg") == Some(alg) && param("domain").unwrap_or("tls-server") == domain {
            if let Some(index) = param("index").and_then(|i| i.parse().ok()) {
                used.insert(index);
            }
        }
    }
    used
}

/// A name a certificate can carry: not nginx's catch-all `_` or a regex,
/// and a wildcard only as a leading `*.` (nginx's `.example.com` and
/// `www.example.*` are not).
pub fn usable_name(name: &str) -> bool {
    let rest = name.strip_prefix("*.").unwrap_or(name);
    !rest.is_empty() && name != "_" && !name.starts_with('~') && !rest.starts_with('.') && !rest.contains('*')
}

/// The address to verify on this host, from one `listen` directive:
/// wildcard addresses become loopback.
fn connect_address(listen: &str) -> Option<(String, u16)> {
    let first = listen.split_whitespace().next()?;
    if first.starts_with("unix:") {
        return None;
    }
    let (host, port) = match first.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && (!host.contains(':') || host.ends_with(']')) => (host, port),
        _ if first.parse::<u16>().is_ok() => ("", first),
        _ => (first, "80"),
    };
    let port: u16 = port.parse().ok()?;
    let host = match host {
        "" | "*" | "0.0.0.0" => "127.0.0.1",
        "[::]" => "[::1]",
        other => other,
    };
    Some((format!("{host}:{port}"), port))
}

fn key_uri(opts: &Options, index: u32) -> String {
    let query = format!("alg={}&domain={}&index={index}", encode(&opts.alg), encode(&opts.domain));
    match &opts.agent {
        Some((socket, id)) => format!("ace://agent={}?id={}&{query}", encode(socket), encode(id)),
        None => format!("ace://sa={}?{query}", encode(&opts.artifact)),
    }
}

/// The same escaping as `ace inspect`, so that URIs compare equal.
fn encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(raw: &str, line: usize) -> Reference {
        Reference { raw: raw.into(), value: raw.into(), config: "/etc/nginx/a.conf".into(), line }
    }

    fn server(names: &[&str], listen: &str, cert: &str, key: &str, line: usize) -> Server {
        Server {
            root_config: "/etc/nginx/nginx.conf".into(),
            config: "/etc/nginx/a.conf".into(),
            line,
            server_names: names.iter().map(|s| s.to_string()).collect(),
            listen: vec![listen.into()],
            certificates: vec![reference(cert, line + 1)],
            keys: vec![reference(key, line + 2)],
        }
    }

    fn options(acme: bool) -> Options {
        Options {
            artifact: "/opt/ace/identity.sa".into(),
            alg: "P-256".into(),
            domain: "tls-server".into(),
            agent: None,
            acme: acme.then(|| ("https://acme.test/dir".into(), "/var/www/acme".into())),
            cert_dir: None,
        }
    }

    fn inventory(servers: Vec<Server>) -> Inventory {
        Inventory {
            version: 1,
            generated_at: String::new(),
            certificates: Vec::new(),
            keys: Vec::new(),
            servers,
            endpoints: Vec::new(),
            errors: Vec::new(),
        }
    }

    #[test]
    fn entries_get_free_indices_and_skip_ace_keys() {
        let inv = inventory(vec![
            server(&["a.test"], "443 ssl", "/c/a.crt", "/k/a.key", 1),
            server(&["b.test"], "[::]:8443 ssl", "/c/b.crt", "ace://sa=/x.sa?alg=P-256&domain=tls-server&index=1", 10),
            server(&["_"], "10.0.0.1:443 ssl", "/c/c.crt", "/k/c.key", 20),
        ]);
        let plan = build(&inv, &options(true)).unwrap();
        assert_eq!(plan.entries.len(), 2);
        let a = &plan.entries[0];
        assert_eq!((a.index, a.id.as_str(), a.connect.as_str()), (0, "0-a.test", "127.0.0.1:443"));
        assert_eq!(a.key_uri, "ace://sa=/opt/ace/identity.sa?alg=P-256&domain=tls-server&index=0");
        assert_eq!(a.new_certificate, "/c/a.test.ace-0.pem");
        assert_eq!(a.source, Source::Acme { directory: "https://acme.test/dir".into(), webroot: "/var/www/acme".into() });
        let c = &plan.entries[1];
        // Index 1 is taken by b.test's ACE key.
        assert_eq!((c.index, c.id.as_str(), c.connect.as_str(), c.port), (2, "2-server-2", "10.0.0.1:443", 443));
        assert_eq!(c.source, Source::Csr, "no usable name for ACME");
    }

    #[test]
    fn sources_and_agent_uris() {
        let inv = inventory(vec![server(&["a.test"], "443 ssl", "/c/a.crt", "/k/a.key", 1)]);
        let mut opts = options(false);
        assert_eq!(build(&inv, &opts).unwrap().entries[0].source, Source::Csr);
        opts.alg = "ML-DSA-65".into();
        opts.acme = options(true).acme;
        opts.agent = Some(("/run/ace/aced.sock".into(), "default".into()));
        let entry = &build(&inv, &opts).unwrap().entries[0];
        assert_eq!(entry.source, Source::Csr, "public CAs do not take ML-DSA");
        assert_eq!(entry.key_uri, "ace://agent=/run/ace/aced.sock?id=default&alg=ML-DSA-65&domain=tls-server&index=0");
    }

    #[test]
    fn listen_addresses() {
        assert_eq!(connect_address("443 ssl"), Some(("127.0.0.1:443".into(), 443)));
        assert_eq!(connect_address("*:8443 ssl http2"), Some(("127.0.0.1:8443".into(), 8443)));
        assert_eq!(connect_address("[::]:443 ssl"), Some(("[::1]:443".into(), 443)));
        assert_eq!(connect_address("[2001:db8::1]:443"), Some(("[2001:db8::1]:443".into(), 443)));
        assert_eq!(connect_address("unix:/run/n.sock"), None);
    }
}
