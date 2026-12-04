// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! `ace-migrate inventory`: certificates, keys, nginx servers and live
//! endpoints, with findings, as JSON or a Markdown summary.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::endpoint::{self, Endpoint};
use crate::nginx::{self, Server};
use crate::scan::{self, Chain, KeyFile};

#[derive(Debug, Serialize, Deserialize)]
pub struct Inventory {
    pub version: u32,
    pub generated_at: String,
    pub certificates: Vec<Chain>,
    pub keys: Vec<KeyFile>,
    pub servers: Vec<Server>,
    pub endpoints: Vec<Endpoint>,
    pub errors: Vec<String>,
}

pub struct Sources {
    pub paths: Vec<PathBuf>,
    pub nginx: Vec<PathBuf>,
    pub endpoints: Vec<String>,
}

pub fn build(sources: &Sources) -> Inventory {
    let now = scan::now();
    let mut errors = Vec::new();
    let mut servers = Vec::new();
    for conf in &sources.nginx {
        let conf = std::fs::canonicalize(conf).unwrap_or_else(|_| conf.clone());
        match nginx::servers(&conf) {
            Ok(found) => servers.extend(found),
            Err(err) => errors.push(err),
        }
    }
    // Every file named on the command line or by nginx, once.
    let mut files: Vec<PathBuf> = Vec::new();
    for path in &sources.paths {
        walk(path, &mut files, &mut errors);
    }
    for server in &servers {
        for reference in server.certificates.iter().chain(&server.keys).filter(|r| r.is_file()) {
            files.push(PathBuf::from(&reference.value));
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    let files: Vec<PathBuf> = files.iter().map(|f| PathBuf::from(canonical(&f.display().to_string()))).collect();
    let files: Vec<PathBuf> = files.into_iter().filter(|f| seen.insert(f.clone())).collect();

    let served: Vec<String> =
        servers.iter().flat_map(|s| &s.certificates).filter(|r| r.is_file()).map(|r| canonical(&r.value)).collect();
    let mut certificates = Vec::new();
    let mut keys = Vec::new();
    for file in &files {
        let contents = match scan::read_file(file) {
            Ok(contents) => contents,
            Err(err) => {
                errors.push(err);
                continue;
            }
        };
        if !contents.certificates.is_empty() {
            let source = file.display().to_string();
            match scan::chain(&source, &contents.certificates, now, served.contains(&source)) {
                Ok(chain) => certificates.push(chain),
                Err(err) => errors.push(format!("{}: {err}", file.display())),
            }
        }
        for key in contents.keys {
            let mut key = scan::key_file(file, key, scan::file_mode(file));
            key.spki_sha256 = key_spki_sha256(file);
            keys.push(key);
        }
    }
    for key in &mut keys {
        let Some(spki) = &key.spki_sha256 else { continue };
        let Some(chain) = certificates
            .iter_mut()
            .find(|c| c.certificates.first().is_some_and(|leaf| &leaf.spki_sha256 == spki))
        else {
            continue;
        };
        // A certificate whose key is on this host is a server's.
        chain.findings = scan::chain_findings(&chain.certificates, true);
        key.certificate = Some(chain.source.clone());
    }
    let endpoints = sources.endpoints.iter().map(|e| endpoint::inspect(e, now)).collect();
    Inventory {
        version: 1,
        generated_at: scan::rfc3339(now),
        certificates,
        keys,
        servers,
        endpoints,
        errors,
    }
}

/// A path with symlinks resolved, so that one file has one name.
pub fn canonical(path: &str) -> String {
    std::fs::canonicalize(path).map_or_else(|_| path.to_string(), |p| p.display().to_string())
}

/// Regular files under `path`, without following symlinked directories.
fn walk(path: &Path, files: &mut Vec<PathBuf>, errors: &mut Vec<String>) {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) => return errors.push(format!("{}: {err}", path.display())),
    };
    if meta.is_file() {
        return files.push(path.to_path_buf());
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return errors.push(format!("{}: cannot list", path.display()));
    };
    let mut entries: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for entry in entries {
        match std::fs::symlink_metadata(&entry) {
            Ok(m) if m.is_dir() => walk(&entry, files, errors),
            Ok(m) if m.is_file() || m.file_type().is_symlink() && entry.is_file() => files.push(entry),
            _ => {}
        }
    }
}

/// The key's public half, through OpenSSL, which reads every key format.
/// Encrypted keys are not opened: the passphrase is empty and stdin closed.
fn key_spki_sha256(path: &Path) -> Option<String> {
    let out = Command::new(endpoint::openssl())
        .args(["pkey", "-pubout", "-outform", "DER", "-passin", "pass:", "-in"])
        .arg(path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    (out.status.success() && !out.stdout.is_empty()).then(|| scan::sha256_hex(&out.stdout))
}

pub fn markdown(inv: &Inventory) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let findings = inv
        .certificates
        .iter()
        .map(|c| &c.findings)
        .chain(inv.keys.iter().map(|k| &k.findings))
        .chain(inv.endpoints.iter().filter_map(|e| e.chain.as_ref().map(|c| &c.findings)));
    for list in findings {
        for finding in list {
            *counts.entry(finding).or_default() += 1;
        }
    }
    let mut out = format!(
        "# ACE migration inventory\n\nGenerated {}: {} certificate files, {} key files, {} nginx servers, {} endpoints.\n\n",
        inv.generated_at,
        inv.certificates.len(),
        inv.keys.len(),
        inv.servers.len(),
        inv.endpoints.len()
    );
    out.push_str("## Findings\n\n| Finding | Items |\n|---|---|\n");
    for (finding, count) in &counts {
        out.push_str(&format!("| {finding} | {count} |\n"));
    }
    out.push_str("\n## Hosts\n\n| Host | Where | Key | Certificate expires | X25519MLKEM768 | Findings |\n|---|---|---|---|---|---|\n");
    for server in inv.servers.iter().filter(|s| !s.certificates.is_empty() || !s.keys.is_empty()) {
        let mut findings = Vec::new();
        let chain = server.certificates.first().and_then(|r| inv.certificates.iter().find(|c| c.source == canonical(&r.value)));
        let key = server.keys.first().map(|r| match inv.keys.iter().find(|k| k.path == canonical(&r.value)) {
            Some(k) => {
                k.findings.iter().for_each(|f| scan::push(&mut findings, f));
                k.key.label()
            }
            None if r.raw.starts_with("ace://") => "ACE".to_string(),
            None => "?".to_string(),
        });
        if let Some(chain) = chain {
            chain.findings.iter().for_each(|f| scan::push(&mut findings, f));
        }
        out.push_str(&format!(
            "| {} | {} ({}:{}) | {} | {} | | {} |\n",
            cell(&server.server_names.join(" ")),
            cell(&server.listen.join(", ")),
            cell(&server.config),
            server.line,
            key.unwrap_or_default(),
            chain.and_then(|c| c.certificates.first()).map_or(String::new(), |c| c.not_after.clone()),
            findings.join(", ")
        ));
    }
    for e in &inv.endpoints {
        let leaf = e.chain.as_ref().and_then(|c| c.certificates.first());
        out.push_str(&format!(
            "| {} | endpoint | {} | {} | {} | {} |\n",
            cell(&e.endpoint),
            leaf.map_or(String::new(), |c| c.key.label()),
            leaf.map_or(String::new(), |c| c.not_after.clone()),
            match e.x25519mlkem768 {
                Some(true) => "yes",
                Some(false) => "no",
                None => "?",
            },
            match (&e.chain, &e.error) {
                (Some(chain), _) => chain.findings.join(", "),
                (None, Some(err)) => cell(err),
                _ => String::new(),
            }
        ));
    }
    if !inv.errors.is_empty() {
        out.push_str("\n## Errors\n\n");
        for err in &inv.errors {
            out.push_str(&format!("- {err}\n"));
        }
    }
    out
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|")
}
