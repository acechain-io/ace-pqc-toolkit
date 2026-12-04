// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! `ace anchor`: the hash-only trust anchor of `docs/DANE_PQ_ANCHOR.md`.

use std::collections::BTreeMap;
use std::path::Path;

use ace_core::anchor::{
    anchor_label, anchor_record, bound_by_names, name_ok, open_statement, parse_anchor_record,
    parse_proof_record, proof_record, sign_statement, split_statements, statement_anchor, unhex,
    check_key, verify_key, Accepted, Anchor, AnchorTree, Pin, Proof, Statement, VerifyError as Error,
};
use ace_core::{create_artifact, replace_artifact, unseal_file, Alg, Session};
use sha2::{Digest, Sha256};

use super::hex;
use crate::trustchain::{dns_name_ok, spki};

const DEFAULT_COUNT: u64 = 64;
const DEFAULT_DOMAIN: &str = "tls-server";

pub(crate) fn cmd_anchor(args: &mut impl Iterator<Item = String>) -> Result<(), u8> {
    let sub = args.next().unwrap_or_default();
    let opts = Opts::parse(args)?;
    match sub.as_str() {
        "record" => record(&opts),
        "label" => label(&opts),
        "proof" => proof(&opts),
        "sign" => sign(&opts),
        "verify" => verify(&opts),
        _ => {
            eprintln!("ace anchor: expected record, label, proof, sign, or verify");
            Err(2)
        }
    }
}

/// Options as given: every `-x VALUE` pair, in order, and the positional arguments.
struct Opts {
    values: BTreeMap<String, Vec<String>>,
    positional: Vec<String>,
}

impl Opts {
    fn parse(args: &mut impl Iterator<Item = String>) -> Result<Self, u8> {
        let mut opts = Opts { values: BTreeMap::new(), positional: Vec::new() };
        while let Some(arg) = args.next() {
            if !arg.starts_with('-') {
                opts.positional.push(arg);
                continue;
            }
            let value = args.next().ok_or_else(|| {
                eprintln!("ace anchor: {arg} needs a value");
                2
            })?;
            opts.values.entry(arg).or_default().push(value);
        }
        Ok(opts)
    }

    /// Fails on options outside `allowed` and on positional arguments beyond `files`.
    fn only(&self, allowed: &[&str], files: usize) -> Result<(), u8> {
        if let Some(key) = self.values.keys().find(|k| !allowed.contains(&k.as_str())) {
            eprintln!("ace anchor: {key} is not accepted here");
            return Err(2);
        }
        if self.positional.len() != files {
            eprintln!("ace anchor: expected {files} FILE argument(s)");
            return Err(2);
        }
        Ok(())
    }

    fn one(&self, key: &str) -> Result<Option<&str>, u8> {
        match self.values.get(key).map(Vec::as_slice) {
            None => Ok(None),
            Some([value]) => Ok(Some(value)),
            Some(_) => {
                eprintln!("ace anchor: {key} is repeated");
                Err(2)
            }
        }
    }

    fn required(&self, key: &str) -> Result<&str, u8> {
        self.one(key)?.ok_or_else(|| {
            eprintln!("ace anchor: {key} is required");
            2
        })
    }

    fn all(&self, key: &str) -> &[String] {
        self.values.get(key).map(Vec::as_slice).unwrap_or(&[])
    }

    fn number(&self, key: &str, default: u64) -> Result<u64, u8> {
        self.one(key)?.map_or(Ok(default), |v| number(key, v))
    }

    fn domain(&self) -> Result<&str, u8> {
        let domain = self.one("-d")?.unwrap_or(DEFAULT_DOMAIN);
        if !name_ok(domain) {
            eprintln!("ace anchor: domain is 1 to 255 printable ASCII characters without spaces, quotes, '\\', ';', or '='");
            return Err(2);
        }
        Ok(domain)
    }
}

fn number(key: &str, value: &str) -> Result<u64, u8> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        eprintln!("ace anchor: {key} is not an integer");
        return Err(2);
    }
    value.parse().map_err(|_| {
        eprintln!("ace anchor: {key} is out of range");
        2
    })
}

fn open(path: &str) -> Result<Session, u8> {
    unseal_file(Path::new(path)).map_err(|err| {
        eprintln!("ace: unseal failed ({err})");
        1
    })
}

fn tree(session: &Session, domain: &str, count: u64) -> Result<AnchorTree, u8> {
    AnchorTree::build(session, domain, count).map_err(|err| {
        eprintln!("ace anchor: cannot build the tree ({err}); --count is 1 to 1024");
        1
    })
}

fn name(opts: &Opts) -> Result<&str, u8> {
    let name = opts.required("-n")?;
    if !dns_name_ok(name) {
        eprintln!("ace anchor: -n must not contain spaces, quotes, or ';'");
        return Err(2);
    }
    Ok(name.strip_suffix('.').unwrap_or(name))
}

/// A zone-file TXT line; long contents are split into strings of 255 bytes.
fn txt(owner: &str, content: &str) -> String {
    let strings: Vec<String> =
        content.as_bytes().chunks(255).map(|c| format!("\"{}\"", String::from_utf8_lossy(c))).collect();
    format!("{owner}. IN TXT {}", strings.join(" "))
}

fn record(opts: &Opts) -> Result<(), u8> {
    opts.only(&["-n", "-d", "--count"], 1)?;
    let (name, domain, count) = (name(opts)?, opts.domain()?, opts.number("--count", DEFAULT_COUNT)?);
    let session = open(&opts.positional[0])?;
    let anchor = tree(&session, domain, count)?.anchor();
    println!("{}", txt(&format!("_ace-anchor.{name}"), &anchor_record(&anchor)));
    Ok(())
}

/// The certificate name that binds the anchor, for `ace issue --san` or a
/// CSR to a public CA.
fn label(opts: &Opts) -> Result<(), u8> {
    opts.only(&["-n", "-d", "--count"], 1)?;
    let (name, domain, count) = (name(opts)?, opts.domain()?, opts.number("--count", DEFAULT_COUNT)?);
    let session = open(&opts.positional[0])?;
    let anchor = tree(&session, domain, count)?.anchor();
    println!("{}.{name}", anchor_label(&anchor));
    Ok(())
}

fn proof(opts: &Opts) -> Result<(), u8> {
    opts.only(&["-n", "-a", "-d", "-i", "--count"], 1)?;
    let (name, domain, count) = (name(opts)?, opts.domain()?, opts.number("--count", DEFAULT_COUNT)?);
    let alg = alg(opts.required("-a")?)?;
    let index = opts.number("-i", 0)?;
    let session = open(&opts.positional[0])?;
    let tree = tree(&session, domain, count)?;
    let leaf = tree.leaf_index(alg, index).map_err(|_| {
        eprintln!("ace anchor: the tree holds ML-DSA-44/65/87, Ed25519, and P-256 at indices below --count");
        2
    })?;
    let path = tree.proof(leaf).map_err(|_| 1u8)?;
    let proof = Proof { alg: alg.spec_id().into(), domain: domain.into(), index, leaf, path };
    println!("{}", txt(&format!("_ace-proof.{name}"), &proof_record(&proof)));
    Ok(())
}

fn alg(name: &str) -> Result<Alg, u8> {
    Alg::parse(name).map_err(|_| {
        eprintln!("ace anchor: unknown algorithm {name}");
        2
    })
}

fn sign(opts: &Opts) -> Result<(), u8> {
    opts.only(&["-d", "--count", "--seq", "--revoke", "--authorize", "--next", "--previous", "-o"], 1)?;
    let (domain, count) = (opts.domain()?, opts.number("--count", DEFAULT_COUNT)?);
    let seq = number("--seq", opts.required("--seq")?)?;
    let output = opts.required("-o")?;
    let mut revoke = Vec::new();
    for entry in opts.all("--revoke") {
        let (alg, min_index) = entry.rsplit_once(':').ok_or_else(|| {
            eprintln!("ace anchor: --revoke is ALG:MIN_INDEX");
            2
        })?;
        revoke.push((entry_alg(alg)?, number("--revoke", min_index)?));
    }
    let mut authorize = Vec::new();
    for entry in opts.all("--authorize") {
        let mut parts = entry.rsplitn(3, ':');
        let (Some(pk), Some(index), Some(alg)) = (parts.next(), parts.next(), parts.next()) else {
            eprintln!("ace anchor: --authorize is ALG:INDEX:PUBLIC_KEY_HEX");
            return Err(2);
        };
        let pk = unhex(pk).ok_or_else(|| {
            eprintln!("ace anchor: --authorize has a public key that is not hex");
            2
        })?;
        authorize.push((entry_alg(alg)?, number("--authorize", index)?, Sha256::digest(&pk).into()));
    }
    let next = opts.one("--next")?.map(parse_anchor).transpose()?;
    if revoke.is_empty() && authorize.is_empty() && next.is_none() {
        eprintln!("ace anchor: a statement needs --revoke, --authorize, or --next");
        return Err(2);
    }
    let session = open(&opts.positional[0])?;
    let tree = tree(&session, domain, count)?;
    let previous = opts.one("--previous")?.map(|path| previous_statement(path, &tree.anchor(), seq)).transpose()?;
    if let Some(p) = &previous {
        revoke.extend(p.revoke.iter().cloned());
    }
    let statement = Statement { anchor: tree.anchor(), seq, domain: domain.into(), revoke, authorize, next };
    let signed = sign_statement(&session, &tree, &statement, previous.as_ref()).map_err(|err| {
        eprintln!(
            "ace anchor: signing failed ({err}); --revoke names ML-DSA-44/65/87, Ed25519, P-256, or an algorithm in --authorize or --previous"
        );
        1
    })?;
    create_artifact(Path::new(output), &signed).map_err(|err| {
        eprintln!("ace: cannot create {output} ({err})");
        1
    })?;
    println!("statement: {output}");
    println!("seq: {seq}");
    Ok(())
}

/// The last statement of the bundle in `path`, which must be one of this
/// anchor or the one that handed over to it, with a lower sequence number:
/// sequence numbers continue across a hand-over, since a client keeps its
/// count. Clients refuse a statement that drops a revocation they have seen.
fn previous_statement(path: &str, anchor: &Anchor, seq: u64) -> Result<Statement, u8> {
    let bytes = std::fs::read(path).map_err(|_| {
        eprintln!("ace: cannot read {path}");
        1
    })?;
    let previous = split_statements(&bytes)
        .and_then(|all| all.last().copied().ok_or(Error::InvalidArg))
        .and_then(|last| statement_anchor(last).and_then(Pin::new).and_then(|pin| open_statement(&pin, last)))
        .map_err(|_| {
            eprintln!("ace anchor: {path} is not a valid statement");
            1
        })?;
    let p = previous.statement().clone();
    if p.seq >= seq {
        eprintln!("ace anchor: --seq must be greater than {} of {path}", p.seq);
        return Err(2);
    }
    if p.anchor != *anchor && p.next != Some(*anchor) {
        eprintln!("ace anchor: {path} is for another anchor and does not hand over to this one");
        return Err(1);
    }
    Ok(p)
}

/// Any algorithm name, including ones this build does not know.
fn entry_alg(alg: &str) -> Result<String, u8> {
    if !name_ok(alg) || alg.contains(':') {
        eprintln!("ace anchor: bad algorithm name {alg:?}");
        return Err(2);
    }
    Ok(alg.to_string())
}

fn verify(opts: &Opts) -> Result<(), u8> {
    opts.only(
        &["--anchor", "--state", "--proof", "-a", "-d", "-i", "--public", "--spki", "--statement", "--server-name", "--san"],
        0,
    )?;
    let state = opts.one("--state")?;
    let stored = state.map(read_state).transpose()?.flatten();
    let pin = match (stored.clone(), opts.one("--anchor")?) {
        // A held pin is what is trusted: the anchor record, which DNS can
        // forge and which names the next anchor before a client has followed
        // the hand-over, counts only for a first pin.
        (Some(pin), _) => pin,
        (None, Some(text)) => Pin::new(parse_anchor(text)?).map_err(|_| 2u8)?,
        (None, None) => {
            eprintln!("ace anchor: --anchor is required until --state holds a pin");
            return Err(2);
        }
    };
    // A first pin can rest on a CA-issued certificate that names the anchor.
    match (opts.one("--server-name")?, opts.all("--san")) {
        (None, []) => {}
        (Some(server), names) if !names.is_empty() => {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            if !bound_by_names(&pin.anchor, server, &names) {
                eprintln!(
                    "rejected: the certificate does not name {}.{server}",
                    anchor_label(&pin.anchor)
                );
                return Err(1);
            }
        }
        _ => {
            eprintln!("ace anchor: --server-name and --san go together");
            return Err(2);
        }
    }
    let proof_text = opts.one("--proof")?;
    if proof_text.is_some() && (opts.one("-a")?.is_some() || opts.one("-d")?.is_some() || opts.one("-i")?.is_some()) {
        eprintln!("ace anchor: the proof names the key; drop -a, -d, and -i");
        return Err(2);
    }
    // The key: named by its proof, read with the statements, or by -a, -d, -i.
    enum Key<'a> {
        Proof(&'a str),
        Named(String, String, u64),
    }
    let key = match proof_text {
        Some(text) => Key::Proof(text),
        None => Key::Named(entry_alg(opts.required("-a")?)?, opts.domain()?.to_string(), opts.number("-i", 0)?),
    };
    let public = match (opts.one("--public")?, opts.one("--spki")?) {
        (Some(hex), None) => Ok(hex),
        (None, Some(path)) => Err(path),
        _ => {
            eprintln!("ace anchor: give one of --public and --spki");
            return Err(2);
        }
    };
    let bundle = match opts.one("--statement")? {
        None => None,
        Some(path) => Some(std::fs::read(path).map_err(|_| {
            eprintln!("ace: cannot read {path}");
            1
        })?),
    };
    // The statements are applied first; the key is checked against the pin
    // the last of them was opened under. A held pin is stored even when the
    // key is refused, so that a revocation that came with it is kept.
    let checked = check_key(&pin, stored.is_none(), bundle.as_deref(), |pin, statement| {
        let (alg, domain, index, proof) = match key {
            Key::Proof(text) => {
                let p = parse_proof(text)?;
                (p.alg, p.domain, p.index, Some((p.leaf, p.path)))
            }
            Key::Named(alg, domain, index) => (alg, domain, index, None),
        };
        let pk = match public {
            Ok(hex) => unhex(hex).ok_or_else(|| {
                eprintln!("ace anchor: --public is not hex");
                2u8
            })?,
            Err(path) => public_from_spki(&alg, path)?,
        };
        let proof = proof.as_ref().map(|(leaf, path)| (*leaf, path.as_slice()));
        match verify_key(pin, &alg, &domain, index, &pk, proof, statement) {
            Ok(Accepted::InTree) => println!("accepted: {alg} {domain} {index} is in the anchor's tree"),
            Ok(Accepted::Authorized { seq }) => {
                println!("accepted: {alg} {domain} {index} is authorized by statement seq {seq}")
            }
            Err(err) => {
                eprintln!("rejected: {alg} {domain} {index} {}", match err {
                    Error::Denied => "is revoked",
                    Error::InvalidArg => "is for another domain than the statement",
                    _ => "is neither in the anchor's tree nor authorized",
                });
                return Err(1);
            }
        }
        Ok(())
    })
    .map_err(|err| {
        eprintln!("rejected: statement ({})", match err {
            Error::Denied => "older than the pinned one, reusing its sequence number, or dropping a revocation",
            Error::AuthFailed => "not signed by the anchor's key",
            _ => "malformed",
        });
        1u8
    })?;
    if let (Some(path), Some(next)) = (state, &checked.store) {
        write_state(path, next, stored.is_some())?;
        println!("pinned: seq {} root {}", next.seq, hex(&next.anchor.root));
    }
    checked.verdict
}

fn read_state(path: &str) -> Result<Option<Pin>, u8> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            eprintln!("ace: cannot read {path}");
            return Err(1);
        }
    };
    Pin::from_text(&text).map(Some).map_err(|_| {
        eprintln!("ace anchor: {path} is not an anchor pin");
        1
    })
}

fn write_state(path: &str, pin: &Pin, existed: bool) -> Result<(), u8> {
    let write = if existed { replace_artifact } else { create_artifact };
    write(Path::new(path), pin.to_text().as_bytes()).map_err(|err| {
        eprintln!("ace: cannot write {path} ({err})");
        1
    })
}

fn public_from_spki(alg: &str, path: &str) -> Result<Vec<u8>, u8> {
    let der = std::fs::read(path).map_err(|_| {
        eprintln!("ace: cannot read {path}");
        1
    })?;
    let known = Alg::parse(alg).ok().filter(|a| spki(*a, &[]).is_some()).ok_or_else(|| {
        eprintln!("ace anchor: --spki takes a key of ML-DSA-44/65/87, Ed25519, or P-256; use --public");
        2
    })?;
    let pk_len = known.public_len();
    let pk = der.get(der.len().saturating_sub(pk_len)..).unwrap_or_default();
    if der.len() < pk_len || spki(known, pk).as_deref() != Some(der.as_slice()) {
        eprintln!("ace anchor: {path} is not a DER SubjectPublicKeyInfo of {alg}");
        return Err(1);
    }
    Ok(pk.to_vec())
}

fn parse_anchor(text: &str) -> Result<Anchor, u8> {
    parse_anchor_record(text).map_err(|_| {
        eprintln!("ace anchor: not an anchor record: {text}");
        2
    })
}

fn parse_proof(text: &str) -> Result<Proof, u8> {
    parse_proof_record(text).map_err(|_| {
        eprintln!("ace anchor: not a proof record: {text}");
        2
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_lines_split_long_contents_and_parse_back() {
        let proof = Proof { alg: "ML-DSA-65".into(), domain: "tls-server".into(), index: 2, leaf: 66, path: vec![[0xcd; 32]; 9] };
        let line = txt("_ace-proof.example.com", &proof_record(&proof));
        assert!(line.matches("\" \"").count() >= 2, "{line}");
        assert_eq!(parse_proof(&line).unwrap(), proof);
    }

    #[test]
    fn pins_survive_a_write_and_a_replace() {
        let mut pin = Pin::new(Anchor { root: [0x11; 32], size: 41 }).unwrap();
        pin.revoked.insert("ML-DSA-65".into(), 3);
        let dir = std::env::temp_dir().join(format!("ace-pin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pin");
        let path = path.to_str().unwrap();
        write_state(path, &pin, false).unwrap();
        assert_eq!(read_state(path).unwrap(), Some(pin.clone()));
        pin.seq = 8;
        write_state(path, &pin, true).unwrap();
        assert_eq!(read_state(path).unwrap(), Some(pin));
        std::fs::write(path, "not a pin").unwrap();
        assert!(read_state(path).is_err());
        assert_eq!(read_state(dir.join("none").to_str().unwrap()).unwrap(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
