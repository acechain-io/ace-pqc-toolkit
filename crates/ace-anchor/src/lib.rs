// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! Verification side of the hash-only DANE trust anchor described in
//! `docs/DANE_PQ_ANCHOR.md`: Merkle inclusion proofs (RFC 9162), SLH-DSA
//! statements, the client's pin, the DNS record formats, and the certificate
//! name that binds an anchor. It holds no secret and needs no operating
//! system services, so it also builds for WebAssembly. Building trees and
//! signing statements need REV and live in `ace-core`.

use std::collections::BTreeMap;

use fips205::slh_dsa_sha2_128s as slh;
use fips205::traits::{SerDes, Verifier};
use sha2::{Digest, Sha256};

pub const SLH_ALG: &str = "SLH-DSA-SHA2-128s";
pub const SLH_PK_LEN: usize = 32;
/// Context string of statement signatures.
pub const STMT_CTX: &[u8] = b"ACE-ANCHOR-STMT-V1";

const LEAF_TAG: &[u8] = b"ACE-ANCHOR-LEAF-V1";
const LABEL_TAG: &[u8] = b"ACE-ANCHOR-LABEL-V1";
const STMT_VERSION: u8 = 1;
const SLH_SIG_LEN: usize = 7856;
/// A tree of at most 5 * 1024 + 1 leaves has paths of at most 13 hashes.
const MAX_PATH: usize = 16;
const MAX_ENTRIES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Malformed input.
    InvalidArg,
    /// Well formed, but refused: revoked, older, or for another anchor.
    Denied,
    /// A proof or signature does not hold.
    AuthFailed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::InvalidArg => "invalid argument",
            Error::Denied => "denied",
            Error::AuthFailed => "authentication failed",
        })
    }
}

impl std::error::Error for Error {}

pub type Hash = [u8; 32];

/// What a client pins: the root and size of one tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchor {
    pub root: Hash,
    pub size: u64,
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(bytes.len()).map_err(|_| Error::InvalidArg)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// RFC 9162 leaf hash of one public key.
pub fn leaf_hash(alg: &str, domain: &str, index: u64, pk: &[u8]) -> Result<Hash, Error> {
    let mut data = vec![0x00];
    data.extend_from_slice(LEAF_TAG);
    field(&mut data, alg.as_bytes())?;
    field(&mut data, domain.as_bytes())?;
    data.extend_from_slice(&index.to_be_bytes());
    field(&mut data, pk)?;
    Ok(Sha256::digest(&data).into())
}

fn node(left: &Hash, right: &Hash) -> Hash {
    Sha256::new().chain_update([0x01]).chain_update(left).chain_update(right).finalize().into()
}

/// The largest power of two smaller than `n`, for `n >= 2`.
fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// RFC 9162 section 2.1.1: the root of a tree with these leaf hashes.
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let k = split(leaves.len());
    node(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
}

/// RFC 9162 section 2.1.3.1: the inclusion proof of leaf `m`.
pub fn inclusion_path(m: usize, leaves: &[Hash]) -> Vec<Hash> {
    let mut out = Vec::new();
    path(m, leaves, &mut out);
    out
}

fn path(m: usize, leaves: &[Hash], out: &mut Vec<Hash>) {
    if leaves.len() <= 1 {
        return;
    }
    let k = split(leaves.len());
    if m < k {
        path(m, &leaves[..k], out);
        out.push(merkle_root(&leaves[k..]));
    } else {
        path(m - k, &leaves[k..], out);
        out.push(merkle_root(&leaves[..k]));
    }
}

/// RFC 9162 section 2.1.3.2.
pub fn verify_inclusion(anchor: &Anchor, leaf_index: u64, leaf: &Hash, path: &[Hash]) -> bool {
    if leaf_index >= anchor.size || path.len() > MAX_PATH {
        return false;
    }
    let (mut fnode, mut snode) = (leaf_index, anchor.size - 1);
    let mut r = *leaf;
    for p in path {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node(p, &r);
            while fnode & 1 == 0 && fnode != 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            r = node(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && r == anchor.root
}

/// What the SLH-DSA key of an anchor says. Keys of `alg` with an index below
/// a revoked minimum are refused; authorized keys are accepted outside the
/// tree; `next` is an anchor that this one hands over to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub anchor: Anchor,
    pub seq: u64,
    pub domain: String,
    pub revoke: Vec<(String, u64)>,
    pub authorize: Vec<(String, u64, Hash)>,
    pub next: Option<Anchor>,
}

impl Statement {
    /// The bytes the anchor's SLH-DSA key signs.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.revoke.len() > MAX_ENTRIES || self.authorize.len() > MAX_ENTRIES {
            return Err(Error::InvalidArg);
        }
        if !name_ok(&self.domain)
            || !self.revoke.iter().map(|(a, _)| a).chain(self.authorize.iter().map(|(a, _, _)| a)).all(|a| name_ok(a))
        {
            return Err(Error::InvalidArg);
        }
        let mut out = vec![STMT_VERSION];
        out.extend_from_slice(&self.anchor.root);
        out.extend_from_slice(&self.anchor.size.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        field(&mut out, self.domain.as_bytes())?;
        out.extend_from_slice(&(self.revoke.len() as u16).to_be_bytes());
        for (alg, min_index) in &self.revoke {
            field(&mut out, alg.as_bytes())?;
            out.extend_from_slice(&min_index.to_be_bytes());
        }
        out.extend_from_slice(&(self.authorize.len() as u16).to_be_bytes());
        for (alg, index, pk_hash) in &self.authorize {
            field(&mut out, alg.as_bytes())?;
            out.extend_from_slice(&index.to_be_bytes());
            out.extend_from_slice(pk_hash);
        }
        match self.next {
            None => out.push(0),
            Some(next) => {
                out.push(1);
                out.extend_from_slice(&next.root);
                out.extend_from_slice(&next.size.to_be_bytes());
            }
        }
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut rest = bytes;
        if take(&mut rest, 1)?[0] != STMT_VERSION {
            return Err(Error::InvalidArg);
        }
        let anchor = Anchor { root: hash(&mut rest)?, size: be64(&mut rest)? };
        let seq = be64(&mut rest)?;
        let domain = text(&mut rest)?;
        let mut revoke = Vec::new();
        for _ in 0..count(&mut rest)? {
            revoke.push((text(&mut rest)?, be64(&mut rest)?));
        }
        let mut authorize = Vec::new();
        for _ in 0..count(&mut rest)? {
            authorize.push((text(&mut rest)?, be64(&mut rest)?, hash(&mut rest)?));
        }
        let next = match take(&mut rest, 1)?[0] {
            0 => None,
            1 => Some(Anchor { root: hash(&mut rest)?, size: be64(&mut rest)? }),
            _ => return Err(Error::InvalidArg),
        };
        // An empty tree is no anchor: a client that followed such a hand-over
        // would store a pin it could never read again.
        if next.is_some_and(|a| a.size == 0) {
            return Err(Error::InvalidArg);
        }
        if !rest.is_empty() {
            return Err(Error::InvalidArg);
        }
        Ok(Self { anchor, seq, domain, revoke, authorize, next })
    }
}

fn take<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    if rest.len() < len {
        return Err(Error::InvalidArg);
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Ok(head)
}

fn be64(rest: &mut &[u8]) -> Result<u64, Error> {
    Ok(u64::from_be_bytes(take(rest, 8)?.try_into().unwrap()))
}

fn hash(rest: &mut &[u8]) -> Result<Hash, Error> {
    Ok(take(rest, 32)?.try_into().unwrap())
}

fn count(rest: &mut &[u8]) -> Result<usize, Error> {
    let n = u16::from_be_bytes(take(rest, 2)?.try_into().unwrap()) as usize;
    if n > MAX_ENTRIES {
        return Err(Error::InvalidArg);
    }
    Ok(n)
}

fn text(rest: &mut &[u8]) -> Result<String, Error> {
    let len = u16::from_be_bytes(take(rest, 2)?.try_into().unwrap()) as usize;
    let s = std::str::from_utf8(take(rest, len)?).map_err(|_| Error::InvalidArg)?;
    if !name_ok(s) {
        return Err(Error::InvalidArg);
    }
    Ok(s.to_string())
}

/// Algorithm names and contexts in statements: 1 to 255 printable ASCII
/// characters without the separators of the record and pin text formats, so
/// that every name a client accepts round-trips through its stored pin.
pub fn name_ok(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name.bytes().all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b';' | b'"' | b'\\' | b'='))
}

/// A statement file: the signed bytes, the SLH-DSA key with its leaf index
/// and inclusion proof, and the signature.
pub fn statement_file(signed: &[u8], slh_pk: &[u8; SLH_PK_LEN], leaf: u64, path: &[Hash], sig: &[u8]) -> Vec<u8> {
    let mut out = (signed.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(signed);
    out.extend_from_slice(slh_pk);
    out.extend_from_slice(&leaf.to_be_bytes());
    out.push(path.len() as u8);
    for hash in path {
        out.extend_from_slice(hash);
    }
    out.extend_from_slice(sig);
    out
}

/// Splits a statement bundle, one or more statement files back to back, into
/// its statements. Owners publish the statements since the anchor a client
/// may have pinned, oldest first, so that a client that missed a hand-over
/// can follow it.
pub fn split_statements(bundle: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut out = Vec::new();
    let mut rest = bundle;
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest.get(..4).ok_or(Error::InvalidArg)?.try_into().unwrap()) as usize;
        let depth_at = 4usize.checked_add(len).and_then(|n| n.checked_add(SLH_PK_LEN + 8)).ok_or(Error::InvalidArg)?;
        let depth = *rest.get(depth_at).ok_or(Error::InvalidArg)? as usize;
        if depth > MAX_PATH {
            return Err(Error::InvalidArg);
        }
        let end = depth_at + 1 + 32 * depth + SLH_SIG_LEN;
        if rest.len() < end || out.len() >= MAX_ENTRIES {
            return Err(Error::InvalidArg);
        }
        out.push(&rest[..end]);
        rest = &rest[end..];
    }
    Ok(out)
}

/// Opens, in order, the statements of a bundle that continue from `pin`:
/// those of the anchor pinned at that point and not older than it. Others
/// are skipped, which is no more than withholding them. Returns the pin the
/// last statement was opened under, with that statement, for `verify_key`;
/// `Pin::accept` then gives the pin to store.
pub fn walk_statements(pin: &Pin, bundle: &[u8]) -> Result<(Pin, Option<VerifiedStatement>), Error> {
    let mut base = pin.clone();
    let mut last: Option<VerifiedStatement> = None;
    for bytes in split_statements(bundle)? {
        let under = match &last {
            Some(s) => base.accept(s)?,
            None => base.clone(),
        };
        // Once a statement is applied, later ones must be newer: copies of
        // it are passed over without checking their signatures again.
        let header = peek_statement(bytes)?;
        let stale = if last.is_some() { header.seq <= under.seq } else { header.seq < under.seq };
        if header.anchor != under.anchor || stale {
            continue;
        }
        let opened = open_statement(&under, bytes)?;
        base = under;
        last = Some(opened);
    }
    Ok((base, last))
}

/// The outcome of `check_key`.
#[derive(Debug)]
pub struct Checked<V> {
    /// What the check of the key returned.
    pub verdict: V,
    /// The pin to store from now on, if any.
    pub store: Option<Pin>,
}

/// Applies the statements of `bundle` that continue from `pin`, then checks
/// a key with `check`, which gets the pin and statement to give `verify_key`.
/// `first` is set when `pin` is being taken now rather than held already.
///
/// For a held pin, the statements' sequence number and revocations are to be
/// stored whatever `check` returns: a revocation that arrives together with
/// the revoked key must be kept, or a later connection that withholds the
/// statement would have that key accepted. A first pin is stored only with
/// an accepted key, as nothing else vouches for the anchor. An error means a
/// malformed bundle or a refused statement, and then nothing is stored.
pub fn check_key<T, E>(
    pin: &Pin,
    first: bool,
    bundle: Option<&[u8]>,
    check: impl FnOnce(&Pin, Option<&VerifiedStatement>) -> Result<T, E>,
) -> Result<Checked<Result<T, E>>, Error> {
    let (under, statement) = match bundle {
        Some(bundle) => walk_statements(pin, bundle)?,
        None => (pin.clone(), None),
    };
    let walked = match &statement {
        Some(s) => under.accept(s)?,
        None => under.clone(),
    };
    let verdict = check(&under, statement.as_ref());
    let store = (!first || verdict.is_ok()).then_some(walked);
    Ok(Checked { verdict, store })
}

/// What a client keeps about an anchor: the anchor it trusts now, the
/// highest statement sequence number it has accepted, and the lowest index
/// still valid per algorithm. Revocations only grow: a later statement cannot
/// lift them, and they carry over to the anchor a statement hands over to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub anchor: Anchor,
    pub seq: u64,
    /// SHA-256 of the signed content of the statement accepted at `seq`:
    /// another statement with the same sequence number is refused.
    pub last: Option<Hash>,
    pub revoked: BTreeMap<String, u64>,
}

impl Pin {
    /// The first pin of an anchor, taken while DNSSEC can still be trusted.
    pub fn new(anchor: Anchor) -> Result<Self, Error> {
        if anchor.size == 0 {
            return Err(Error::InvalidArg);
        }
        Ok(Self { anchor, seq: 0, last: None, revoked: BTreeMap::new() })
    }

    /// The pin after `statement`, which must have been opened with this pin:
    /// its sequence number and revocations, and the anchor it hands over to.
    pub fn accept(&self, statement: &VerifiedStatement) -> Result<Pin, Error> {
        if statement.opened != (self.anchor, self.seq) {
            return Err(Error::InvalidArg);
        }
        let s = statement.statement();
        let mut revoked = self.revoked.clone();
        for (alg, min_index) in &s.revoke {
            let floor = revoked.entry(alg.clone()).or_insert(0);
            *floor = (*floor).max(*min_index);
        }
        Ok(Pin { anchor: s.next.unwrap_or(self.anchor), seq: s.seq, last: Some(statement.digest), revoked })
    }

    fn floor(&self, alg: &str) -> u64 {
        self.revoked.get(alg).copied().unwrap_or(0)
    }

    /// The pin as text, as clients store it: the anchor, the last sequence
    /// number, and the lowest valid index per revoked algorithm.
    pub fn to_text(&self) -> String {
        let mut out = format!(
            "ace-anchor-pin1\nroot={}\nsize={}\nseq={}\n",
            hex(&self.anchor.root),
            self.anchor.size,
            self.seq
        );
        if let Some(last) = &self.last {
            out.push_str(&format!("last={}\n", hex(last)));
        }
        for (alg, min_index) in &self.revoked {
            out.push_str(&format!("revoke={alg}:{min_index}\n"));
        }
        out.push_str("end\n");
        out
    }

    /// Text cut short, as a partial write leaves it, lacks the final "end"
    /// line and is refused, so that it never loses a revocation.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let text = text.strip_suffix("end\n").ok_or(Error::InvalidArg)?;
        let mut lines = text.lines();
        if lines.next() != Some("ace-anchor-pin1") {
            return Err(Error::InvalidArg);
        }
        let mut field = |key: &str| lines.next().and_then(|l| l.strip_prefix(key)).ok_or(Error::InvalidArg);
        let root: Hash = unhex(field("root=")?).and_then(|r| r.try_into().ok()).ok_or(Error::InvalidArg)?;
        let size = digits(field("size=")?)?;
        let seq = digits(field("seq=")?)?;
        let mut pin = Pin::new(Anchor { root, size })?;
        pin.seq = seq;
        let mut rest = text.lines().skip(4).peekable();
        if let Some(last) = rest.peek().and_then(|l| l.strip_prefix("last=")) {
            pin.last = Some(unhex(last).and_then(|h| h.try_into().ok()).ok_or(Error::InvalidArg)?);
            rest.next();
        }
        for line in rest {
            let (alg, min_index) =
                line.strip_prefix("revoke=").and_then(|r| r.rsplit_once(':')).ok_or(Error::InvalidArg)?;
            if !name_ok(alg) || pin.revoked.insert(alg.to_string(), digits(min_index)?).is_some() {
                return Err(Error::InvalidArg);
            }
        }
        Ok(pin)
    }
}

/// A statement whose signature, key and anchor have been checked. Only
/// `open_statement` makes one, so `verify_key` never trusts an unchecked one.
/// It also records the pin it was opened under, so that it is only used with
/// that pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStatement {
    statement: Statement,
    opened: (Anchor, u64),
    digest: Hash,
}

impl VerifiedStatement {
    pub fn statement(&self) -> &Statement {
        &self.statement
    }
}

/// A statement's content, read without checking anything. Only for choosing
/// the pin to check it with: `open_statement` does the checking.
pub fn peek_statement(bytes: &[u8]) -> Result<Statement, Error> {
    let mut rest = bytes;
    let len = u32::from_be_bytes(take(&mut rest, 4)?.try_into().unwrap()) as usize;
    Statement::decode(take(&mut rest, len)?)
}

/// The anchor a statement names, unchecked; see `peek_statement`.
pub fn statement_anchor(bytes: &[u8]) -> Result<Anchor, Error> {
    Ok(peek_statement(bytes)?.anchor)
}

/// Checks a statement against the client's pin: signed by the pinned
/// anchor's key, not older than the last one accepted (and, at the same
/// sequence number, the very statement accepted), and repeating every
/// revocation the client has seen. A statement that drops one is refused,
/// so an owner's mistake shows up instead of reviving a revoked key.
pub fn open_statement(pin: &Pin, bytes: &[u8]) -> Result<VerifiedStatement, Error> {
    let pinned = &pin.anchor;
    let mut rest = bytes;
    let len = u32::from_be_bytes(take(&mut rest, 4)?.try_into().unwrap()) as usize;
    let message = take(&mut rest, len)?;
    let pk: [u8; SLH_PK_LEN] = take(&mut rest, SLH_PK_LEN)?.try_into().unwrap();
    let leaf = be64(&mut rest)?;
    let depth = take(&mut rest, 1)?[0] as usize;
    if depth > MAX_PATH {
        return Err(Error::InvalidArg);
    }
    let mut path = Vec::with_capacity(depth);
    for _ in 0..depth {
        path.push(hash(&mut rest)?);
    }
    let sig: [u8; SLH_SIG_LEN] = rest.try_into().map_err(|_| Error::InvalidArg)?;
    let statement = Statement::decode(message)?;
    if statement.anchor != *pinned || leaf.checked_add(1) != Some(pinned.size) {
        return Err(Error::Denied);
    }
    if !verify_inclusion(pinned, leaf, &leaf_hash(SLH_ALG, &statement.domain, 0, &pk)?, &path) {
        return Err(Error::AuthFailed);
    }
    let key = slh::PublicKey::try_from_bytes(pk).map_err(|_| Error::InvalidArg)?;
    if !key.verify(message, &sig, STMT_CTX) {
        return Err(Error::AuthFailed);
    }
    // Over the signed content, not the file: signing is randomized, so the
    // same statement signed again is still the same statement.
    let digest: Hash = Sha256::digest(message).into();
    if statement.seq < pin.seq || (statement.seq == pin.seq && pin.last.is_some_and(|last| last != digest)) {
        return Err(Error::Denied);
    }
    let floor = |alg: &str| statement.revoke.iter().filter(|(a, _)| a == alg).map(|(_, m)| *m).max();
    if pin.revoked.iter().any(|(alg, min_index)| floor(alg).unwrap_or(0) < *min_index) {
        return Err(Error::Denied);
    }
    Ok(VerifiedStatement { statement, opened: (pin.anchor, pin.seq), digest })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    InTree,
    Authorized { seq: u64 },
}

/// Whether the pin vouches for `pk` as the key `alg`, `domain`, `index`:
/// through an inclusion proof in the pinned tree, or in the tree a statement
/// hands over to, or through a statement's authorization; and not revoked by
/// the pin or the statement. `statement` must have been opened with `pin`.
/// The anchor's own SLH-DSA key signs statements and is never an identity key.
pub fn verify_key(
    pin: &Pin,
    alg: &str,
    domain: &str,
    index: u64,
    pk: &[u8],
    proof: Option<(u64, &[Hash])>,
    statement: Option<&VerifiedStatement>,
) -> Result<Accepted, Error> {
    if alg == SLH_ALG {
        return Err(Error::AuthFailed);
    }
    if statement.is_some_and(|s| s.opened != (pin.anchor, pin.seq)) {
        return Err(Error::InvalidArg);
    }
    let statement = statement.map(VerifiedStatement::statement);
    if let Some(s) = statement {
        if s.anchor != pin.anchor || s.domain != domain {
            return Err(Error::InvalidArg);
        }
        if s.revoke.iter().any(|(a, min_index)| a == alg && index < *min_index) {
            return Err(Error::Denied);
        }
    }
    if index < pin.floor(alg) {
        return Err(Error::Denied);
    }
    if let Some((leaf, path)) = proof {
        let leaf_hash = leaf_hash(alg, domain, index, pk)?;
        let next = statement.and_then(|s| s.next);
        if std::iter::once(&pin.anchor).chain(next.as_ref()).any(|a| verify_inclusion(a, leaf, &leaf_hash, path)) {
            return Ok(Accepted::InTree);
        }
    }
    if let Some(s) = statement {
        let pk_hash: Hash = Sha256::digest(pk).into();
        if s.authorize.iter().any(|(a, i, h)| a == alg && *i == index && *h == pk_hash) {
            return Ok(Accepted::Authorized { seq: s.seq });
        }
    }
    Err(Error::AuthFailed)
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hex digits only: `from_str_radix` alone would also take a sign, as in "+f".
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

/// Decimal without sign or leading zeros.
fn digits(text: &str) -> Result<u64, Error> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) || (text.len() > 1 && text.starts_with('0')) {
        return Err(Error::InvalidArg);
    }
    text.parse().map_err(|_| Error::InvalidArg)
}

/// The content of a TXT record: the record as dig or a zone file shows it,
/// with its quoted strings joined, or the bare content.
pub fn txt_content(text: &str) -> String {
    if !text.contains('"') {
        return text.trim().to_string();
    }
    text.split('"').skip(1).step_by(2).collect()
}

/// `k=v` fields separated by "; ", each named in `keys` exactly once.
fn fields<'a>(text: &'a str, keys: &[&str]) -> Option<BTreeMap<&'a str, &'a str>> {
    let mut out = BTreeMap::new();
    for item in text.split("; ") {
        let (k, v) = item.split_once('=')?;
        if !keys.contains(&k) || v.is_empty() || out.insert(k, v).is_some() {
            return None;
        }
    }
    (out.len() == keys.len()).then_some(out)
}

/// The content of an anchor TXT record.
pub fn anchor_record(anchor: &Anchor) -> String {
    format!("v=ace-anchor1; h=sha256; size={}; root={}", anchor.size, hex(&anchor.root))
}

pub fn parse_anchor_record(text: &str) -> Result<Anchor, Error> {
    let content = txt_content(text);
    let f = fields(&content, &["v", "h", "size", "root"]).ok_or(Error::InvalidArg)?;
    if f["v"] != "ace-anchor1" || f["h"] != "sha256" {
        return Err(Error::InvalidArg);
    }
    let root: Hash = unhex(f["root"]).and_then(|r| r.try_into().ok()).ok_or(Error::InvalidArg)?;
    let size = digits(f["size"])?;
    if size == 0 {
        return Err(Error::InvalidArg);
    }
    Ok(Anchor { root, size })
}

/// What a proof record names: a key and its path to the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub alg: String,
    pub domain: String,
    pub index: u64,
    pub leaf: u64,
    pub path: Vec<Hash>,
}

/// The content of a proof TXT record.
pub fn proof_record(proof: &Proof) -> String {
    format!(
        "v=ace-proof1; alg={}; domain={}; index={}; leaf={}; path={}",
        proof.alg,
        proof.domain,
        proof.index,
        proof.leaf,
        proof.path.iter().map(|h| hex(h)).collect::<String>()
    )
}

pub fn parse_proof_record(text: &str) -> Result<Proof, Error> {
    let content = txt_content(text);
    let f = fields(&content, &["v", "alg", "domain", "index", "leaf", "path"]).ok_or(Error::InvalidArg)?;
    if f["v"] != "ace-proof1" {
        return Err(Error::InvalidArg);
    }
    let path = unhex(f["path"]).ok_or(Error::InvalidArg)?;
    if path.len() % 32 != 0 || path.len() / 32 > MAX_PATH {
        return Err(Error::InvalidArg);
    }
    Ok(Proof {
        alg: f["alg"].to_string(),
        domain: f["domain"].to_string(),
        index: digits(f["index"])?,
        leaf: digits(f["leaf"])?,
        path: path.chunks(32).map(|c| c.try_into().unwrap()).collect(),
    })
}

/// The DNS label that commits to `anchor`: "ka-" and the base32 (RFC 4648,
/// lower case, no padding) of a SHA-256 over the root and size, 55 bytes in
/// all. A certificate that names `<label>.<server name>` binds the anchor to
/// that server under the CA's domain validation and in Certificate
/// Transparency, which a client can use for its first pin.
pub fn anchor_label(anchor: &Anchor) -> String {
    let digest: Hash = Sha256::new()
        .chain_update(LABEL_TAG)
        .chain_update(anchor.root)
        .chain_update(anchor.size.to_be_bytes())
        .finalize()
        .into();
    format!("ka-{}", base32(&digest))
}

/// Whether a certificate's DNS names cover `server_name` and also contain,
/// exactly, the anchor's label under it. A wildcard may cover the server
/// name, the way TLS matches names (RFC 9525), but never stands for the label.
pub fn bound_by_names(anchor: &Anchor, server_name: &str, names: &[&str]) -> bool {
    let server = server_name.strip_suffix('.').unwrap_or(server_name).to_ascii_lowercase();
    if server.is_empty() {
        return false;
    }
    let names: Vec<String> =
        names.iter().map(|n| n.strip_suffix('.').unwrap_or(n).to_ascii_lowercase()).collect();
    let parent = server.split_once('.').map(|(_, p)| p);
    let covers = names.iter().any(|n| {
        *n == server || (n.strip_prefix("*.").is_some_and(|p| Some(p) == parent && p.contains('.')))
    });
    let label = format!("{}.{}", anchor_label(anchor), server);
    covers && names.contains(&label)
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for &byte in bytes {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[(buffer >> bits) as usize & 31] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[(buffer << (5 - bits)) as usize & 31] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n).map(|i| leaf_hash("X", "d", i as u64, b"pk").unwrap()).collect()
    }

    #[test]
    fn every_leaf_proves_in_trees_of_every_size_and_nothing_else_does() {
        for n in 1..=70usize {
            let leaves = leaves(n);
            let anchor = Anchor { root: merkle_root(&leaves), size: n as u64 };
            for m in 0..n {
                let mut p = Vec::new();
                path(m, &leaves, &mut p);
                assert!(verify_inclusion(&anchor, m as u64, &leaves[m], &p), "n={n} m={m}");
                let other = (m + 1) % n;
                if other != m {
                    assert!(!verify_inclusion(&anchor, other as u64, &leaves[m], &p), "index n={n} m={m}");
                    assert!(!verify_inclusion(&anchor, m as u64, &leaves[other], &p), "leaf n={n} m={m}");
                }
                if let Some(first) = p.first() {
                    let mut bad = p.clone();
                    bad[0] = node(first, first);
                    assert!(!verify_inclusion(&anchor, m as u64, &leaves[m], &bad), "path n={n} m={m}");
                    assert!(!verify_inclusion(&anchor, m as u64, &leaves[m], &p[1..]), "short n={n} m={m}");
                }
                let mut long = p.clone();
                long.push(leaves[0]);
                assert!(!verify_inclusion(&anchor, m as u64, &leaves[m], &long), "long n={n} m={m}");
            }
        }
    }

    #[test]
    fn an_inner_node_is_not_a_leaf_of_the_pinned_tree() {
        let leaves = leaves(4);
        let anchor = Anchor { root: merkle_root(&leaves), size: 4 };
        let (left, right) = (merkle_root(&leaves[..2]), merkle_root(&leaves[2..]));
        assert!(!verify_inclusion(&anchor, 0, &left, &[right]));
        assert!(!verify_inclusion(&anchor, 1, &right, &[left]));
    }

    #[test]
    fn records_parse_from_zone_lines_and_bare_content() {
        let anchor = Anchor { root: [0xab; 32], size: 321 };
        let line = format!("_ace-anchor.example.com. IN TXT \"{}\"", anchor_record(&anchor));
        assert_eq!(parse_anchor_record(&line).unwrap(), anchor);
        assert_eq!(parse_anchor_record(&anchor_record(&anchor)).unwrap(), anchor);
        for bad in [
            "v=ace-anchor1; h=sha256; size=321",
            "v=ace-anchor2; h=sha256; size=321; root=00",
            "v=ace-anchor1; h=sha1; size=1; root=abab",
            "v=ace-anchor1; h=sha256; size=+1; root=abababababababababababababababababababababababababababababababab",
            "v=ace-anchor1; h=sha256; size=0; root=abababababababababababababababababababababababababababababababab",
            "v=ace-anchor1; h=sha256; size=1; size=2; root=abababababababababababababababababababababababababababababababab",
        ] {
            assert!(parse_anchor_record(bad).is_err(), "{bad}");
        }
        let proof = Proof { alg: "ML-DSA-65".into(), domain: "tls-server".into(), index: 2, leaf: 66, path: vec![[0xcd; 32]; 9] };
        let text = proof_record(&proof);
        let split: Vec<String> = text.as_bytes().chunks(255).map(|c| format!("\"{}\"", String::from_utf8_lossy(c))).collect();
        assert_eq!(parse_proof_record(&split.join(" ")).unwrap(), proof);
        assert!(parse_proof_record(&text.replace("path=cd", "path=c")).is_err());
    }

    #[test]
    fn hex_is_digits_only_and_pins_round_trip() {
        assert_eq!(unhex("0aFf"), Some(vec![0x0a, 0xff]));
        for bad in ["+f", "-1", " f", "0g", "f"] {
            assert_eq!(unhex(bad), None, "{bad}");
        }
        let mut pin = Pin::new(Anchor { root: [0x11; 32], size: 41 }).unwrap();
        pin.seq = 7;
        pin.revoked.insert("ML-DSA-65".into(), 3);
        pin.revoked.insert("FN-DSA-512".into(), 1);
        assert_eq!(Pin::from_text(&pin.to_text()).unwrap(), pin);
        pin.last = Some([0x22; 32]);
        let text = pin.to_text();
        assert_eq!(Pin::from_text(&text).unwrap(), pin);
        // A partial write never parses, so it cannot drop a revocation.
        for cut in 0..text.len() {
            assert!(Pin::from_text(&text[..cut]).is_err(), "cut at {cut}");
        }
        for name in ["", "a b", "a\nb", "a;b", "a=b", "a\"b", "a\\b", "\u{e9}"] {
            assert!(!name_ok(name), "{name:?}");
        }
        assert!(name_ok("ML-DSA-65") && name_ok("example.com:443/x"));
        for bad in [
            "ace-anchor-pin1\nroot=11\nsize=1\nseq=0\nend\n",
            "ace-anchor-pin2\nroot=1111111111111111111111111111111111111111111111111111111111111111\nsize=1\nseq=0\nend\n",
            "ace-anchor-pin1\nroot=1111111111111111111111111111111111111111111111111111111111111111\nsize=0\nseq=0\nend\n",
            "ace-anchor-pin1\nroot=1111111111111111111111111111111111111111111111111111111111111111\nsize=1\nseq=0\nrevoke=A:1\nrevoke=A:2\nend\n",
            "ace-anchor-pin1\nroot=1111111111111111111111111111111111111111111111111111111111111111\nsize=01\nseq=0\nend\n",
            "ace-anchor-pin1\nroot=1111111111111111111111111111111111111111111111111111111111111111\nsize=1\nseq=0\nrevoke=A B:1\nend\n",
            "ace-anchor-pin1\nroot=1111111111111111111111111111111111111111111111111111111111111111\nsize=1\nseq=0\nlast=22\nend\n",
        ] {
            assert!(Pin::from_text(bad).is_err(), "{bad}");
        }
        assert_eq!(Pin::new(Anchor { root: [0; 32], size: 0 }).err(), Some(Error::InvalidArg));
    }

    #[test]
    fn a_certificate_name_binds_only_its_anchor_and_server() {
        let anchor = Anchor { root: [0x42; 32], size: 321 };
        let label = anchor_label(&anchor);
        assert_eq!(label.len(), 55);
        assert!(label.starts_with("ka-") && label[3..].bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)));
        let name = format!("{label}.example.com");
        assert!(bound_by_names(&anchor, "example.com", &["example.com", &name]));
        assert!(bound_by_names(&anchor, "EXAMPLE.com.", &["example.COM", &name.to_uppercase()]));
        // The label alone does not make the certificate one for the server.
        assert!(!bound_by_names(&anchor, "example.com", &[&name]));
        let www = format!("{label}.www.example.com");
        assert!(bound_by_names(&anchor, "www.example.com", &["*.example.com", &www]));
        assert!(!bound_by_names(&anchor, "example.com", &["*.com", &name]));
        assert!(!bound_by_names(&anchor, "a.www.example.com", &["*.example.com", &format!("{label}.a.www.example.com")]));
        assert!(!bound_by_names(&anchor, "example.com", &["example.com", "*.example.com"]));
        assert!(!bound_by_names(&anchor, "example.org", &[&name]));
        assert!(!bound_by_names(&Anchor { size: 322, ..anchor }, "example.com", &[&name]));
        assert!(!bound_by_names(&Anchor { root: [0x43; 32], ..anchor }, "example.com", &[&name]));
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
    }
}
