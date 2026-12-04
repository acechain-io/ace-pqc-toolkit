// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! Default-deny policy. Each line allows one caller to use one key:
//!
//! `uid=33 ops=public,sign alg=ML-DSA-65 domain=tls-server index=0`
//!
//! A line names `uid`, `gid`, or both; when both are present both must match.
//! `gid` is the caller's primary group. There are no wildcards.
//!
//! Over vsock a line names the caller's key instead, as `key=` followed by
//! the 64 hex digits `ace agent-key` prints:
//!
//! `key=3f…a9 ops=public,sign alg=ML-DSA-65 domain=tls-server index=0`

use ace_core::agent::{Op, Request};
use ace_core::Alg;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
}

struct Rule {
    key: Option<[u8; 32]>,
    uid: Option<u32>,
    gid: Option<u32>,
    ops: Vec<Op>,
    alg: Alg,
    domain: String,
    index: u64,
}

impl Rule {
    fn names(&self, peer: Peer) -> bool {
        self.key.is_none()
            && self.uid.map_or(true, |uid| uid == peer.uid)
            && self.gid.map_or(true, |gid| gid == peer.gid)
    }

    fn covers(&self, request: &Request) -> bool {
        self.ops.contains(&request.op.permission())
            && self.alg == request.alg
            && self.domain == request.domain
            && self.index == request.index
    }
}

pub struct Policy {
    rules: Vec<Rule>,
    serial: Option<u64>,
}

impl Policy {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut rules = Vec::new();
        let mut serial = None;
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // `serial=N`: the policy's version, which only grows.
            if let Some(value) = line.strip_prefix("serial=") {
                let number = value
                    .parse::<u64>()
                    .ok()
                    .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
                    .ok_or(format!("line {}: serial {value} is not a number", i + 1))?;
                if serial.replace(number).is_some() {
                    return Err(format!("line {}: serial is repeated", i + 1));
                }
                continue;
            }
            rules.push(parse_rule(line).map_err(|err| format!("line {}: {err}", i + 1))?);
        }
        if rules.is_empty() {
            return Err("no rules".into());
        }
        Ok(Self { rules, serial })
    }

    pub fn serial(&self) -> Option<u64> {
        self.serial
    }

    /// Whether any rule names this peer. Checked before reading from it.
    pub fn knows(&self, peer: Peer) -> bool {
        self.rules.iter().any(|rule| rule.names(peer))
    }

    pub fn allows(&self, peer: Peer, request: &Request) -> bool {
        self.rules.iter().any(|rule| rule.names(peer) && rule.covers(request))
    }

    pub fn allows_key(&self, key: &[u8; 32], request: &Request) -> bool {
        self.rules.iter().any(|rule| rule.key.as_ref() == Some(key) && rule.covers(request))
    }

    /// Whether the rules name keys, which only a vsock listener can check,
    /// rather than uids and gids, which only a Unix socket can.
    pub fn names_keys(&self) -> Result<bool, String> {
        let keys = self.rules.iter().filter(|rule| rule.key.is_some()).count();
        match keys {
            0 => Ok(false),
            n if n == self.rules.len() => Ok(true),
            _ => Err("key= rules and uid=/gid= rules cannot be mixed".into()),
        }
    }
}

fn parse_rule(line: &str) -> Result<Rule, String> {
    const KEYS: [&str; 7] = ["key", "uid", "gid", "ops", "alg", "domain", "index"];
    let mut values: [Option<&str>; 7] = [None; 7];
    for item in line.split_whitespace() {
        let (key, value) = item.split_once('=').ok_or(format!("expected key=value, got {item}"))?;
        let slot = KEYS.iter().position(|k| *k == key).ok_or(format!("unknown key {key}"))?;
        if value.is_empty() || values[slot].replace(value).is_some() {
            return Err(format!("{key} is empty or repeated"));
        }
    }
    let [key, uid, gid, ops, alg, domain, index] = values;
    if key.is_some() == (uid.is_some() || gid.is_some()) {
        return Err("a rule names either key, or uid and/or gid".into());
    }
    let key = key
        .map(|hex| {
            let bytes = hex.as_bytes();
            let valid = bytes.len() == 64 && bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if !valid {
                return Err(format!("key {hex} is not 64 lowercase hex digits"));
            }
            let mut out = [0u8; 32];
            for (i, pair) in bytes.chunks(2).enumerate() {
                out[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
            }
            Ok(out)
        })
        .transpose()?;
    let number = |value: Option<&str>| {
        value
            .map(|v| v.parse::<u32>().map_err(|_| format!("{v} is not a numeric id")))
            .transpose()
    };
    let alg = alg.ok_or("alg is required")?;
    let index = index.ok_or("index is required")?;
    Ok(Rule {
        key,
        uid: number(uid)?,
        gid: number(gid)?,
        ops: ops
            .ok_or("ops is required")?
            .split(',')
            .map(|op| Op::parse(op).map_err(|_| format!("unknown op {op}")))
            .collect::<Result<_, _>>()?,
        alg: Alg::parse(alg).map_err(|_| format!("unknown alg {alg}"))?,
        domain: domain.ok_or("domain is required")?.to_string(),
        index: index.parse().map_err(|_| format!("index {index} is not an integer"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = "uid=33 ops=public,sign alg=ML-DSA-65 domain=tls-server index=0";

    fn request() -> Request<'static> {
        Request {
            op: Op::Sign,
            alg: Alg::MlDsa65,
            domain: "tls-server",
            index: 0,
            ctx: b"",
            data: b"",
        }
    }

    #[test]
    fn every_field_must_match() {
        let policy = Policy::parse(&format!("# web\n\n{RULE}\n")).unwrap();
        let web = Peer { uid: 33, gid: 33 };
        assert!(policy.allows(web, &request()));
        assert!(policy.allows(web, &Request { op: Op::PublicKey, ..request() }));
        assert!(policy.allows(web, &Request { op: Op::SignDigest, ..request() }), "sign covers digests");
        let public_only = Policy::parse("uid=33 ops=public alg=ML-DSA-65 domain=tls-server index=0").unwrap();
        assert!(!public_only.allows(web, &Request { op: Op::SignDigest, ..request() }));
        for denied in [
            Request { op: Op::Decapsulate, ..request() },
            Request { alg: Alg::Ed25519, ..request() },
            Request { domain: "agent", ..request() },
            Request { domain: "tls-server2", ..request() },
            Request { index: 1, ..request() },
        ] {
            assert!(!policy.allows(web, &denied), "{denied:?}");
        }
        for uid in [0, 34] {
            let other = Peer { uid, gid: 33 };
            assert!(!policy.knows(other));
            assert!(!policy.allows(other, &request()));
        }
    }

    #[test]
    fn rules_do_not_combine() {
        let policy = Policy::parse(
            "uid=1 ops=sign alg=Ed25519 domain=a index=0\nuid=1 ops=public alg=ML-DSA-65 domain=tls-server index=0",
        )
        .unwrap();
        assert!(!policy.allows(Peer { uid: 1, gid: 1 }, &request()));
    }

    #[test]
    fn uid_and_gid_on_one_line_must_both_match() {
        let policy = Policy::parse(&format!("gid=7 {RULE}")).unwrap();
        assert!(policy.knows(Peer { uid: 33, gid: 7 }));
        assert!(!policy.knows(Peer { uid: 33, gid: 8 }));
        assert!(!policy.knows(Peer { uid: 34, gid: 7 }));
    }

    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn key_rules_match_only_their_key() {
        let policy = Policy::parse(&format!("key={KEY} ops=sign alg=ML-DSA-65 domain=tls-server index=0")).unwrap();
        assert_eq!(policy.names_keys(), Ok(true));
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&KEY[2 * i..2 * i + 2], 16).unwrap();
        }
        assert!(policy.allows_key(&key, &request()));
        assert!(!policy.allows_key(&key, &Request { index: 1, ..request() }));
        key[31] ^= 1;
        assert!(!policy.allows_key(&key, &request()));
        // A key rule never matches a Unix caller.
        assert!(!policy.knows(Peer { uid: 0, gid: 0 }));
        assert_eq!(Policy::parse(RULE).unwrap().names_keys(), Ok(false));
        assert!(Policy::parse(&format!("{RULE}\nkey={KEY} ops=sign alg=ML-DSA-65 domain=tls-server index=0"))
            .unwrap()
            .names_keys()
            .is_err());
    }

    #[test]
    fn serial_is_read_once_and_only_as_digits() {
        assert_eq!(Policy::parse(RULE).unwrap().serial(), None);
        assert_eq!(Policy::parse(&format!("serial=7\n{RULE}")).unwrap().serial(), Some(7));
        for bad in ["serial=", "serial=x", "serial=+1", "serial=-1", "serial=1\nserial=2", "serial=99999999999999999999"] {
            assert!(Policy::parse(&format!("{bad}\n{RULE}")).is_err(), "{bad}");
        }
        assert!(Policy::parse("serial=1").is_err(), "a serial alone is not a policy");
    }

    #[test]
    fn bad_policies_are_rejected() {
        for text in [
            "",
            "# only a comment",
            "ops=sign alg=Ed25519 domain=a index=0",
            "uid=1 alg=Ed25519 domain=a index=0",
            "uid=1 ops=sign domain=a index=0",
            "uid=1 ops=sign alg=Ed25519 index=0",
            "uid=1 ops=sign alg=Ed25519 domain=a",
            "uid=* ops=sign alg=Ed25519 domain=a index=0",
            "uid=www ops=sign alg=Ed25519 domain=a index=0",
            "uid=1 uid=2 ops=sign alg=Ed25519 domain=a index=0",
            "uid=1 ops=export alg=Ed25519 domain=a index=0",
            "uid=1 ops=sign, alg=Ed25519 domain=a index=0",
            "uid=1 ops=sign alg=* domain=a index=0",
            "uid=1 ops=sign alg=Ed25519 domain= index=0",
            "uid=1 ops=sign alg=Ed25519 domain=a index=-1",
            "uid=1 ops=sign alg=Ed25519 domain=a index=0 extra",
            "uid=1 ops=sign alg=Ed25519 domain=a index=0 pid=1",
            "key= ops=sign alg=Ed25519 domain=a index=0",
            "key=00 ops=sign alg=Ed25519 domain=a index=0",
            "key=00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF ops=sign alg=Ed25519 domain=a index=0",
            "key=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff uid=1 ops=sign alg=Ed25519 domain=a index=0",
            "key=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff gid=1 ops=sign alg=Ed25519 domain=a index=0",
            "key=00112233445566778899aabbccddeeff00112233445566778899aabbccddeef ops=sign alg=Ed25519 domain=a index=0",
        ] {
            assert!(Policy::parse(text).is_err(), "{text}");
        }
    }
}
