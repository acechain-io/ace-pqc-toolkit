// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! A trust anchor for DANE identities that rests on hashing alone, so that it
//! outlives classical DNSSEC. See `docs/DANE_PQ_ANCHOR.md`.
//!
//! Every key is derived from REV, so the keys of a fixed list of algorithms
//! and indices can be committed to today, as the leaves of an RFC 9162 Merkle
//! tree. One more leaf holds an SLH-DSA key, which signs statements that
//! revoke keys, authorize keys outside the tree, or name a new anchor.
//! Building the tree and signing need REV and live here; verification is in
//! the `ace-anchor` crate, re-exported below.

use fips205::slh_dsa_sha2_128s as slh;
use fips205::traits::{SerDes, Signer};

pub use ace_anchor::{
    anchor_label, anchor_record, bound_by_names, check_key, inclusion_path, leaf_hash, merkle_root, name_ok,
    open_statement, parse_anchor_record, parse_proof_record, peek_statement, proof_record,
    split_statements, statement_anchor, statement_file, txt_content, unhex, verify_inclusion,
    verify_key, walk_statements, Accepted, Anchor, Checked, Error as VerifyError, Hash, Pin, Proof,
    Statement, VerifiedStatement, SLH_ALG, STMT_CTX,
};

use crate::alg::Alg;
use crate::error::Error;
use crate::kdf::{derive, domain_code, AlgId};
use crate::ops::public_key;
use crate::session::Session;

/// Leaf order of anchor v1. Changing it changes every root.
pub const ANCHOR_ALGS: [Alg; 5] = [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87, Alg::Ed25519, Alg::P256];
pub const MAX_COUNT: u64 = 1024;

impl From<VerifyError> for Error {
    fn from(err: VerifyError) -> Self {
        match err {
            VerifyError::InvalidArg => Error::InvalidArg,
            VerifyError::Denied => Error::Denied,
            VerifyError::AuthFailed => Error::AuthFailed,
        }
    }
}

/// The statement key of the tree for `domain`: ACE-GF SLH-DSA-SHA2-128s
/// under the key-anchor domain, at the index of the tree's domain code, so
/// that it is neither a key of that domain nor another tree's.
fn slh_keys(session: &Session, domain: &str) -> Result<(slh::PublicKey, slh::PrivateKey), Error> {
    use fips205::traits::KeyGen;
    let code = domain_code(domain).ok_or(Error::InvalidArg)?;
    let seed = derive(session.rev(), AlgId::SlhDsaSha2_128s, "key-anchor", u64::from(code))?;
    let part = |i: usize| -> [u8; 16] { seed[16 * i..16 * (i + 1)].try_into().unwrap() };
    Ok(slh::KG::keygen_from_seed(&part(0), &part(1), &part(2)))
}

/// The tree of one identity and domain, built from REV.
pub struct AnchorTree {
    domain: String,
    count: u64,
    leaves: Vec<Hash>,
}

impl AnchorTree {
    pub fn build(session: &Session, domain: &str, count: u64) -> Result<Self, Error> {
        if count == 0 || count > MAX_COUNT {
            return Err(Error::InvalidArg);
        }
        let mut leaves = Vec::with_capacity(ANCHOR_ALGS.len() * count as usize + 1);
        for alg in ANCHOR_ALGS {
            for index in 0..count {
                let pk = public_key(session, alg, domain, index)?;
                leaves.push(leaf_hash(alg.spec_id(), domain, index, &pk)?);
            }
        }
        let slh_pk = slh_keys(session, domain)?.0.into_bytes();
        leaves.push(leaf_hash(SLH_ALG, domain, 0, &slh_pk)?);
        Ok(Self { domain: domain.to_string(), count, leaves })
    }

    pub fn anchor(&self) -> Anchor {
        Anchor { root: merkle_root(&self.leaves), size: self.leaves.len() as u64 }
    }

    pub fn leaf_index(&self, alg: Alg, index: u64) -> Result<u64, Error> {
        let position = ANCHOR_ALGS.iter().position(|a| *a == alg).ok_or(Error::UnsupportedAlg)?;
        if index >= self.count {
            return Err(Error::InvalidArg);
        }
        Ok(position as u64 * self.count + index)
    }

    pub fn proof(&self, leaf_index: u64) -> Result<Vec<Hash>, Error> {
        let m = usize::try_from(leaf_index).map_err(|_| Error::InvalidArg)?;
        if m >= self.leaves.len() {
            return Err(Error::InvalidArg);
        }
        Ok(inclusion_path(m, &self.leaves))
    }
}

/// Signs `statement` with the anchor's SLH-DSA key. The output carries the
/// key and its path, so a client needs only the pinned anchor to check it.
/// `previous`, the statement this one follows, supplies the names of the
/// algorithms it authorized or revoked, which this one may revoke.
pub fn sign_statement(
    session: &Session,
    tree: &AnchorTree,
    statement: &Statement,
    previous: Option<&Statement>,
) -> Result<Vec<u8>, Error> {
    if statement.anchor != tree.anchor() || statement.domain != tree.domain {
        return Err(Error::InvalidArg);
    }
    // Names match exactly, so a misspelt revocation would revoke nothing.
    let authorizes = |s: &Statement, alg: &str| s.authorize.iter().any(|(a, _, _)| a == alg);
    let known = |alg: &str| {
        ANCHOR_ALGS.iter().any(|a| a.spec_id() == alg)
            || authorizes(statement, alg)
            || previous.is_some_and(|p| authorizes(p, alg) || p.revoke.iter().any(|(a, _)| a == alg))
    };
    if !statement.revoke.iter().all(|(alg, _)| known(alg)) {
        return Err(Error::InvalidArg);
    }
    let message = statement.signed_bytes()?;
    let (pk, sk) = slh_keys(session, &tree.domain)?;
    let sig = sk.try_sign(&message, STMT_CTX, true).map_err(|_| Error::Internal)?;
    let leaf = tree.leaves.len() as u64 - 1;
    Ok(statement_file(&message, &pk.into_bytes(), leaf, &tree.proof(leaf)?, &sig))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use VerifyError as E;

    fn session() -> Session {
        Session::from_rev(&[0x44; 32]).unwrap()
    }

    #[test]
    fn derived_keys_prove_against_the_anchor_and_foreign_keys_do_not() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 4).unwrap();
        let anchor = tree.anchor();
        let pin = Pin::new(anchor).unwrap();
        assert_eq!(anchor.size, 21);
        for alg in ANCHOR_ALGS {
            for index in 0..4 {
                let pk = public_key(&session, alg, "tls-server", index).unwrap();
                let leaf = tree.leaf_index(alg, index).unwrap();
                let p = tree.proof(leaf).unwrap();
                let got = verify_key(&pin, alg.spec_id(), "tls-server", index, &pk, Some((leaf, &p)), None);
                assert_eq!(got, Ok(Accepted::InTree), "{} {index}", alg.spec_id());
                // Same path, another identity's key: refused.
                let other = Session::from_rev(&[0x45; 32]).unwrap();
                let foreign = public_key(&other, alg, "tls-server", index).unwrap();
                assert!(verify_key(&pin, alg.spec_id(), "tls-server", index, &foreign, Some((leaf, &p)), None).is_err());
                // Same key claimed as another index or domain: refused.
                assert!(verify_key(&pin, alg.spec_id(), "tls-server", index + 1, &pk, Some((leaf, &p)), None).is_err());
                assert!(verify_key(&pin, alg.spec_id(), "agent", index, &pk, Some((leaf, &p)), None).is_err());
            }
        }
        assert_eq!(tree.leaf_index(Alg::MlDsa65, 4), Err(Error::InvalidArg));
        assert_eq!(tree.leaf_index(Alg::MlKem768, 0), Err(Error::UnsupportedAlg));
        assert!(AnchorTree::build(&session, "tls-server", 0).is_err());
        assert!(AnchorTree::build(&session, "tls-server", MAX_COUNT + 1).is_err());
        // The root depends on the identity and the domain.
        assert_ne!(AnchorTree::build(&session, "tls-client", 4).unwrap().anchor(), anchor);
        assert_ne!(AnchorTree::build(&Session::from_rev(&[0x45; 32]).unwrap(), "tls-server", 4).unwrap().anchor(), anchor);
    }

    fn signed(session: &Session, tree: &AnchorTree, statement: &Statement) -> Vec<u8> {
        sign_statement(session, tree, statement, None).unwrap()
    }

    #[test]
    fn statements_revoke_authorize_and_hand_over() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 2).unwrap();
        let anchor = tree.anchor();
        let pin = Pin::new(anchor).unwrap();
        let future_pk = b"a key of an algorithm that does not exist yet".to_vec();
        let statement = Statement {
            anchor,
            seq: 5,
            domain: "tls-server".into(),
            revoke: vec![("ML-DSA-65".into(), 1)],
            authorize: vec![("FN-DSA-512".into(), 0, Sha256::digest(&future_pk).into())],
            next: None,
        };
        let opened = open_statement(&pin, &signed(&session, &tree, &statement)).unwrap();
        assert_eq!(opened.statement(), &statement);

        let pk = |alg, index| public_key(&session, alg, "tls-server", index).unwrap();
        let proof = |alg, index| {
            let leaf = tree.leaf_index(alg, index).unwrap();
            (leaf, tree.proof(leaf).unwrap())
        };
        let check = |pin: &Pin, alg: Alg, index, statement: Option<&VerifiedStatement>| {
            let (leaf, p) = proof(alg, index);
            verify_key(pin, alg.spec_id(), "tls-server", index, &pk(alg, index), Some((leaf, &p)), statement)
        };
        assert_eq!(check(&pin, Alg::MlDsa65, 0, Some(&opened)), Err(E::Denied), "revoked");
        assert_eq!(check(&pin, Alg::MlDsa65, 1, Some(&opened)), Ok(Accepted::InTree));
        assert_eq!(check(&pin, Alg::Ed25519, 0, Some(&opened)), Ok(Accepted::InTree), "other algorithms stay");
        assert_eq!(
            verify_key(&pin, "FN-DSA-512", "tls-server", 0, &future_pk, None, Some(&opened)),
            Ok(Accepted::Authorized { seq: 5 })
        );
        assert!(verify_key(&pin, "FN-DSA-512", "tls-server", 0, b"another key", None, Some(&opened)).is_err());
        assert!(verify_key(&pin, "FN-DSA-512", "tls-server", 0, &future_pk, None, None).is_err());

        // The revocation stays in the pin, with or without a statement.
        let pin5 = pin.accept(&opened).unwrap();
        assert_eq!((pin5.seq, pin5.revoked.get("ML-DSA-65")), (5, Some(&1)));
        assert_eq!(check(&pin5, Alg::MlDsa65, 0, None), Err(E::Denied));
        assert_eq!(check(&pin5, Alg::MlDsa65, 1, None), Ok(Accepted::InTree));

        // Refusals: an older sequence, another anchor, any changed byte.
        let bytes = signed(&session, &tree, &statement);
        assert_eq!(open_statement(&Pin { seq: 6, ..pin.clone() }, &bytes).err(), Some(E::Denied));
        let other = Pin::new(Anchor { size: anchor.size + 1, ..anchor }).unwrap();
        assert_eq!(open_statement(&other, &bytes).err(), Some(E::Denied));
        for i in [4, 40, bytes.len() - 7856 - 40, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(open_statement(&pin, &bad).is_err(), "byte {i}");
        }
        assert!(open_statement(&pin, &bytes[..bytes.len() - 1]).is_err());
        let stranger = Session::from_rev(&[0x45; 32]).unwrap();
        assert!(open_statement(&pin, &signed(&stranger, &tree, &statement)).is_err());
        assert!(sign_statement(&session, &tree, &Statement { domain: "agent".into(), ..statement }, None).is_err());
    }

    /// A revocation that arrives together with the revoked key is stored
    /// although the key is refused: otherwise a later connection that
    /// withholds the statement would have the revoked key accepted. A first
    /// pin is stored only with an accepted key.
    #[test]
    fn a_revocation_that_comes_with_the_revoked_key_is_kept() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 2).unwrap();
        let pin = Pin::new(tree.anchor()).unwrap();
        let statement = Statement {
            anchor: tree.anchor(),
            seq: 1,
            domain: "tls-server".into(),
            revoke: vec![("ML-DSA-65".into(), 1)],
            authorize: vec![],
            next: None,
        };
        let bundle = signed(&session, &tree, &statement);
        let pk = public_key(&session, Alg::MlDsa65, "tls-server", 0).unwrap();
        let leaf = tree.leaf_index(Alg::MlDsa65, 0).unwrap();
        let path = tree.proof(leaf).unwrap();
        let check = |pin: &Pin, s: Option<&VerifiedStatement>| {
            verify_key(pin, "ML-DSA-65", "tls-server", 0, &pk, Some((leaf, &path)), s)
        };

        let held = check_key(&pin, false, Some(&bundle), check).unwrap();
        assert_eq!(held.verdict, Err(E::Denied));
        let stored = held.store.expect("the revocation was not kept");
        assert_eq!(stored.revoked.get("ML-DSA-65"), Some(&1));
        // Withholding the statement later does not bring the key back.
        assert_eq!(check_key(&stored, false, None, check).unwrap().verdict, Err(E::Denied));

        let first = check_key(&pin, true, Some(&bundle), check).unwrap();
        assert_eq!((first.verdict, first.store), (Err(E::Denied), None));
        // A refused statement (here, a broken signature) stores nothing.
        let mut bad = bundle.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(check_key(&pin, false, Some(&bad), check).is_err());
    }

    /// A hand-over to an empty tree is refused: a client that took it would
    /// store a pin it could never read again.
    #[test]
    fn a_hand_over_to_an_empty_tree_is_refused() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 2).unwrap();
        let pin = Pin::new(tree.anchor()).unwrap();
        let empty = Anchor { root: [7; 32], size: 0 };
        let statement = Statement {
            anchor: tree.anchor(),
            seq: 1,
            domain: "tls-server".into(),
            revoke: vec![],
            authorize: vec![],
            next: Some(empty),
        };
        assert!(open_statement(&pin, &signed(&session, &tree, &statement)).is_err());
    }

    /// A newer statement that leaves out a revocation must not bring the
    /// revoked key back, for a client that saw the revocation.
    #[test]
    fn a_later_statement_cannot_lift_a_revocation() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 2).unwrap();
        let anchor = tree.anchor();
        let base = Statement { anchor, seq: 1, domain: "tls-server".into(), revoke: vec![], authorize: vec![], next: None };
        let revoke = Statement { revoke: vec![("ML-DSA-65".into(), 1)], ..base.clone() };
        let pin = Pin::new(anchor).unwrap();
        let pin1 = pin.accept(&open_statement(&pin, &signed(&session, &tree, &revoke)).unwrap()).unwrap();

        let forgetful = Statement { seq: 2, authorize: vec![("Ed25519".into(), 9, [1; 32])], ..base.clone() };
        assert_eq!(open_statement(&pin1, &signed(&session, &tree, &forgetful)).err(), Some(E::Denied));
        let lowered = Statement { seq: 2, revoke: vec![("ML-DSA-65".into(), 0)], ..base.clone() };
        assert_eq!(open_statement(&pin1, &signed(&session, &tree, &lowered)).err(), Some(E::Denied));
        let repeated = Statement { seq: 2, revoke: vec![("ML-DSA-65".into(), 1), ("ML-DSA-65".into(), 0)], ..base };
        assert!(open_statement(&pin1, &signed(&session, &tree, &repeated)).is_ok());
    }

    /// Revocations carry over to the anchor a statement hands over to, which
    /// from the same REV holds the revoked keys again.
    #[test]
    fn a_hand_over_keeps_revocations() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 2).unwrap();
        let next_tree = AnchorTree::build(&session, "tls-server", 4).unwrap();
        let anchor = tree.anchor();
        let statement = Statement {
            anchor,
            seq: 3,
            domain: "tls-server".into(),
            revoke: vec![("ML-DSA-65".into(), 1)],
            authorize: vec![],
            next: Some(next_tree.anchor()),
        };
        let pin = Pin::new(anchor).unwrap();
        let opened = open_statement(&pin, &signed(&session, &tree, &statement)).unwrap();
        let check = |pin: &Pin, index, statement: Option<&VerifiedStatement>| {
            let leaf = next_tree.leaf_index(Alg::MlDsa65, index).unwrap();
            let path = next_tree.proof(leaf).unwrap();
            let pk = public_key(&session, Alg::MlDsa65, "tls-server", index).unwrap();
            verify_key(pin, "ML-DSA-65", "tls-server", index, &pk, Some((leaf, &path)), statement)
        };
        assert_eq!(check(&pin, 3, None), Err(E::AuthFailed), "not without the hand-over");
        assert_eq!(check(&pin, 3, Some(&opened)), Ok(Accepted::InTree));
        let moved = pin.accept(&opened).unwrap();
        assert_eq!(moved.anchor, next_tree.anchor());
        assert_eq!(check(&moved, 3, None), Ok(Accepted::InTree));
        assert_eq!(check(&moved, 0, None), Err(E::Denied), "revoked in the old anchor");
        // A statement for the old anchor does not open under the new pin.
        assert!(open_statement(&moved, &signed(&session, &tree, &Statement { seq: 4, ..statement })).is_err());
    }

    #[test]
    fn a_misspelt_revocation_is_not_signed() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 1).unwrap();
        let base = Statement {
            anchor: tree.anchor(),
            seq: 1,
            domain: "tls-server".into(),
            revoke: vec![],
            authorize: vec![("FN-DSA-512".into(), 1, [2; 32])],
            next: None,
        };
        for alg in ["ml-dsa-65", "ED25519", "P256", " ML-DSA-65", "FN-DSA-1024", SLH_ALG] {
            let statement = Statement { revoke: vec![(alg.into(), 1)], ..base.clone() };
            assert_eq!(sign_statement(&session, &tree, &statement, None).err(), Some(Error::InvalidArg), "{alg}");
        }
        for alg in ["ML-DSA-65", "P-256", "FN-DSA-512"] {
            let statement = Statement { revoke: vec![(alg.into(), 1)], ..base.clone() };
            assert!(sign_statement(&session, &tree, &statement, None).is_ok(), "{alg}");
        }
    }

    /// A client pinned before a hand-over follows the published chain; one
    /// pinned after it skips the statements of the old anchor. Sequence
    /// numbers continue across the hand-over.
    #[test]
    fn a_statement_bundle_is_walked_from_the_pinned_anchor() {
        let session = session();
        let old = AnchorTree::build(&session, "tls-server", 2).unwrap();
        let new = AnchorTree::build(&session, "tls-server", 3).unwrap();
        let s1 = Statement {
            anchor: old.anchor(),
            seq: 1,
            domain: "tls-server".into(),
            revoke: vec![("ML-DSA-65".into(), 1)],
            authorize: vec![],
            next: Some(new.anchor()),
        };
        let s2 = Statement { anchor: new.anchor(), seq: 2, next: None, ..s1.clone() };
        let (b1, b2) = (signed(&session, &old, &s1), signed(&session, &new, &s2));
        let bundle = [b1.clone(), b2.clone()].concat();
        assert_eq!(split_statements(&bundle).unwrap(), vec![&b1[..], &b2[..]]);
        assert!(split_statements(&bundle[..bundle.len() - 1]).is_err());
        assert!(split_statements(&[bundle.clone(), vec![0]].concat()).is_err());

        let check = |pin: &Pin, statement: Option<&VerifiedStatement>| {
            let leaf = new.leaf_index(Alg::Ed25519, 2).unwrap();
            let path = new.proof(leaf).unwrap();
            let pk = public_key(&session, Alg::Ed25519, "tls-server", 2).unwrap();
            verify_key(pin, "Ed25519", "tls-server", 2, &pk, Some((leaf, &path)), statement)
        };
        let before = Pin::new(old.anchor()).unwrap();
        let (base, last) = walk_statements(&before, &bundle).unwrap();
        let last = last.unwrap();
        assert_eq!((base.anchor, base.seq, last.statement()), (new.anchor(), 1, &s2));
        assert_eq!(check(&base, Some(&last)), Ok(Accepted::InTree));
        let after = base.accept(&last).unwrap();
        assert_eq!((after.anchor, after.seq, after.revoked.get("ML-DSA-65")), (new.anchor(), 2, Some(&1)));
        // The pinned anchor's statement only, once the client has moved.
        let (base2, last2) = walk_statements(&after, &bundle).unwrap();
        let last2 = last2.unwrap();
        assert_eq!((&base2, last2.statement()), (&after, &s2));
        assert_eq!(base2.accept(&last2).unwrap(), after);
        // Nothing of the pinned anchor: no statement, the pin unchanged.
        let stranger = Pin::new(AnchorTree::build(&session, "tls-server", 4).unwrap().anchor()).unwrap();
        assert_eq!(walk_statements(&stranger, &bundle).unwrap(), (stranger.clone(), None));
        // A statement of the new anchor that reuses a sequence number of
        // the old one is never applied after the hand-over.
        let reused = signed(&session, &new, &Statement { seq: 1, revoke: vec![("ML-DSA-65".into(), 1), ("P-256".into(), 1)], ..s2.clone() });
        let (base3, last3) = walk_statements(&before, &[b1.clone(), reused].concat()).unwrap();
        assert_eq!((base3, last3.unwrap().statement()), (before.clone(), &s1));
    }

    /// A verified statement goes with the pin it was opened under; and once a
    /// statement is accepted, another one with its sequence number is refused.
    #[test]
    fn a_statement_is_used_only_with_its_pin_and_its_sequence_number_once() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 1).unwrap();
        let s = Statement {
            anchor: tree.anchor(),
            seq: 5,
            domain: "tls-server".into(),
            revoke: vec![("ML-DSA-65".into(), 1)],
            authorize: vec![],
            next: None,
        };
        let pin = Pin::new(tree.anchor()).unwrap();
        let bytes = signed(&session, &tree, &s);
        let opened = open_statement(&pin, &bytes).unwrap();
        let other = Pin { seq: 3, ..pin.clone() };
        assert_eq!(other.accept(&opened).err(), Some(E::InvalidArg));
        let pk = public_key(&session, Alg::Ed25519, "tls-server", 0).unwrap();
        let leaf = tree.leaf_index(Alg::Ed25519, 0).unwrap();
        let path = tree.proof(leaf).unwrap();
        assert_eq!(
            verify_key(&other, "Ed25519", "tls-server", 0, &pk, Some((leaf, &path)), Some(&opened)),
            Err(E::InvalidArg)
        );

        let pin5 = pin.accept(&opened).unwrap();
        assert!(open_statement(&pin5, &bytes).is_ok(), "the same statement again");
        let twin = signed(&session, &tree, &Statement { revoke: vec![("ML-DSA-65".into(), 1), ("Ed25519".into(), 1)], ..s.clone() });
        assert!(open_statement(&pin, &twin).is_ok());
        assert_eq!(open_statement(&pin5, &twin).err(), Some(E::Denied));
        let reloaded = Pin::from_text(&pin5.to_text()).unwrap();
        assert_eq!(open_statement(&reloaded, &twin).err(), Some(E::Denied));
        // The same content signed again (signing is randomized) is the same
        // statement.
        let again = signed(&session, &tree, &s);
        assert_ne!(again, bytes);
        assert!(open_statement(&reloaded, &again).is_ok());
    }

    /// Copies of an applied statement in a bundle are passed over without
    /// checking their signatures again, so repeating a genuine statement
    /// costs a client nothing.
    #[test]
    fn copies_in_a_bundle_are_not_verified_again() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 1).unwrap();
        let s = Statement {
            anchor: tree.anchor(),
            seq: 1,
            domain: "tls-server".into(),
            revoke: vec![("ML-DSA-65".into(), 1)],
            authorize: vec![],
            next: None,
        };
        let bytes = signed(&session, &tree, &s);
        let mut broken = bytes.clone();
        let end = broken.len() - 1;
        broken[end] ^= 1;
        let pin = Pin::new(tree.anchor()).unwrap();
        let (base, last) = walk_statements(&pin, &[bytes.clone(), broken.clone(), bytes.clone()].concat()).unwrap();
        assert_eq!((base, last.unwrap().statement()), (pin.clone(), &s));
        // On its own, the broken copy is refused.
        assert_eq!(walk_statements(&pin, &broken).err(), Some(E::AuthFailed));
    }

    /// An algorithm known only from an earlier authorization can be revoked
    /// later, once the authorization is dropped.
    #[test]
    fn an_authorized_algorithm_can_be_revoked_later() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 1).unwrap();
        let s1 = Statement {
            anchor: tree.anchor(),
            seq: 1,
            domain: "tls-server".into(),
            revoke: vec![],
            authorize: vec![("FN-DSA-512".into(), 0, [3; 32])],
            next: None,
        };
        let s2 = Statement { seq: 2, revoke: vec![("FN-DSA-512".into(), 1)], authorize: vec![], ..s1.clone() };
        assert_eq!(sign_statement(&session, &tree, &s2, None).err(), Some(Error::InvalidArg));
        assert!(sign_statement(&session, &tree, &s2, Some(&s1)).is_ok());
        let s3 = Statement { seq: 3, ..s2.clone() };
        assert!(sign_statement(&session, &tree, &s3, Some(&s2)).is_ok(), "the name carries on in revocations");
    }

    #[test]
    fn the_anchor_key_is_not_an_identity_key() {
        let session = session();
        let tree = AnchorTree::build(&session, "tls-server", 1).unwrap();
        let pin = Pin::new(tree.anchor()).unwrap();
        let leaf = tree.anchor().size - 1;
        let path = tree.proof(leaf).unwrap();
        let pk = slh_keys(&session, "tls-server").unwrap().0.into_bytes();
        assert_eq!(
            verify_key(&pin, SLH_ALG, "tls-server", 0, &pk, Some((leaf, &path)), None),
            Err(E::AuthFailed)
        );
            }
}
