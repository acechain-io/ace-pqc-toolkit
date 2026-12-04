// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{CStr, OsStr};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use ace_core::agent::{AgentClient, CallerKey, Op, Request, Target};
use ace_core::{
    kem_encapsulate, parse_sa, rotate, seal, unseal_file, verify, Alg, Error, Profile, Session,
    SA_LEN,
};
use zeroize::Zeroizing;

enum Inner {
    Local(Session),
    Agent(AgentClient),
}

impl Inner {
    fn run(&self, request: &Request) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self {
            Inner::Local(session) => request.execute(session),
            Inner::Agent(client) => client.call(request),
        }
    }
}

fn status(err: Error) -> c_int {
    match err {
        Error::InvalidArg => -1,
        Error::InvalidMagic => -2,
        Error::AuthFailed => -3,
        Error::UnsupportedAlg => -4,
        Error::BufferTooSmall => -5,
        Error::MemlockFailed => -6,
        Error::Denied => -7,
        Error::Agent => -8,
        Error::Internal => -99,
    }
}

fn call(f: impl FnOnce() -> Result<(), Error>) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => status(err),
        Err(_) => -99,
    }
}

fn cstr<'a>(ptr: *const c_char) -> Result<&'a str, Error> {
    if ptr.is_null() {
        return Err(Error::InvalidArg);
    }
    let text = unsafe { CStr::from_ptr(ptr) };
    text.to_str().map_err(|_| Error::InvalidArg)
}

fn bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], Error> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(Error::InvalidArg);
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

fn session<'a>(ptr: *const ace_session_t) -> Result<&'a Inner, Error> {
    if ptr.is_null() {
        return Err(Error::InvalidArg);
    }
    Ok(unsafe { &*(ptr as *const Inner) })
}

fn write_out(src: &[u8], out: *mut u8, len: *mut usize) -> Result<(), Error> {
    if len.is_null() {
        return Err(Error::InvalidArg);
    }
    if out.is_null() {
        unsafe { *len = src.len() };
        return Ok(());
    }
    let cap = unsafe { *len };
    if cap < src.len() {
        unsafe { *len = src.len() };
        return Err(Error::BufferTooSmall);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), out, src.len());
        *len = src.len();
    }
    Ok(())
}


pub enum ace_session_t {}

#[no_mangle]
pub unsafe extern "C" fn ace_seal(
    profile_id: u8,
    cred: *const u8,
    cred_len: usize,
    sa_out: *mut u8,
) -> c_int {
    call(|| {
        if sa_out.is_null() {
            return Err(Error::InvalidArg);
        }
        let sa = seal(Profile::from_id(profile_id)?, bytes(cred, cred_len)?)?;
        std::ptr::copy_nonoverlapping(sa.bytes.as_ptr(), sa_out, SA_LEN);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_unseal(
    sa_in: *const u8,
    cred: *const u8,
    cred_len: usize,
    session_out: *mut *mut ace_session_t,
) -> c_int {
    call(|| {
        if sa_in.is_null() || session_out.is_null() {
            return Err(Error::InvalidArg);
        }
        let sa = parse_sa(bytes(sa_in, SA_LEN)?)?;
        let session = ace_core::unseal(&sa, bytes(cred, cred_len)?)?;
        *session_out = Box::into_raw(Box::new(Inner::Local(session))) as *mut ace_session_t;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_rotate(
    sa_in: *const u8,
    cred_old: *const u8,
    cred_old_len: usize,
    cred_new: *const u8,
    cred_new_len: usize,
    new_profile_id: u8,
    sa_out: *mut u8,
) -> c_int {
    call(|| {
        if sa_in.is_null() || sa_out.is_null() {
            return Err(Error::InvalidArg);
        }
        let sa = parse_sa(bytes(sa_in, SA_LEN)?)?;
        let rotated = rotate(
            &sa,
            bytes(cred_old, cred_old_len)?,
            bytes(cred_new, cred_new_len)?,
            Profile::from_id(new_profile_id)?,
        )?;
        std::ptr::copy_nonoverlapping(rotated.bytes.as_ptr(), sa_out, SA_LEN);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_session_free(session: *mut ace_session_t) {
    if session.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Box::from_raw(session as *mut Inner));
    }));
}

#[no_mangle]
pub unsafe extern "C" fn ace_export_public_key(
    session_ptr: *const ace_session_t,
    alg_id: *const c_char,
    domain: *const c_char,
    index: u64,
    pk_out: *mut u8,
    pk_len: *mut usize,
) -> c_int {
    call(|| {
        let alg = Alg::parse(cstr(alg_id)?)?;
        let pk = session(session_ptr)?.run(&Request {
            op: Op::PublicKey,
            alg,
            domain: cstr(domain)?,
            index,
            ctx: &[],
            data: &[],
        })?;
        write_out(&pk, pk_out, pk_len)
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_sign(
    session_ptr: *const ace_session_t,
    alg_id: *const c_char,
    domain: *const c_char,
    index: u64,
    msg: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
    sig_len: *mut usize,
) -> c_int {
    ace_sign_ctx(
        session_ptr,
        alg_id,
        domain,
        index,
        msg,
        msg_len,
        std::ptr::null(),
        0,
        sig_out,
        sig_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn ace_sign_ctx(
    session_ptr: *const ace_session_t,
    alg_id: *const c_char,
    domain: *const c_char,
    index: u64,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
    sig_len: *mut usize,
) -> c_int {
    call(|| {
        let alg = Alg::parse(cstr(alg_id)?)?;
        let sig = session(session_ptr)?.run(&Request {
            op: Op::Sign,
            alg,
            domain: cstr(domain)?,
            index,
            ctx: bytes(ctx, ctx_len)?,
            data: bytes(msg, msg_len)?,
        })?;
        write_out(&sig, sig_out, sig_len)
    })
}

/// Signs `digest` under `scheme` (for example "ecdsa-sha256" or
/// "rsa-pss-sha256"): a DER ECDSA signature or an RSA signature.
#[no_mangle]
pub unsafe extern "C" fn ace_sign_digest(
    session_ptr: *const ace_session_t,
    alg_id: *const c_char,
    domain: *const c_char,
    index: u64,
    scheme: *const c_char,
    digest: *const u8,
    digest_len: usize,
    sig_out: *mut u8,
    sig_len: *mut usize,
) -> c_int {
    call(|| {
        let alg = Alg::parse(cstr(alg_id)?)?;
        let sig = session(session_ptr)?.run(&Request {
            op: Op::SignDigest,
            alg,
            domain: cstr(domain)?,
            index,
            ctx: cstr(scheme)?.as_bytes(),
            data: bytes(digest, digest_len)?,
        })?;
        write_out(&sig, sig_out, sig_len)
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_verify(
    alg_id: *const c_char,
    pk: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
    ctx: *const u8,
    ctx_len: usize,
) -> c_int {
    call(|| {
        let alg = Alg::parse(cstr(alg_id)?)?;
        verify(
            alg,
            bytes(pk, pk_len)?,
            bytes(msg, msg_len)?,
            bytes(sig, sig_len)?,
            bytes(ctx, ctx_len)?,
        )
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_kem_decapsulate(
    session_ptr: *const ace_session_t,
    alg_id: *const c_char,
    domain: *const c_char,
    index: u64,
    ct: *const u8,
    ct_len: usize,
    shared_secret_out: *mut u8,
) -> c_int {
    call(|| {
        if shared_secret_out.is_null() {
            return Err(Error::InvalidArg);
        }
        let alg = Alg::parse(cstr(alg_id)?)?;
        if alg != Alg::MlKem512 && alg != Alg::MlKem768 && alg != Alg::MlKem1024 {
            return Err(Error::UnsupportedAlg);
        }
        let ss = session(session_ptr)?.run(&Request {
            op: Op::Decapsulate,
            alg,
            domain: cstr(domain)?,
            index,
            ctx: &[],
            data: bytes(ct, ct_len)?,
        })?;
        if ss.len() != 32 {
            return Err(Error::Internal);
        }
        std::ptr::copy_nonoverlapping(ss.as_ptr(), shared_secret_out, 32);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_kem_decapsulate_buf(
    session_ptr: *const ace_session_t,
    alg_id: *const c_char,
    domain: *const c_char,
    index: u64,
    ct: *const u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: *mut usize,
) -> c_int {
    call(|| {
        if ss_len.is_null() {
            return Err(Error::InvalidArg);
        }
        let alg = Alg::parse(cstr(alg_id)?)?;
        let need = alg.shared_secret_len().ok_or(Error::UnsupportedAlg)?;
        if ss_out.is_null() {
            *ss_len = need;
            return Ok(());
        }
        let ss = session(session_ptr)?.run(&Request {
            op: Op::Decapsulate,
            alg,
            domain: cstr(domain)?,
            index,
            ctx: &[],
            data: bytes(ct, ct_len)?,
        })?;
        write_out(&ss, ss_out, ss_len)
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_kem_encapsulate(
    alg_id: *const c_char,
    ek: *const u8,
    ek_len: usize,
    ct_out: *mut u8,
    ct_len: *mut usize,
    ss_out: *mut u8,
    ss_len: *mut usize,
) -> c_int {
    call(|| {
        if ct_len.is_null() || ss_len.is_null() {
            return Err(Error::InvalidArg);
        }
        let alg = Alg::parse(cstr(alg_id)?)?;
        let ct_need = alg.ciphertext_len().ok_or(Error::UnsupportedAlg)?;
        let ss_need = alg.shared_secret_len().ok_or(Error::UnsupportedAlg)?;
        if ct_out.is_null() || ss_out.is_null() {
            *ct_len = ct_need;
            *ss_len = ss_need;
            return Ok(());
        }
        let (ct, ss) = kem_encapsulate(alg, bytes(ek, ek_len)?)?;
        write_out(&ct, ct_out, ct_len)?;
        write_out(&ss, ss_out, ss_len)
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_x25519_agree(
    session_ptr: *const ace_session_t,
    domain: *const c_char,
    index: u64,
    peer_pub: *const u8,
    shared_out: *mut u8,
) -> c_int {
    call(|| {
        if peer_pub.is_null() || shared_out.is_null() {
            return Err(Error::InvalidArg);
        }
        let mut peer = [0u8; 32];
        peer.copy_from_slice(bytes(peer_pub, 32)?);
        let ss = session(session_ptr)?.run(&Request {
            op: Op::Agree,
            alg: Alg::X25519,
            domain: cstr(domain)?,
            index,
            ctx: &[],
            data: &peer,
        })?;
        if ss.len() != 32 {
            return Err(Error::Internal);
        }
        std::ptr::copy_nonoverlapping(ss.as_ptr(), shared_out, 32);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_alg_info(
    alg_id: *const c_char,
    pk_len: *mut usize,
    sig_len: *mut usize,
    ct_len: *mut usize,
    ss_len: *mut usize,
    security_bits: *mut i32,
) -> c_int {
    call(|| {
        let alg = Alg::parse(cstr(alg_id)?)?;
        if !pk_len.is_null() {
            *pk_len = alg.public_len();
        }
        if !sig_len.is_null() {
            *sig_len = alg.signature_len().unwrap_or(0);
        }
        if !ct_len.is_null() {
            *ct_len = alg.ciphertext_len().unwrap_or(0);
        }
        if !ss_len.is_null() {
            *ss_len = alg.shared_secret_len().unwrap_or(0);
        }
        if !security_bits.is_null() {
            *security_bits = alg.security_bits();
        }
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn ace_harden_process() {
    ace_core::harden_process();
}

#[no_mangle]
pub unsafe extern "C" fn ace_unseal_file(path: *const c_char, session_out: *mut *mut ace_session_t) -> c_int {
    call(|| {
        if path.is_null() || session_out.is_null() {
            return Err(Error::InvalidArg);
        }
        let bytes = CStr::from_ptr(path).to_bytes();
        let session = unseal_file(Path::new(OsStr::from_bytes(bytes)))?;
        *session_out = Box::into_raw(Box::new(Inner::Local(session))) as *mut ace_session_t;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn ace_agent_open(
    target: *const c_char,
    id: *const c_char,
    key: *const c_char,
    session_out: *mut *mut ace_session_t,
) -> c_int {
    call(|| {
        if target.is_null() || session_out.is_null() {
            return Err(Error::InvalidArg);
        }
        let target = Target::parse(OsStr::from_bytes(CStr::from_ptr(target).to_bytes()))?;
        let key = if key.is_null() {
            None
        } else {
            Some(CallerKey::load(Path::new(OsStr::from_bytes(CStr::from_ptr(key).to_bytes())))?)
        };
        let client = AgentClient::new(target, cstr(id)?.to_string(), key)?;
        *session_out = Box::into_raw(Box::new(Inner::Agent(client))) as *mut ace_session_t;
        Ok(())
    })
}

/// NULL is "not given"; anything else must be UTF-8.
fn opt_cstr<'a>(ptr: *const c_char) -> Result<Option<&'a str>, Error> {
    if ptr.is_null() {
        return Ok(None);
    }
    cstr(ptr).map(Some)
}

/// Checks a server's public key against a client's anchor pin; see ace.h.
#[no_mangle]
pub unsafe extern "C" fn ace_anchor_verify(
    pin_in: *const c_char,
    anchor_record: *const c_char,
    proof_record: *const c_char,
    alg: *const c_char,
    domain: *const c_char,
    index: u64,
    pk: *const u8,
    pk_len: usize,
    statement: *const u8,
    statement_len: usize,
    pin_out: *mut c_char,
    pin_out_len: *mut usize,
) -> c_int {
    use ace_core::anchor::{check_key, parse_anchor_record, parse_proof_record, verify_key, Pin};
    // 0 unless a pin is written, so that no error leaves a stale length.
    // Required: without it a pin to store, which may carry a revocation,
    // could not be returned.
    if pin_out_len.is_null() {
        return status(Error::InvalidArg);
    }
    let capacity = *pin_out_len;
    *pin_out_len = 0;
    call(|| {
        let first = opt_cstr(pin_in)?.is_none();
        let pin = match (opt_cstr(pin_in)?, opt_cstr(anchor_record)?) {
            // A held pin is what is trusted: the anchor record, which DNS can
            // forge and which names the next anchor before a client has
            // followed the hand-over, counts only for a first pin.
            (Some(text), _) => Pin::from_text(text)?,
            (None, Some(record)) => Pin::new(parse_anchor_record(record)?)?,
            (None, None) => return Err(Error::InvalidArg),
        };
        let bundle = if statement.is_null() { None } else { Some(bytes(statement, statement_len)?) };
        let checked = check_key(&pin, first, bundle, |pin, statement| {
            let proof = opt_cstr(proof_record)?.map(parse_proof_record).transpose()?;
            let (alg, domain, index) = match &proof {
                Some(p) => (p.alg.as_str(), p.domain.as_str(), p.index),
                None => (cstr(alg)?, cstr(domain)?, index),
            };
            let path = proof.as_ref().map(|p| (p.leaf, p.path.as_slice()));
            Ok::<_, Error>(verify_key(pin, alg, domain, index, bytes(pk, pk_len)?, path, statement)?)
        })?;
        if let Some(next) = &checked.store {
            let mut text = next.to_text().into_bytes();
            text.push(0);
            *pin_out_len = capacity;
            write_out(&text, pin_out.cast(), pin_out_len)?;
        }
        checked.verdict.map(|_| ())
    })
}

/// Whether a certificate's DNS names bind the anchor to `server_name`.
#[no_mangle]
pub unsafe extern "C" fn ace_anchor_bound(
    anchor_record: *const c_char,
    server_name: *const c_char,
    names: *const *const c_char,
    names_len: usize,
) -> c_int {
    use ace_core::anchor::{bound_by_names, parse_anchor_record};
    call(|| {
        let anchor = parse_anchor_record(cstr(anchor_record)?)?;
        if names.is_null() && names_len != 0 {
            return Err(Error::InvalidArg);
        }
        let names: Vec<&str> =
            (0..names_len).map(|i| cstr(*names.add(i))).collect::<Result<_, _>>()?;
        if !bound_by_names(&anchor, cstr(server_name)?, &names) {
            return Err(Error::Denied);
        }
        Ok(())
    })
}
