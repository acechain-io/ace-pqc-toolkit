// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! A PKCS#11 module for software that speaks PKCS#11 but not `ace://`
//! URIs. Its one token holds the keys listed in the file named by
//! `ACE_PKCS11_CONFIG`; each key signs through `aced` (or another agent) or
//! through an artifact this process unseals. Private keys never leave the
//! agent or the derivation.
//!
//! There is no PIN. C_Login accepts any PIN and the token does not require
//! a login: who may sign is decided by `aced`'s policy, or for `ace://sa=`
//! keys by who can unseal the artifact.

#![allow(non_snake_case)]
#![allow(clippy::missing_safety_doc)]

mod config;
mod der;
mod token;

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, RwLock};

use cryptoki_sys::*;

use token::{attribute, mechanism_flags, Attr, Hash, Key, Mech, SignOp, MECHANISMS};

const SLOT: CK_SLOT_ID = 0;

struct Session {
    rw: bool,
    find: Option<Vec<CK_OBJECT_HANDLE>>,
    sign: Option<SignOp>,
}

struct Sessions {
    next: CK_SESSION_HANDLE,
    open: HashMap<CK_SESSION_HANDLE, Session>,
    logged_in: bool,
}

struct Module {
    keys: Vec<Arc<Key>>,
    sessions: Mutex<Sessions>,
}

impl Module {
    /// Key `i` has the private key object `2i + 1` and the public `2i + 2`.
    fn object(&self, handle: CK_OBJECT_HANDLE) -> Result<(&Arc<Key>, bool), CK_RV> {
        let i = usize::try_from(handle).ok().and_then(|h| h.checked_sub(1)).ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        let key = self.keys.get(i / 2).ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        Ok((key, i % 2 == 0))
    }

    fn handles(&self) -> impl Iterator<Item = CK_OBJECT_HANDLE> {
        1..=2 * self.keys.len() as CK_OBJECT_HANDLE
    }

    fn with_session<T>(
        &self,
        handle: CK_SESSION_HANDLE,
        f: impl FnOnce(&mut Session, bool) -> Result<T, CK_RV>,
    ) -> Result<T, CK_RV> {
        let mut sessions = self.sessions.lock().map_err(|_| CKR_GENERAL_ERROR)?;
        let logged_in = sessions.logged_in;
        let session = sessions.open.get_mut(&handle).ok_or(CKR_SESSION_HANDLE_INVALID)?;
        f(session, logged_in)
    }
}

static MODULE: RwLock<Option<Arc<Module>>> = RwLock::new(None);

fn module() -> Result<Arc<Module>, CK_RV> {
    MODULE.read().map_err(|_| CKR_GENERAL_ERROR)?.clone().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)
}

/// Runs an entry point: errors become return values, and a panic never
/// unwinds into the caller.
fn entry(f: impl FnOnce() -> Result<(), CK_RV>) -> CK_RV {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => CKR_OK,
        Ok(Err(rv)) => rv,
        Err(_) => CKR_GENERAL_ERROR,
    }
}

fn out<'a, T>(ptr: *mut T) -> Result<&'a mut T, CK_RV> {
    unsafe { ptr.as_mut() }.ok_or(CKR_ARGUMENTS_BAD)
}

fn input<'a, T>(ptr: *const T, len: CK_ULONG) -> Result<&'a [T], CK_RV> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr, len as usize) })
}

/// Space-padded, as PKCS#11 info strings are.
fn padded<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [b' '; N];
    out[..text.len()].copy_from_slice(text.as_bytes());
    out
}

/// The PKCS#11 length protocol for a list: a count query, too small, or filled.
fn write_list<T: Copy>(items: &[T], list: *mut T, count: *mut CK_ULONG) -> Result<(), CK_RV> {
    let count = out(count)?;
    let available = *count;
    *count = items.len() as CK_ULONG;
    if list.is_null() {
        return Ok(());
    }
    if (available as usize) < items.len() {
        return Err(CKR_BUFFER_TOO_SMALL);
    }
    unsafe { std::ptr::copy_nonoverlapping(items.as_ptr(), list, items.len()) };
    Ok(())
}

/// One attribute of C_GetAttributeValue (PKCS#11 3.0, 5.7.5): its length
/// on a query, its value if the buffer holds it, and otherwise
/// CK_UNAVAILABLE_INFORMATION and the reason.
fn fill(found: Attr, template: &mut CK_ATTRIBUTE) -> CK_RV {
    let value = match found {
        Attr::Value(value) => value,
        Attr::Sensitive | Attr::Invalid => {
            template.ulValueLen = CK_UNAVAILABLE_INFORMATION;
            return if found == Attr::Sensitive { CKR_ATTRIBUTE_SENSITIVE } else { CKR_ATTRIBUTE_TYPE_INVALID };
        }
    };
    if template.pValue.is_null() {
        template.ulValueLen = value.len() as CK_ULONG;
        return CKR_OK;
    }
    if (template.ulValueLen as usize) < value.len() {
        template.ulValueLen = CK_UNAVAILABLE_INFORMATION;
        return CKR_BUFFER_TOO_SMALL;
    }
    unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), template.pValue.cast::<u8>(), value.len()) };
    template.ulValueLen = value.len() as CK_ULONG;
    CKR_OK
}

/// Reads a mechanism and checks its parameters. Anything this module would
/// have to sign differently from what was asked is refused.
unsafe fn read_mechanism(mechanism: *const CK_MECHANISM) -> Result<Mech, CK_RV> {
    let mechanism = mechanism.as_ref().ok_or(CKR_ARGUMENTS_BAD)?;
    let params = |size: usize| -> Result<Option<*const u8>, CK_RV> {
        match (mechanism.pParameter.is_null(), mechanism.ulParameterLen as usize) {
            (true, 0) => Ok(None),
            (false, len) if len == size => Ok(Some(mechanism.pParameter.cast())),
            _ => Err(CKR_MECHANISM_PARAM_INVALID),
        }
    };
    let none = || params(0).map(|_| ());
    let pss = |hash: Option<Hash>| -> Result<Mech, CK_RV> {
        let p = params(std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>())?.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
        let p = &*p.cast::<CK_RSA_PKCS_PSS_PARAMS>();
        let named = Hash::from_mechanism(p.hashAlg).ok_or(CKR_MECHANISM_PARAM_INVALID)?;
        if hash.is_some_and(|h| h != named) || p.mgf != named.mgf() || p.sLen as usize != named.len() {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
        Ok(if hash.is_some() { Mech::PssHash(named) } else { Mech::Pss(named) })
    };
    Ok(match mechanism.mechanism {
        CKM_ECDSA => none().map(|_| Mech::Ecdsa)?,
        CKM_ECDSA_SHA256 => none().map(|_| Mech::EcdsaHash(Hash::Sha256))?,
        CKM_ECDSA_SHA384 => none().map(|_| Mech::EcdsaHash(Hash::Sha384))?,
        CKM_ECDSA_SHA512 => none().map(|_| Mech::EcdsaHash(Hash::Sha512))?,
        CKM_RSA_PKCS => none().map(|_| Mech::RsaPkcs)?,
        CKM_SHA256_RSA_PKCS => none().map(|_| Mech::RsaPkcsHash(Hash::Sha256))?,
        CKM_SHA384_RSA_PKCS => none().map(|_| Mech::RsaPkcsHash(Hash::Sha384))?,
        CKM_SHA512_RSA_PKCS => none().map(|_| Mech::RsaPkcsHash(Hash::Sha512))?,
        CKM_RSA_PKCS_PSS => pss(None)?,
        CKM_SHA256_RSA_PKCS_PSS => pss(Some(Hash::Sha256))?,
        CKM_SHA384_RSA_PKCS_PSS => pss(Some(Hash::Sha384))?,
        CKM_SHA512_RSA_PKCS_PSS => pss(Some(Hash::Sha512))?,
        CKM_EDDSA => {
            // Only pure Ed25519: no prehash, no context (Ed25519ph and Ed25519ctx differ).
            if let Some(p) = params(std::mem::size_of::<CK_EDDSA_PARAMS>())? {
                let p = &*p.cast::<CK_EDDSA_PARAMS>();
                if p.phFlag != CK_FALSE || p.ulContextDataLen != 0 {
                    return Err(CKR_MECHANISM_PARAM_INVALID);
                }
            }
            Mech::EdDsa
        }
        CKM_ML_DSA => {
            let mut context = Vec::new();
            if let Some(p) = params(std::mem::size_of::<CK_SIGN_ADDITIONAL_CONTEXT>())? {
                let p = &*p.cast::<CK_SIGN_ADDITIONAL_CONTEXT>();
                // The keys sign deterministically, so hedging cannot be required.
                if p.hedgeVariant != CKH_HEDGE_PREFERRED && p.hedgeVariant != CKH_DETERMINISTIC_REQUIRED {
                    return Err(CKR_MECHANISM_PARAM_INVALID);
                }
                if p.ulContextLen > 255 {
                    return Err(CKR_MECHANISM_PARAM_INVALID);
                }
                context = input(p.pContext, p.ulContextLen).map_err(|_| CKR_MECHANISM_PARAM_INVALID)?.to_vec();
            }
            Mech::MlDsa(context)
        }
        _ => return Err(CKR_MECHANISM_INVALID),
    })
}

unsafe extern "C" fn C_Initialize(args: *mut std::os::raw::c_void) -> CK_RV {
    entry(|| {
        if let Some(args) = args.cast::<CK_C_INITIALIZE_ARGS>().as_ref() {
            if !args.pReserved.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let given = [
                args.CreateMutex.is_some(),
                args.DestroyMutex.is_some(),
                args.LockMutex.is_some(),
                args.UnlockMutex.is_some(),
            ];
            if given.iter().any(|g| *g != given[0]) {
                return Err(CKR_ARGUMENTS_BAD);
            }
            // The module locks with the OS; it cannot use the caller's mutexes.
            if given[0] && args.flags & CKF_OS_LOCKING_OK == 0 {
                return Err(CKR_CANT_LOCK);
            }
        }
        let mut state = MODULE.write().map_err(|_| CKR_GENERAL_ERROR)?;
        if state.is_some() {
            return Err(CKR_CRYPTOKI_ALREADY_INITIALIZED);
        }
        let keys = load().map_err(|err| {
            eprintln!("ace-pkcs11: {err}");
            CKR_GENERAL_ERROR
        })?;
        let sessions = Sessions { next: 1, open: HashMap::new(), logged_in: false };
        *state = Some(Arc::new(Module { keys, sessions: Mutex::new(sessions) }));
        Ok(())
    })
}

fn load() -> Result<Vec<Arc<Key>>, String> {
    let path = std::env::var_os("ACE_PKCS11_CONFIG").ok_or("set ACE_PKCS11_CONFIG to the configuration file")?;
    let text = std::fs::read_to_string(&path).map_err(|err| format!("cannot read {}: {err}", path.to_string_lossy()))?;
    let specs = config::parse_config(&text).map_err(|err| format!("{}: {err}", path.to_string_lossy()))?;
    token::open_keys(specs)
}

unsafe extern "C" fn C_Finalize(reserved: *mut std::os::raw::c_void) -> CK_RV {
    entry(|| {
        if !reserved.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        let mut state = MODULE.write().map_err(|_| CKR_GENERAL_ERROR)?;
        state.take().map(|_| ()).ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)
    })
}

unsafe extern "C" fn C_GetInfo(info: *mut CK_INFO) -> CK_RV {
    entry(|| {
        module()?;
        *out(info)? = CK_INFO {
            cryptokiVersion: CK_VERSION { major: 2, minor: 40 },
            manufacturerID: padded("ACE-GF Labs"),
            flags: 0,
            libraryDescription: padded("ACE PQC Toolkit PKCS#11"),
            libraryVersion: CK_VERSION { major: 0, minor: 1 },
        };
        Ok(())
    })
}

unsafe extern "C" fn C_GetSlotList(_present: CK_BBOOL, list: *mut CK_SLOT_ID, count: *mut CK_ULONG) -> CK_RV {
    entry(|| {
        module()?;
        write_list(&[SLOT], list, count)
    })
}

fn check_slot(slot: CK_SLOT_ID) -> Result<Arc<Module>, CK_RV> {
    let module = module()?;
    if slot != SLOT {
        return Err(CKR_SLOT_ID_INVALID);
    }
    Ok(module)
}

unsafe extern "C" fn C_GetSlotInfo(slot: CK_SLOT_ID, info: *mut CK_SLOT_INFO) -> CK_RV {
    entry(|| {
        check_slot(slot)?;
        *out(info)? = CK_SLOT_INFO {
            slotDescription: padded("ACE PQC Toolkit"),
            manufacturerID: padded("ACE-GF Labs"),
            flags: CKF_TOKEN_PRESENT,
            hardwareVersion: CK_VERSION { major: 0, minor: 0 },
            firmwareVersion: CK_VERSION { major: 0, minor: 0 },
        };
        Ok(())
    })
}

unsafe extern "C" fn C_GetTokenInfo(slot: CK_SLOT_ID, info: *mut CK_TOKEN_INFO) -> CK_RV {
    entry(|| {
        check_slot(slot)?;
        *out(info)? = CK_TOKEN_INFO {
            label: padded("ACE"),
            manufacturerID: padded("ACE-GF Labs"),
            model: padded("ace-pkcs11"),
            serialNumber: padded("0"),
            flags: CKF_TOKEN_INITIALIZED,
            ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
            ulSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulMaxRwSessionCount: CK_EFFECTIVELY_INFINITE,
            ulRwSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulMaxPinLen: 255,
            ulMinPinLen: 0,
            ulTotalPublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulTotalPrivateMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePrivateMemory: CK_UNAVAILABLE_INFORMATION,
            hardwareVersion: CK_VERSION { major: 0, minor: 0 },
            firmwareVersion: CK_VERSION { major: 0, minor: 0 },
            utcTime: [b' '; 16],
        };
        Ok(())
    })
}

unsafe extern "C" fn C_GetMechanismList(slot: CK_SLOT_ID, list: *mut CK_MECHANISM_TYPE, count: *mut CK_ULONG) -> CK_RV {
    entry(|| {
        check_slot(slot)?;
        let types: Vec<CK_MECHANISM_TYPE> = MECHANISMS.iter().map(|m| m.0).collect();
        write_list(&types, list, count)
    })
}

unsafe extern "C" fn C_GetMechanismInfo(slot: CK_SLOT_ID, kind: CK_MECHANISM_TYPE, info: *mut CK_MECHANISM_INFO) -> CK_RV {
    entry(|| {
        check_slot(slot)?;
        let (_, min, max) = MECHANISMS.iter().find(|m| m.0 == kind).ok_or(CKR_MECHANISM_INVALID)?;
        *out(info)? = CK_MECHANISM_INFO { ulMinKeySize: *min, ulMaxKeySize: *max, flags: mechanism_flags(kind) };
        Ok(())
    })
}

unsafe extern "C" fn C_OpenSession(
    slot: CK_SLOT_ID,
    flags: CK_FLAGS,
    _application: *mut std::os::raw::c_void,
    _notify: CK_NOTIFY,
    handle: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    entry(|| {
        let module = check_slot(slot)?;
        if flags & CKF_SERIAL_SESSION == 0 {
            return Err(CKR_SESSION_PARALLEL_NOT_SUPPORTED);
        }
        let handle = out(handle)?;
        let mut sessions = module.sessions.lock().map_err(|_| CKR_GENERAL_ERROR)?;
        let new = sessions.next;
        sessions.next += 1;
        sessions.open.insert(new, Session { rw: flags & CKF_RW_SESSION != 0, find: None, sign: None });
        *handle = new;
        Ok(())
    })
}

unsafe extern "C" fn C_CloseSession(handle: CK_SESSION_HANDLE) -> CK_RV {
    entry(|| {
        let module = module()?;
        let mut sessions = module.sessions.lock().map_err(|_| CKR_GENERAL_ERROR)?;
        sessions.open.remove(&handle).ok_or(CKR_SESSION_HANDLE_INVALID)?;
        // Closing the last session logs the application out.
        if sessions.open.is_empty() {
            sessions.logged_in = false;
        }
        Ok(())
    })
}

unsafe extern "C" fn C_CloseAllSessions(slot: CK_SLOT_ID) -> CK_RV {
    entry(|| {
        let module = check_slot(slot)?;
        let mut sessions = module.sessions.lock().map_err(|_| CKR_GENERAL_ERROR)?;
        sessions.open.clear();
        sessions.logged_in = false;
        Ok(())
    })
}

unsafe extern "C" fn C_GetSessionInfo(handle: CK_SESSION_HANDLE, info: *mut CK_SESSION_INFO) -> CK_RV {
    entry(|| {
        let module = module()?;
        let info = out(info)?;
        module.with_session(handle, |session, logged_in| {
            let state = match (session.rw, logged_in) {
                (false, false) => CKS_RO_PUBLIC_SESSION,
                (false, true) => CKS_RO_USER_FUNCTIONS,
                (true, false) => CKS_RW_PUBLIC_SESSION,
                (true, true) => CKS_RW_USER_FUNCTIONS,
            };
            let rw = if session.rw { CKF_RW_SESSION } else { 0 };
            *info = CK_SESSION_INFO { slotID: SLOT, state, flags: CKF_SERIAL_SESSION | rw, ulDeviceError: 0 };
            Ok(())
        })
    })
}

/// Accepts any PIN: access is `aced`'s policy, not a PIN.
unsafe extern "C" fn C_Login(handle: CK_SESSION_HANDLE, user: CK_USER_TYPE, _pin: *mut CK_UTF8CHAR, _len: CK_ULONG) -> CK_RV {
    entry(|| {
        let module = module()?;
        let mut sessions = module.sessions.lock().map_err(|_| CKR_GENERAL_ERROR)?;
        if !sessions.open.contains_key(&handle) {
            return Err(CKR_SESSION_HANDLE_INVALID);
        }
        if user != CKU_USER {
            return Err(CKR_USER_TYPE_INVALID);
        }
        if sessions.logged_in {
            return Err(CKR_USER_ALREADY_LOGGED_IN);
        }
        sessions.logged_in = true;
        Ok(())
    })
}

unsafe extern "C" fn C_Logout(handle: CK_SESSION_HANDLE) -> CK_RV {
    entry(|| {
        let module = module()?;
        let mut sessions = module.sessions.lock().map_err(|_| CKR_GENERAL_ERROR)?;
        if !sessions.open.contains_key(&handle) {
            return Err(CKR_SESSION_HANDLE_INVALID);
        }
        if !sessions.logged_in {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        sessions.logged_in = false;
        Ok(())
    })
}

unsafe extern "C" fn C_GetAttributeValue(
    handle: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    entry(|| {
        let module = module()?;
        module.with_session(handle, |_, _| Ok(()))?;
        let (key, private) = module.object(object)?;
        if template.is_null() && count != 0 {
            return Err(CKR_ARGUMENTS_BAD);
        }
        let template = if count == 0 { &mut [][..] } else { std::slice::from_raw_parts_mut(template, count as usize) };
        // Every attribute is processed; the result is the last failure, if any.
        let mut rv = CKR_OK;
        for attr in template {
            let this = fill(attribute(key, private, attr.type_), attr);
            if this != CKR_OK {
                rv = this;
            }
        }
        if rv == CKR_OK {
            Ok(())
        } else {
            Err(rv)
        }
    })
}

unsafe extern "C" fn C_FindObjectsInit(handle: CK_SESSION_HANDLE, template: *mut CK_ATTRIBUTE, count: CK_ULONG) -> CK_RV {
    entry(|| {
        let module = module()?;
        let template = input(template, count)?;
        let mut wanted = Vec::with_capacity(template.len());
        for attr in template {
            wanted.push((attr.type_, input(attr.pValue.cast::<u8>(), attr.ulValueLen)?));
        }
        let found: Vec<CK_OBJECT_HANDLE> = module
            .handles()
            .filter(|h| {
                let (key, private) = module.object(*h).expect("handle in range");
                wanted.iter().all(|(kind, value)| attribute(key, private, *kind) == Attr::Value(value.to_vec()))
            })
            .collect();
        module.with_session(handle, |session, _| {
            if session.find.is_some() {
                return Err(CKR_OPERATION_ACTIVE);
            }
            // C_FindObjects hands them out from the end.
            session.find = Some(found.into_iter().rev().collect());
            Ok(())
        })
    })
}

unsafe extern "C" fn C_FindObjects(
    handle: CK_SESSION_HANDLE,
    objects: *mut CK_OBJECT_HANDLE,
    max: CK_ULONG,
    count: *mut CK_ULONG,
) -> CK_RV {
    entry(|| {
        let module = module()?;
        let count = out(count)?;
        if objects.is_null() && max != 0 {
            return Err(CKR_ARGUMENTS_BAD);
        }
        module.with_session(handle, |session, _| {
            let pending = session.find.as_mut().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
            let mut n = 0;
            while n < max as usize {
                let Some(next) = pending.pop() else { break };
                *objects.add(n) = next;
                n += 1;
            }
            *count = n as CK_ULONG;
            Ok(())
        })
    })
}

unsafe extern "C" fn C_FindObjectsFinal(handle: CK_SESSION_HANDLE) -> CK_RV {
    entry(|| {
        module()?.with_session(handle, |session, _| {
            session.find.take().map(|_| ()).ok_or(CKR_OPERATION_NOT_INITIALIZED)
        })
    })
}

unsafe extern "C" fn C_SignInit(handle: CK_SESSION_HANDLE, mechanism: *mut CK_MECHANISM, key: CK_OBJECT_HANDLE) -> CK_RV {
    entry(|| {
        let module = module()?;
        module.with_session(handle, |session, _| {
            if session.sign.is_some() {
                return Err(CKR_OPERATION_ACTIVE);
            }
            let (key, private) = module.object(key).map_err(|_| CKR_KEY_HANDLE_INVALID)?;
            if !private {
                return Err(CKR_KEY_FUNCTION_NOT_PERMITTED);
            }
            session.sign = Some(SignOp::new(key.clone(), read_mechanism(mechanism)?)?);
            Ok(())
        })
    })
}

/// C_Sign (with `data`) and C_SignFinal (without). A length query or a too
/// small buffer keeps the operation; anything else ends it.
unsafe fn finish(handle: CK_SESSION_HANDLE, data: Option<&[u8]>, signature: *mut CK_BYTE, len: *mut CK_ULONG) -> Result<(), CK_RV> {
    let module = module()?;
    let len = out(len)?;
    let op = module.with_session(handle, |session, _| {
        let op = session.sign.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if data.is_some() && op.updated() {
            // C_Sign cannot finish a multi-part operation.
            session.sign = Some(op);
            return Err(CKR_OPERATION_ACTIVE);
        }
        let needed = op.signature_len();
        if signature.is_null() || (*len as usize) < needed {
            *len = needed as CK_ULONG;
            session.sign = Some(op);
            return if signature.is_null() { Ok(None) } else { Err(CKR_BUFFER_TOO_SMALL) };
        }
        Ok(Some(op))
    })?;
    let Some(mut op) = op else { return Ok(()) };
    if let Some(data) = data {
        op.update(data, false)?;
    }
    let result = op.finish()?;
    std::ptr::copy_nonoverlapping(result.as_ptr(), signature, result.len());
    *len = result.len() as CK_ULONG;
    Ok(())
}

unsafe extern "C" fn C_Sign(
    handle: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: CK_ULONG,
    signature: *mut CK_BYTE,
    len: *mut CK_ULONG,
) -> CK_RV {
    entry(|| finish(handle, Some(input(data, data_len)?), signature, len))
}

unsafe extern "C" fn C_SignUpdate(handle: CK_SESSION_HANDLE, data: *mut CK_BYTE, data_len: CK_ULONG) -> CK_RV {
    entry(|| {
        let data = input(data, data_len)?;
        module()?.with_session(handle, |session, _| {
            let op = session.sign.as_mut().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
            let result = op.update(data, true);
            if result.is_err() {
                session.sign = None;
            }
            result
        })
    })
}

unsafe extern "C" fn C_SignFinal(handle: CK_SESSION_HANDLE, signature: *mut CK_BYTE, len: *mut CK_ULONG) -> CK_RV {
    entry(|| finish(handle, None, signature, len))
}

macro_rules! not_supported {
    ($($name:ident($($arg:ty),*);)*) => {$(
        unsafe extern "C" fn $name($(_: $arg),*) -> CK_RV {
            CKR_FUNCTION_NOT_SUPPORTED
        }
    )*};
}

type Bytes = *mut CK_BYTE;
type Len = *mut CK_ULONG;
type Template = *mut CK_ATTRIBUTE;
type Mechanism = *mut CK_MECHANISM;

not_supported! {
    C_InitToken(CK_SLOT_ID, *mut CK_UTF8CHAR, CK_ULONG, *mut CK_UTF8CHAR);
    C_InitPIN(CK_SESSION_HANDLE, *mut CK_UTF8CHAR, CK_ULONG);
    C_SetPIN(CK_SESSION_HANDLE, *mut CK_UTF8CHAR, CK_ULONG, *mut CK_UTF8CHAR, CK_ULONG);
    C_GetOperationState(CK_SESSION_HANDLE, Bytes, Len);
    C_SetOperationState(CK_SESSION_HANDLE, Bytes, CK_ULONG, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE);
    C_CreateObject(CK_SESSION_HANDLE, Template, CK_ULONG, *mut CK_OBJECT_HANDLE);
    C_CopyObject(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, Template, CK_ULONG, *mut CK_OBJECT_HANDLE);
    C_DestroyObject(CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
    C_GetObjectSize(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, Len);
    C_SetAttributeValue(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, Template, CK_ULONG);
    C_EncryptInit(CK_SESSION_HANDLE, Mechanism, CK_OBJECT_HANDLE);
    C_Encrypt(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_EncryptUpdate(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_EncryptFinal(CK_SESSION_HANDLE, Bytes, Len);
    C_DecryptInit(CK_SESSION_HANDLE, Mechanism, CK_OBJECT_HANDLE);
    C_Decrypt(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_DecryptUpdate(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_DecryptFinal(CK_SESSION_HANDLE, Bytes, Len);
    C_DigestInit(CK_SESSION_HANDLE, Mechanism);
    C_Digest(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_DigestUpdate(CK_SESSION_HANDLE, Bytes, CK_ULONG);
    C_DigestKey(CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
    C_DigestFinal(CK_SESSION_HANDLE, Bytes, Len);
    C_SignRecoverInit(CK_SESSION_HANDLE, Mechanism, CK_OBJECT_HANDLE);
    C_SignRecover(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_VerifyInit(CK_SESSION_HANDLE, Mechanism, CK_OBJECT_HANDLE);
    C_Verify(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, CK_ULONG);
    C_VerifyUpdate(CK_SESSION_HANDLE, Bytes, CK_ULONG);
    C_VerifyFinal(CK_SESSION_HANDLE, Bytes, CK_ULONG);
    C_VerifyRecoverInit(CK_SESSION_HANDLE, Mechanism, CK_OBJECT_HANDLE);
    C_VerifyRecover(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_DigestEncryptUpdate(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_DecryptDigestUpdate(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_SignEncryptUpdate(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_DecryptVerifyUpdate(CK_SESSION_HANDLE, Bytes, CK_ULONG, Bytes, Len);
    C_GenerateKey(CK_SESSION_HANDLE, Mechanism, Template, CK_ULONG, *mut CK_OBJECT_HANDLE);
    C_GenerateKeyPair(CK_SESSION_HANDLE, Mechanism, Template, CK_ULONG, Template, CK_ULONG, *mut CK_OBJECT_HANDLE, *mut CK_OBJECT_HANDLE);
    C_WrapKey(CK_SESSION_HANDLE, Mechanism, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE, Bytes, Len);
    C_UnwrapKey(CK_SESSION_HANDLE, Mechanism, CK_OBJECT_HANDLE, Bytes, CK_ULONG, Template, CK_ULONG, *mut CK_OBJECT_HANDLE);
    C_DeriveKey(CK_SESSION_HANDLE, Mechanism, CK_OBJECT_HANDLE, Template, CK_ULONG, *mut CK_OBJECT_HANDLE);
    C_SeedRandom(CK_SESSION_HANDLE, Bytes, CK_ULONG);
    C_GenerateRandom(CK_SESSION_HANDLE, Bytes, CK_ULONG);
    C_GetFunctionStatus(CK_SESSION_HANDLE);
    C_CancelFunction(CK_SESSION_HANDLE);
    C_WaitForSlotEvent(CK_FLAGS, *mut CK_SLOT_ID, *mut std::os::raw::c_void);
}

static FUNCTIONS: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: CK_VERSION { major: 2, minor: 40 },
    C_Initialize: Some(C_Initialize),
    C_Finalize: Some(C_Finalize),
    C_GetInfo: Some(C_GetInfo),
    C_GetFunctionList: Some(C_GetFunctionList),
    C_GetSlotList: Some(C_GetSlotList),
    C_GetSlotInfo: Some(C_GetSlotInfo),
    C_GetTokenInfo: Some(C_GetTokenInfo),
    C_GetMechanismList: Some(C_GetMechanismList),
    C_GetMechanismInfo: Some(C_GetMechanismInfo),
    C_InitToken: Some(C_InitToken),
    C_InitPIN: Some(C_InitPIN),
    C_SetPIN: Some(C_SetPIN),
    C_OpenSession: Some(C_OpenSession),
    C_CloseSession: Some(C_CloseSession),
    C_CloseAllSessions: Some(C_CloseAllSessions),
    C_GetSessionInfo: Some(C_GetSessionInfo),
    C_GetOperationState: Some(C_GetOperationState),
    C_SetOperationState: Some(C_SetOperationState),
    C_Login: Some(C_Login),
    C_Logout: Some(C_Logout),
    C_CreateObject: Some(C_CreateObject),
    C_CopyObject: Some(C_CopyObject),
    C_DestroyObject: Some(C_DestroyObject),
    C_GetObjectSize: Some(C_GetObjectSize),
    C_GetAttributeValue: Some(C_GetAttributeValue),
    C_SetAttributeValue: Some(C_SetAttributeValue),
    C_FindObjectsInit: Some(C_FindObjectsInit),
    C_FindObjects: Some(C_FindObjects),
    C_FindObjectsFinal: Some(C_FindObjectsFinal),
    C_EncryptInit: Some(C_EncryptInit),
    C_Encrypt: Some(C_Encrypt),
    C_EncryptUpdate: Some(C_EncryptUpdate),
    C_EncryptFinal: Some(C_EncryptFinal),
    C_DecryptInit: Some(C_DecryptInit),
    C_Decrypt: Some(C_Decrypt),
    C_DecryptUpdate: Some(C_DecryptUpdate),
    C_DecryptFinal: Some(C_DecryptFinal),
    C_DigestInit: Some(C_DigestInit),
    C_Digest: Some(C_Digest),
    C_DigestUpdate: Some(C_DigestUpdate),
    C_DigestKey: Some(C_DigestKey),
    C_DigestFinal: Some(C_DigestFinal),
    C_SignInit: Some(C_SignInit),
    C_Sign: Some(C_Sign),
    C_SignUpdate: Some(C_SignUpdate),
    C_SignFinal: Some(C_SignFinal),
    C_SignRecoverInit: Some(C_SignRecoverInit),
    C_SignRecover: Some(C_SignRecover),
    C_VerifyInit: Some(C_VerifyInit),
    C_Verify: Some(C_Verify),
    C_VerifyUpdate: Some(C_VerifyUpdate),
    C_VerifyFinal: Some(C_VerifyFinal),
    C_VerifyRecoverInit: Some(C_VerifyRecoverInit),
    C_VerifyRecover: Some(C_VerifyRecover),
    C_DigestEncryptUpdate: Some(C_DigestEncryptUpdate),
    C_DecryptDigestUpdate: Some(C_DecryptDigestUpdate),
    C_SignEncryptUpdate: Some(C_SignEncryptUpdate),
    C_DecryptVerifyUpdate: Some(C_DecryptVerifyUpdate),
    C_GenerateKey: Some(C_GenerateKey),
    C_GenerateKeyPair: Some(C_GenerateKeyPair),
    C_WrapKey: Some(C_WrapKey),
    C_UnwrapKey: Some(C_UnwrapKey),
    C_DeriveKey: Some(C_DeriveKey),
    C_SeedRandom: Some(C_SeedRandom),
    C_GenerateRandom: Some(C_GenerateRandom),
    C_GetFunctionStatus: Some(C_GetFunctionStatus),
    C_CancelFunction: Some(C_CancelFunction),
    C_WaitForSlotEvent: Some(C_WaitForSlotEvent),
};

/// The module's one exported symbol.
#[no_mangle]
pub unsafe extern "C" fn C_GetFunctionList(list: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    entry(|| {
        // Callers only read the table.
        *out(list)? = &FUNCTIONS as *const CK_FUNCTION_LIST as *mut CK_FUNCTION_LIST;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(value: &mut [u8], len: CK_ULONG) -> CK_ATTRIBUTE {
        CK_ATTRIBUTE { type_: CKA_LABEL, pValue: value.as_mut_ptr().cast(), ulValueLen: len }
    }

    #[test]
    fn attribute_values_follow_the_length_protocol() {
        let label = || Attr::Value(b"web".to_vec());
        let mut query = CK_ATTRIBUTE { type_: CKA_LABEL, pValue: std::ptr::null_mut(), ulValueLen: 0 };
        assert_eq!(fill(label(), &mut query), CKR_OK);
        assert_eq!(query.ulValueLen, 3);

        let mut buf = [0u8; 8];
        let mut short = attr(&mut buf, 2);
        assert_eq!(fill(label(), &mut short), CKR_BUFFER_TOO_SMALL);
        assert_eq!(short.ulValueLen, CK_UNAVAILABLE_INFORMATION);
        assert_eq!(buf, [0u8; 8], "nothing is written into a short buffer");

        let mut enough = attr(&mut buf, 8);
        assert_eq!(fill(label(), &mut enough), CKR_OK);
        assert_eq!(enough.ulValueLen, 3);
        assert_eq!(&buf[..3], b"web");

        for (found, rv) in [(Attr::Sensitive, CKR_ATTRIBUTE_SENSITIVE), (Attr::Invalid, CKR_ATTRIBUTE_TYPE_INVALID)] {
            let mut q = CK_ATTRIBUTE { type_: CKA_VALUE, pValue: std::ptr::null_mut(), ulValueLen: 0 };
            assert_eq!(fill(found, &mut q), rv);
            assert_eq!(q.ulValueLen, CK_UNAVAILABLE_INFORMATION);
        }
    }

    #[test]
    fn lists_follow_the_length_protocol() {
        let mut count: CK_ULONG = 0;
        write_list(&[7u64 as CK_ULONG, 8], std::ptr::null_mut(), &mut count).unwrap();
        assert_eq!(count, 2);
        let mut list = [0 as CK_ULONG; 2];
        count = 1;
        assert_eq!(write_list(&[7, 8], list.as_mut_ptr(), &mut count), Err(CKR_BUFFER_TOO_SMALL));
        assert_eq!(count, 2);
        write_list(&[7, 8], list.as_mut_ptr(), &mut count).unwrap();
        assert_eq!(list, [7, 8]);
    }

    fn mechanism<T>(kind: CK_MECHANISM_TYPE, params: Option<&mut T>) -> CK_MECHANISM {
        let (ptr, len) = match params {
            Some(p) => ((p as *mut T).cast(), std::mem::size_of::<T>() as CK_ULONG),
            None => (std::ptr::null_mut(), 0),
        };
        CK_MECHANISM { mechanism: kind, pParameter: ptr, ulParameterLen: len }
    }

    #[test]
    fn pss_parameters_must_match_the_hash() {
        let read = |kind, hash, mgf, salt| {
            let mut p = CK_RSA_PKCS_PSS_PARAMS { hashAlg: hash, mgf, sLen: salt };
            unsafe { read_mechanism(&mechanism(kind, Some(&mut p))) }
        };
        assert_eq!(read(CKM_RSA_PKCS_PSS, CKM_SHA256, CKG_MGF1_SHA256, 32), Ok(Mech::Pss(Hash::Sha256)));
        assert_eq!(read(CKM_SHA384_RSA_PKCS_PSS, CKM_SHA384, CKG_MGF1_SHA384, 48), Ok(Mech::PssHash(Hash::Sha384)));
        for (kind, hash, mgf, salt) in [
            (CKM_RSA_PKCS_PSS, CKM_SHA256, CKG_MGF1_SHA256, 20),
            (CKM_RSA_PKCS_PSS, CKM_SHA256, CKG_MGF1_SHA512, 32),
            (CKM_RSA_PKCS_PSS, CKM_SHA_1, CKG_MGF1_SHA1, 20),
            (CKM_SHA256_RSA_PKCS_PSS, CKM_SHA512, CKG_MGF1_SHA512, 64),
        ] {
            assert_eq!(read(kind, hash, mgf, salt), Err(CKR_MECHANISM_PARAM_INVALID));
        }
        let missing = mechanism::<u8>(CKM_RSA_PKCS_PSS, None);
        assert_eq!(unsafe { read_mechanism(&missing) }, Err(CKR_MECHANISM_PARAM_INVALID));
    }

    #[test]
    fn unknown_mechanisms_and_variants_are_refused() {
        for kind in [CKM_SHA1_RSA_PKCS, CKM_ECDSA_SHA1, CKM_HASH_ML_DSA, CKM_RSA_X_509, CKM_SHA256] {
            assert_eq!(unsafe { read_mechanism(&mechanism::<u8>(kind, None)) }, Err(CKR_MECHANISM_INVALID));
        }
        let mut ctx = *b"ctx";
        let mut ed = CK_EDDSA_PARAMS { phFlag: CK_TRUE, ulContextDataLen: 0, pContextData: std::ptr::null_mut() };
        assert_eq!(unsafe { read_mechanism(&mechanism(CKM_EDDSA, Some(&mut ed))) }, Err(CKR_MECHANISM_PARAM_INVALID));
        ed = CK_EDDSA_PARAMS { phFlag: CK_FALSE, ulContextDataLen: 3, pContextData: ctx.as_mut_ptr() };
        assert_eq!(unsafe { read_mechanism(&mechanism(CKM_EDDSA, Some(&mut ed))) }, Err(CKR_MECHANISM_PARAM_INVALID));
        ed.ulContextDataLen = 0;
        assert_eq!(unsafe { read_mechanism(&mechanism(CKM_EDDSA, Some(&mut ed))) }, Ok(Mech::EdDsa));

        let ml = |hedge, len| {
            let mut long = [0u8; 256];
            let mut p = CK_SIGN_ADDITIONAL_CONTEXT { hedgeVariant: hedge, pContext: long.as_mut_ptr(), ulContextLen: len };
            unsafe { read_mechanism(&mechanism(CKM_ML_DSA, Some(&mut p))) }
        };
        assert_eq!(ml(CKH_DETERMINISTIC_REQUIRED, 255), Ok(Mech::MlDsa(vec![0; 255])));
        assert_eq!(ml(CKH_HEDGE_PREFERRED, 0), Ok(Mech::MlDsa(Vec::new())));
        assert_eq!(ml(CKH_HEDGE_REQUIRED, 0), Err(CKR_MECHANISM_PARAM_INVALID));
        assert_eq!(ml(CKH_HEDGE_PREFERRED, 256), Err(CKR_MECHANISM_PARAM_INVALID));
        let mut wrong_size = [0u8; 4];
        let bad = CK_MECHANISM { mechanism: CKM_ECDSA, pParameter: wrong_size.as_mut_ptr().cast(), ulParameterLen: 4 };
        assert_eq!(unsafe { read_mechanism(&bad) }, Err(CKR_MECHANISM_PARAM_INVALID));
    }
}
