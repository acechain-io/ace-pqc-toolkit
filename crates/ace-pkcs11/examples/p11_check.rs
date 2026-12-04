// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! Test helper for tests/pkcs11/test_pkcs11.sh: what pkcs11-tool cannot do.
//! It loads the built module and drives it through its function list.
//!
//! usage: p11_check MODULE value LABEL          hex CKA_VALUE of the public key
//!        p11_check MODULE mldsa LABEL CONTEXT  sign stdin with CKM_ML_DSA to stdout
//!        p11_check MODULE checks EC_LABEL ML_DSA_LABEL

use std::io::{Read, Write};
use std::ptr::null_mut;

use cryptoki_sys::*;

struct P11(&'static CK_FUNCTION_LIST);

macro_rules! call {
    ($p:expr, $f:ident($($arg:expr),*)) => {
        unsafe { ($p.0.$f.unwrap())($($arg),*) }
    };
}

fn ok(rv: CK_RV, what: &str) {
    assert_eq!(rv, CKR_OK, "{what}: 0x{rv:x}");
}

impl P11 {
    fn load(path: &str) -> Self {
        let lib = Box::leak(Box::new(unsafe { libloading::Library::new(path) }.expect("load module")));
        let get: libloading::Symbol<unsafe extern "C" fn(*mut *mut CK_FUNCTION_LIST) -> CK_RV> =
            unsafe { lib.get(b"C_GetFunctionList") }.expect("C_GetFunctionList");
        let mut list = null_mut();
        ok(unsafe { get(&mut list) }, "C_GetFunctionList");
        let p = P11(unsafe { &*list });
        ok(call!(p, C_Initialize(null_mut())), "C_Initialize");
        p
    }

    fn session(&self) -> CK_SESSION_HANDLE {
        let mut session = 0;
        ok(call!(self, C_OpenSession(0, CKF_SERIAL_SESSION, null_mut(), None, &mut session)), "C_OpenSession");
        session
    }

    fn find(&self, session: CK_SESSION_HANDLE, class: CK_OBJECT_CLASS, label: &str) -> CK_OBJECT_HANDLE {
        let mut class = class;
        let mut label = label.as_bytes().to_vec();
        let mut template = [
            CK_ATTRIBUTE { type_: CKA_CLASS, pValue: (&mut class as *mut CK_ULONG).cast(), ulValueLen: size_of::<CK_ULONG>() as CK_ULONG },
            CK_ATTRIBUTE { type_: CKA_LABEL, pValue: label.as_mut_ptr().cast(), ulValueLen: label.len() as CK_ULONG },
        ];
        ok(call!(self, C_FindObjectsInit(session, template.as_mut_ptr(), 2)), "C_FindObjectsInit");
        let mut found = [0; 2];
        let mut count = 0;
        ok(call!(self, C_FindObjects(session, found.as_mut_ptr(), 2, &mut count)), "C_FindObjects");
        ok(call!(self, C_FindObjectsFinal(session)), "C_FindObjectsFinal");
        assert_eq!(count, 1, "objects labelled {}", String::from_utf8_lossy(&label));
        found[0]
    }

    /// Queries the length, then reads the value.
    fn attribute(&self, session: CK_SESSION_HANDLE, object: CK_OBJECT_HANDLE, kind: CK_ATTRIBUTE_TYPE) -> Result<Vec<u8>, CK_RV> {
        let mut attr = CK_ATTRIBUTE { type_: kind, pValue: null_mut(), ulValueLen: 0 };
        let rv = call!(self, C_GetAttributeValue(session, object, &mut attr, 1));
        if rv != CKR_OK {
            assert_eq!(attr.ulValueLen, CK_UNAVAILABLE_INFORMATION);
            return Err(rv);
        }
        let mut value = vec![0u8; attr.ulValueLen as usize];
        attr.pValue = value.as_mut_ptr().cast();
        ok(call!(self, C_GetAttributeValue(session, object, &mut attr, 1)), "C_GetAttributeValue");
        Ok(value)
    }

    fn sign(&self, session: CK_SESSION_HANDLE, key: CK_OBJECT_HANDLE, mechanism: &mut CK_MECHANISM, data: &[u8]) -> Result<Vec<u8>, CK_RV> {
        let rv = call!(self, C_SignInit(session, mechanism, key));
        if rv != CKR_OK {
            return Err(rv);
        }
        let mut data = data.to_vec();
        let mut len = 0;
        ok(call!(self, C_Sign(session, data.as_mut_ptr(), data.len() as CK_ULONG, null_mut(), &mut len)), "length query");
        let mut signature = vec![0u8; len as usize];
        let rv = call!(self, C_Sign(session, data.as_mut_ptr(), data.len() as CK_ULONG, signature.as_mut_ptr(), &mut len));
        if rv != CKR_OK {
            return Err(rv);
        }
        signature.truncate(len as usize);
        Ok(signature)
    }
}

fn ml_dsa(context: &mut [u8], hedge: CK_HEDGE_TYPE) -> (CK_MECHANISM, Box<CK_SIGN_ADDITIONAL_CONTEXT>) {
    let mut params = Box::new(CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: hedge,
        pContext: context.as_mut_ptr(),
        ulContextLen: context.len() as CK_ULONG,
    });
    let mechanism = CK_MECHANISM {
        mechanism: CKM_ML_DSA,
        pParameter: (&mut *params as *mut CK_SIGN_ADDITIONAL_CONTEXT).cast(),
        ulParameterLen: size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() as CK_ULONG,
    };
    (mechanism, params)
}

fn plain(kind: CK_MECHANISM_TYPE) -> CK_MECHANISM {
    CK_MECHANISM { mechanism: kind, pParameter: null_mut(), ulParameterLen: 0 }
}

fn checks(p: &P11, ec: &str, pq: &str) {
    let s = p.session();
    let ec_private = p.find(s, CKO_PRIVATE_KEY, ec);
    let ec_public = p.find(s, CKO_PUBLIC_KEY, ec);
    let pq_private = p.find(s, CKO_PRIVATE_KEY, pq);

    // Private values are sensitive; unknown attributes are invalid.
    assert_eq!(p.attribute(s, pq_private, CKA_VALUE), Err(CKR_ATTRIBUTE_SENSITIVE));
    assert_eq!(p.attribute(s, ec_private, CKA_VALUE), Err(CKR_ATTRIBUTE_SENSITIVE));
    assert_eq!(p.attribute(s, ec_public, CKA_MODULUS), Err(CKR_ATTRIBUTE_TYPE_INVALID));
    assert_eq!(p.attribute(s, ec_private, CKA_EXTRACTABLE), Ok(vec![CK_FALSE]));

    // A buffer one byte short gets CKR_BUFFER_TOO_SMALL, and the others
    // in the same call are still filled.
    let point = p.attribute(s, ec_public, CKA_EC_POINT).unwrap();
    let mut short = vec![0u8; point.len() - 1];
    let mut label = [0u8; 64];
    let mut template = [
        CK_ATTRIBUTE { type_: CKA_EC_POINT, pValue: short.as_mut_ptr().cast(), ulValueLen: short.len() as CK_ULONG },
        CK_ATTRIBUTE { type_: CKA_LABEL, pValue: label.as_mut_ptr().cast(), ulValueLen: 64 },
    ];
    assert_eq!(call!(p, C_GetAttributeValue(s, ec_public, template.as_mut_ptr(), 2)), CKR_BUFFER_TOO_SMALL);
    assert_eq!(template[0].ulValueLen, CK_UNAVAILABLE_INFORMATION);
    assert_eq!(&label[..template[1].ulValueLen as usize], ec.as_bytes());

    // A too small signature buffer keeps the operation; the retry signs.
    let digest = [9u8; 32];
    ok(call!(p, C_SignInit(s, &mut plain(CKM_ECDSA), ec_private)), "C_SignInit");
    let mut sig = [0u8; 64];
    let mut len: CK_ULONG = 10;
    let mut data = digest;
    assert_eq!(call!(p, C_Sign(s, data.as_mut_ptr(), 32, sig.as_mut_ptr(), &mut len)), CKR_BUFFER_TOO_SMALL);
    assert_eq!(len, 64);
    ok(call!(p, C_Sign(s, data.as_mut_ptr(), 32, sig.as_mut_ptr(), &mut len)), "C_Sign after retry");
    assert_eq!(call!(p, C_Sign(s, data.as_mut_ptr(), 32, sig.as_mut_ptr(), &mut len)), CKR_OPERATION_NOT_INITIALIZED);

    // Refusals.
    assert_eq!(p.sign(s, ec_public, &mut plain(CKM_ECDSA), &digest), Err(CKR_KEY_FUNCTION_NOT_PERMITTED));
    assert_eq!(p.sign(s, ec_private, &mut plain(CKM_EDDSA), b"m"), Err(CKR_KEY_TYPE_INCONSISTENT));
    assert_eq!(p.sign(s, ec_private, &mut plain(CKM_ECDSA_SHA1), b"m"), Err(CKR_MECHANISM_INVALID));
    assert_eq!(p.sign(s, ec_private, &mut plain(CKM_ECDSA), &[9u8; 20]), Err(CKR_DATA_LEN_RANGE));
    let (mut hedged, _params) = ml_dsa(&mut [], CKH_HEDGE_REQUIRED);
    assert_eq!(p.sign(s, pq_private, &mut hedged, b"m"), Err(CKR_MECHANISM_PARAM_INVALID));
    ok(call!(p, C_SignInit(s, &mut plain(CKM_ECDSA), ec_private)), "C_SignInit");
    let mut huge = vec![0u8; (1 << 20) + 1];
    assert_eq!(call!(p, C_SignUpdate(s, huge.as_mut_ptr(), huge.len() as CK_ULONG)), CKR_DATA_LEN_RANGE);
    assert_eq!(call!(p, C_SignFinal(s, null_mut(), &mut len)), CKR_OPERATION_NOT_INITIALIZED, "a failed update ends the operation");

    // Multi-part ML-DSA equals single-part.
    let mut context = *b"ace";
    let (mut mech, _params) = ml_dsa(&mut context, CKH_DETERMINISTIC_REQUIRED);
    let single = p.sign(s, pq_private, &mut mech, b"multi part").unwrap();
    ok(call!(p, C_SignInit(s, &mut mech, pq_private)), "C_SignInit");
    for part in [&b"multi "[..], b"part"] {
        let mut part = part.to_vec();
        ok(call!(p, C_SignUpdate(s, part.as_mut_ptr(), part.len() as CK_ULONG)), "C_SignUpdate");
    }
    let mut multi = vec![0u8; single.len()];
    let mut len = multi.len() as CK_ULONG;
    ok(call!(p, C_SignFinal(s, multi.as_mut_ptr(), &mut len)), "C_SignFinal");
    assert_eq!(multi, single);

    // Any PIN logs in; no login is needed to sign.
    let mut pin = *b"anything";
    ok(call!(p, C_Login(s, CKU_USER, pin.as_mut_ptr(), 8)), "C_Login");
    assert_eq!(call!(p, C_Login(s, CKU_USER, null_mut(), 0)), CKR_USER_ALREADY_LOGGED_IN);
    ok(call!(p, C_Logout(s)), "C_Logout");
    assert_eq!(call!(p, C_Initialize(null_mut())), CKR_CRYPTOKI_ALREADY_INITIALIZED);
    assert_eq!(call!(p, C_GenerateRandom(s, data.as_mut_ptr(), 32)), CKR_FUNCTION_NOT_SUPPORTED);

    // Sessions on several threads sign at once.
    std::thread::scope(|scope| {
        for t in 0..8u8 {
            scope.spawn(move || {
                let s = p.session();
                for _ in 0..5 {
                    assert_eq!(p.sign(s, ec_private, &mut plain(CKM_ECDSA), &[t; 32]).unwrap().len(), 64);
                }
                ok(call!(p, C_CloseSession(s)), "C_CloseSession");
            });
        }
    });
    ok(call!(p, C_CloseSession(s)), "C_CloseSession");
    ok(call!(p, C_Finalize(null_mut())), "C_Finalize");
    assert_eq!(call!(p, C_OpenSession(0, CKF_SERIAL_SESSION, null_mut(), None, &mut 0)), CKR_CRYPTOKI_NOT_INITIALIZED);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let p = P11::load(&args[1]);
    match (args[2].as_str(), &args[3..]) {
        ("value", [label]) => {
            let s = p.session();
            let value = p.attribute(s, p.find(s, CKO_PUBLIC_KEY, label), CKA_VALUE).unwrap();
            println!("{}", value.iter().map(|b| format!("{b:02x}")).collect::<String>());
        }
        ("mldsa", [label, context]) => {
            let s = p.session();
            let mut message = Vec::new();
            std::io::stdin().read_to_end(&mut message).unwrap();
            let mut context = context.as_bytes().to_vec();
            let (mut mech, _params) = ml_dsa(&mut context, CKH_HEDGE_PREFERRED);
            match p.sign(s, p.find(s, CKO_PRIVATE_KEY, label), &mut mech, &message) {
                Ok(signature) => std::io::stdout().write_all(&signature).unwrap(),
                Err(rv) => {
                    eprintln!("p11_check: C_Sign: 0x{rv:x}");
                    std::process::exit(1);
                }
            }
        }
        ("checks", [ec, pq]) => {
            checks(&p, ec, pq);
            println!("checks ok");
        }
        _ => panic!("usage: p11_check MODULE value LABEL | mldsa LABEL CONTEXT | checks EC_LABEL ML_DSA_LABEL"),
    }
}
