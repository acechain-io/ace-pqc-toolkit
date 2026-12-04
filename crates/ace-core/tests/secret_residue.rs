// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! Secrets must not stay behind in memory that is freed, or in stack frames
//! that have returned. A spy allocator sees every heap block as it is freed,
//! including the old block of a realloc that moved, which libc frees without
//! wiping. This file is its own test binary because of the global allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

static ARMED: AtomicBool = AtomicBool::new(false);
static NEEDLE: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static HITS: Mutex<usize> = Mutex::new(0);

fn holds_needle(block: &[u8]) -> bool {
    let needle = NEEDLE.lock().unwrap();
    !needle.is_empty() && block.windows(needle.len()).any(|w| w == needle.as_slice())
}

struct Spy;

unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.swap(false, Ordering::SeqCst) {
            if holds_needle(std::slice::from_raw_parts(ptr, layout.size())) {
                *HITS.lock().unwrap() += 1;
            }
            ARMED.store(true, Ordering::SeqCst);
        }
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let mut held = false;
        if ARMED.swap(false, Ordering::SeqCst) {
            held = holds_needle(std::slice::from_raw_parts(ptr, layout.size()));
            ARMED.store(true, Ordering::SeqCst);
        }
        let moved = System.realloc(ptr, layout, new_size);
        if held && moved != ptr {
            *HITS.lock().unwrap() += 1;
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Spy = Spy;

/// Freed heap blocks that held `needle` while `f` ran.
fn freed_with(needle: &[u8], f: impl FnOnce()) -> usize {
    *NEEDLE.lock().unwrap() = needle.to_vec();
    *HITS.lock().unwrap() = 0;
    ARMED.store(true, Ordering::SeqCst);
    f();
    ARMED.store(false, Ordering::SeqCst);
    let hits = *HITS.lock().unwrap();
    NEEDLE.lock().unwrap().clear();
    hits
}

/// One test, so that the environment and the spy are not shared between threads.
/// The unsealing part follows the heap part because both set ACE_CRED_SOURCE.
#[test]
fn secrets_do_not_outlive_their_use() {
    let dir = std::env::temp_dir().join(format!("ace-residue-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut credential = b"CREDMARK-7f3".to_vec();
    while credential.len() < 300 {
        credential.extend_from_slice(b"-secret-credential-bytes");
    }
    let file = dir.join("credential");
    std::fs::write(&file, &credential).unwrap();
    let script = dir.join("credential.sh");
    std::fs::write(&script, format!("#!/bin/sh\ncat {}\n", file.display())).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    for source in [format!("file:{}", file.display()), format!("exec:{}", script.display())] {
        std::env::set_var("ACE_CRED_SOURCE", &source);
        let hits = freed_with(&credential[..12], || {
            let loaded = ace_core::load_process_credential().unwrap();
            assert_eq!(loaded.as_slice(), credential.as_slice());
        });
        assert_eq!(hits, 0, "{source}: freed heap blocks still hold the credential");
    }
    std::env::remove_var("ACE_CRED_SOURCE");

    // The P-256 scalar, (OKM mod (n - 1)) + 1, as ACE-GF derives it.
    let rev = [0x5au8; 32];
    let scalar = {
        use crypto_bigint::{NonZero, U256, U384};
        let okm = ace_core::derive(&rev, ace_core::AlgId::P256, "signing", 0).unwrap();
        let n_minus_1 = NonZero::<U256>::new_unwrap(U256::from_be_hex(
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550",
        ));
        U384::from_be_slice(&okm).rem(&n_minus_1).wrapping_add(&U256::ONE).to_be_bytes().as_ref().to_vec()
    };
    let session = ace_core::Session::from_rev(&rev).unwrap();
    let wrapping = include_bytes!("data/rsa3072.spki.der");
    let hits = freed_with(&scalar, || {
        ace_core::wrap_for_import(&session, ace_core::Alg::P256, "signing", 0, wrapping).unwrap();
    });
    assert_eq!(hits, 0, "freed heap blocks still hold the P-256 private scalar");

    // Unsealing a file, as aced and ace do, leaves no copy of REV behind.
    let rev: [u8; 32] = core::array::from_fn(|i| 0xa0 ^ i as u8);
    let sa = ace_core::seal_known(ace_core::Profile::Mobile, 0, b"stack-credential", &[9; 16], &rev).unwrap();
    let path = dir.join("identity.sa");
    std::fs::write(&path, sa.to_pem()).unwrap();
    std::env::set_var("ACE_CRED_SOURCE", "env:ACE_RESIDUE_CREDENTIAL");
    std::env::set_var("ACE_RESIDUE_CREDENTIAL", "stack-credential");
    // A fresh thread, whose stack nothing else has used.
    std::thread::Builder::new()
        .stack_size(4 << 20)
        .spawn(move || {
            scrub();
            assert!(find_in_dead_stack(&rev).is_empty(), "REV on the stack before unsealing");
            scrub();
            let session = deeper(|| ace_core::unseal_file(&path).unwrap());
            let found = find_in_dead_stack(&rev);
            assert_eq!(session.rev(), &rev);
            assert!(found.is_empty(), "REV left on the stack at offsets {found:?}");
        })
        .unwrap()
        .join()
        .unwrap();
    std::env::remove_var("ACE_CRED_SOURCE");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[inline(never)]
fn scrub() {
    let mut buf = [0u8; 768 * 1024];
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

/// Offsets of `needle` in the stack below this frame, where returned callees
/// left their frames.
#[inline(never)]
fn find_in_dead_stack(needle: &[u8]) -> Vec<usize> {
    let mut buf = std::mem::MaybeUninit::<[u8; 512 * 1024]>::uninit();
    let base = buf.as_mut_ptr() as *const u8;
    let len = 512 * 1024;
    (0..=len - needle.len())
        .filter(|&i| (0..needle.len()).all(|j| unsafe { std::ptr::read_volatile(base.add(i + j)) } == needle[j]))
        .collect()
}

/// Runs `f` 64 KiB deeper than the caller, inside the region the scan reads.
#[inline(never)]
fn deeper<T>(f: impl FnOnce() -> T) -> T {
    let mut pad = [0u8; 64 * 1024];
    unsafe { std::ptr::write_volatile(&mut pad[0], 1) };
    let out = f();
    unsafe { std::ptr::read_volatile(&pad[0]) };
    out
}
