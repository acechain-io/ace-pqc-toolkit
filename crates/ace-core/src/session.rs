// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

use zeroize::Zeroize;

use crate::error::Error;

/// The 32-byte REV alone on one locked OS page. Locks and dump exclusions
/// apply to whole pages, so sharing one would let another session's drop
/// unlock this REV. The rest of the page stays zero.
pub struct Session {
    page: *mut u8,
    len: usize,
    locked: bool,
}

unsafe impl Send for Session {}
// The page is written only by `from_rev` and `drop`; shared access only reads.
unsafe impl Sync for Session {}

impl Session {
    pub fn from_rev(rev: &[u8; 32]) -> Result<Self, Error> {
        let len = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let len = usize::try_from(len).map_err(|_| Error::Internal)?;
        let mut page: *mut libc::c_void = std::ptr::null_mut();
        let rc = unsafe { libc::posix_memalign(&mut page, len, len) };
        if rc != 0 || page.is_null() {
            return Err(Error::Internal);
        }
        let page = page as *mut u8;
        unsafe {
            std::ptr::write_bytes(page, 0, len);
            std::ptr::copy_nonoverlapping(rev.as_ptr(), page, 32);
        }
        let locked = unsafe { libc::mlock(page as *const libc::c_void, len) } == 0;
        if !locked && mlock_required() {
            unsafe {
                wipe(page, len);
                libc::free(page as *mut libc::c_void);
            }
            return Err(Error::MemlockFailed);
        }
        #[cfg(target_os = "linux")]
        unsafe {
            libc::madvise(page as *mut libc::c_void, len, libc::MADV_DONTDUMP);
        }
        Ok(Self { page, len, locked })
    }

    /// A session whose REV `fill` writes straight into the locked page, so
    /// that REV is never held anywhere else.
    pub(crate) fn fill(fill: impl FnOnce(&mut [u8; 32]) -> Result<(), Error>) -> Result<Self, Error> {
        let session = Self::from_rev(&[0u8; 32])?;
        // The page is not shared yet; drop wipes it if `fill` fails.
        fill(unsafe { &mut *(session.page as *mut [u8; 32]) })?;
        Ok(session)
    }

    pub fn rev(&self) -> &[u8; 32] {
        unsafe { &*(self.page as *const [u8; 32]) }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            wipe(self.page, self.len);
            if self.locked {
                libc::munlock(self.page as *const libc::c_void, self.len);
            }
            libc::free(self.page as *mut libc::c_void);
        }
    }
}

fn wipe(page: *mut u8, len: usize) {
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(page, len);
        bytes.zeroize();
    }
}

pub fn mlock_required() -> bool {
    match std::env::var("ACE_MLOCK_REQUIRED") {
        Ok(v) => v != "0",
        Err(_) => true,
    }
}

pub fn harden_process() {
    // No core file on any Unix; on Linux, no ptrace by the same user either.
    unsafe {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
    }
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_never_share_an_os_page() {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let sessions: Vec<_> = (0..16).map(|_| Session::from_rev(&[7; 32]).unwrap()).collect();
        let mut pages: Vec<_> = sessions.iter().map(|s| s.page as usize / page).collect();
        pages.sort_unstable();
        pages.dedup();
        assert_eq!(pages.len(), sessions.len());
    }
}
