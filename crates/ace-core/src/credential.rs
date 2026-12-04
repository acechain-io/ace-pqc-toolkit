// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

use std::env::VarError;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::error::Error;

const MAX_CRED: usize = 4096;

/// Credential bytes for this process.
///
/// `ACE_CRED_SOURCE` accepts:
/// - `env:NAME`, `file:PATH`, and `fd:N`
/// - `tpm2:HANDLE,SALT,NAME` or `tpm2:HANDLE,SALT,NAME,pcr:SELECTION`, the
///   sealed object HANDLE read through an encrypted session (see `tpm2_unseal`)
/// - `exec:/PROGRAM`, the standard output of a program run without arguments
///   or a shell, for example one that decrypts the credential with a KMS
///
/// One trailing newline is removed, except for `env:`.
/// If the variable is unset, `ACE_PASSPHRASE` is used.
///
/// `tpm2:` and `exec:` wait for a child process. A host that reaps every child
/// itself, such as the nginx master, makes that wait fail and the load with it.
/// Use them with `aced` and `ace`.
pub fn load_process_credential() -> Result<Zeroizing<Vec<u8>>, Error> {
    load("ACE_CRED_SOURCE", "ACE_PASSPHRASE")
}

/// Replacement credential for a rotation: `ACE_CRED_SOURCE_NEW`, with the same
/// syntax as `ACE_CRED_SOURCE`, or `ACE_PASSPHRASE_NEW`.
pub fn load_new_credential() -> Result<Zeroizing<Vec<u8>>, Error> {
    load("ACE_CRED_SOURCE_NEW", "ACE_PASSPHRASE_NEW")
}

fn load(source: &str, passphrase: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    match std::env::var(source) {
        Ok(spec) => parse_source(&spec),
        // Set but not UTF-8: an error, not a reason to use another credential.
        Err(VarError::NotUnicode(_)) => Err(Error::InvalidArg),
        Err(VarError::NotPresent) => match std::env::var(passphrase) {
            Ok(value) => non_empty(value.into_bytes()),
            Err(_) => Err(Error::InvalidArg),
        },
    }
}

fn parse_source(spec: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    if let Some(name) = spec.strip_prefix("env:") {
        if name.is_empty() || name.contains('=') || name.contains('\0') {
            return Err(Error::InvalidArg);
        }
        let value = std::env::var(name).map_err(|_| Error::InvalidArg)?;
        return non_empty(value.into_bytes());
    }
    if let Some(path) = spec.strip_prefix("file:") {
        let file = std::fs::File::open(path).map_err(|_| Error::InvalidArg)?;
        return read_credential(file);
    }
    if let Some(fd) = spec.strip_prefix("fd:") {
        let fd: i32 = fd.parse().map_err(|_| Error::InvalidArg)?;
        if fd < 0 {
            return Err(Error::InvalidArg);
        }
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        let result = read_credential(&mut file);
        std::mem::forget(file);
        // Programs this process starts must not inherit it and read it again.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(Error::InvalidArg);
        }
        return result;
    }
    if let Some(object) = spec.strip_prefix("tpm2:") {
        return tpm2_unseal(object);
    }
    if let Some(program) = spec.strip_prefix("exec:") {
        if !Path::new(program).is_absolute() {
            return Err(Error::InvalidArg);
        }
        return run_credential(command(program));
    }
    Err(Error::InvalidArg)
}

fn read_credential(source: impl Read) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Room for the whole bounded read, so the buffer never moves: a moved
    // buffer is freed by the allocator with the credential still in it.
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_CRED + 1));
    source
        .take(MAX_CRED as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Error::InvalidArg)?;
    if buf.len() > MAX_CRED {
        return Err(Error::InvalidArg);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.is_empty() {
        return Err(Error::InvalidArg);
    }
    Ok(buf)
}

/// A child process that does not receive the secrets this process was given
/// in variables.
fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    for name in ["ACE_PASSPHRASE", "ACE_PASSPHRASE_NEW", "ACE_MNEMONIC"] {
        command.env_remove(name);
    }
    for source in ["ACE_CRED_SOURCE", "ACE_CRED_SOURCE_NEW"] {
        if let Ok(spec) = std::env::var(source) {
            if let Some(name) = spec.strip_prefix("env:") {
                command.env_remove(name);
            }
        }
    }
    command.stdin(Stdio::null());
    command
}

/// Reads sealed object HANDLE through a session salted with the persistent
/// key SALT and with response encryption on. Otherwise the credential crosses
/// the bus to a discrete TPM in clear, where a probe on the bus can read it.
/// `tpm2_startauthsession` checks that SALT has the name stored in the file
/// NAME, so a device on the bus cannot substitute a key of its own. The
/// sealed object takes no password, which would cross the bus in clear too.
fn tpm2_unseal(object: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut parts = object.splitn(4, ',');
    let (Some(handle), Some(salt), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Error::InvalidArg);
    };
    let pcr = match parts.next() {
        None => None,
        Some(auth) => {
            let selection = auth.strip_prefix("pcr:").ok_or(Error::InvalidArg)?;
            let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | ',' | '+');
            if !selection.starts_with(|c: char| c.is_ascii_alphabetic()) || !selection.chars().all(valid) {
                return Err(Error::InvalidArg);
            }
            Some(selection)
        }
    };
    if !persistent(handle) || !persistent(salt) || !Path::new(name).is_absolute() {
        return Err(Error::InvalidArg);
    }
    // Dropped last: termination signals wait until the session is flushed
    // and its directory, which holds the session key, is removed.
    let held = HoldSignals::new();
    let dir = PrivateDir::new()?;
    let session = dir.0.join("session.ctx");
    let session = session.to_str().ok_or(Error::InvalidArg)?;
    let kind = if pcr.is_some() { "--policy-session" } else { "--hmac-session" };
    tpm2_tool(&held, &["tpm2_startauthsession", kind, "-S", session, "-c", salt, "-n", name])?;
    let result = (|| {
        tpm2_tool(&held, &["tpm2_sessionconfig", session, "--enable-encrypt"])?;
        if let Some(selection) = pcr {
            tpm2_tool(&held, &["tpm2_policypcr", "-S", session, "-l", selection])?;
        }
        let mut unseal = held.command("tpm2_unseal");
        unseal.args(["-c", handle, "-p", &format!("session:{session}")]);
        run_credential(unseal)
    })();
    let _ = tpm2_tool(&held, &["tpm2_flushcontext", session]);
    result
}

/// Blocks SIGINT, SIGTERM, SIGHUP and SIGQUIT for this thread until dropped;
/// a signal that arrives meanwhile is delivered then. Children get the mask
/// this process had before.
struct HoldSignals(libc::sigset_t);

impl HoldSignals {
    fn new() -> Self {
        unsafe {
            let mut held: libc::sigset_t = std::mem::zeroed();
            let mut before: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut held);
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
                libc::sigaddset(&mut held, signal);
            }
            libc::pthread_sigmask(libc::SIG_BLOCK, &held, &mut before);
            Self(before)
        }
    }

    fn command(&self, program: &str) -> Command {
        use std::os::unix::process::CommandExt;
        let before = self.0;
        let mut command = command(program);
        // Only sigprocmask runs between fork and exec, which is safe there.
        unsafe {
            command.pre_exec(move || {
                libc::sigprocmask(libc::SIG_SETMASK, &before, std::ptr::null_mut());
                Ok(())
            });
        }
        command
    }
}

impl Drop for HoldSignals {
    fn drop(&mut self) {
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
    }
}

fn persistent(handle: &str) -> bool {
    handle.len() == 10
        && handle.starts_with("0x81")
        && handle[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn tpm2_tool(held: &HoldSignals, args: &[&str]) -> Result<(), Error> {
    let status = held
        .command(args[0])
        .args(&args[1..])
        .stdout(Stdio::null())
        .status()
        .map_err(|_| Error::InvalidArg)?;
    if !status.success() {
        return Err(Error::InvalidArg);
    }
    Ok(())
}

/// A new directory only this user can enter, removed on drop. It holds the
/// session context, which includes the session key.
struct PrivateDir(std::path::PathBuf);

impl PrivateDir {
    fn new() -> Result<Self, Error> {
        use std::os::unix::fs::DirBuilderExt;
        let mut name = [0u8; 16];
        getrandom::getrandom(&mut name).map_err(|_| Error::Internal)?;
        let name: String = name.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("ace-tpm2-{name}"));
        // Fails if the path exists, so nobody else can have prepared it.
        std::fs::DirBuilder::new().mode(0o700).create(&path).map_err(|_| Error::Internal)?;
        Ok(Self(path))
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Output counts only if the program also exits successfully.
fn run_credential(mut command: Command) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut child = command
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| Error::InvalidArg)?;
    let result = read_credential(child.stdout.take().ok_or(Error::Internal)?);
    let status = child.wait().map_err(|_| Error::InvalidArg)?;
    if !status.success() {
        return Err(Error::InvalidArg);
    }
    result
}

fn non_empty(bytes: Vec<u8>) -> Result<Zeroizing<Vec<u8>>, Error> {
    if bytes.is_empty() {
        return Err(Error::InvalidArg);
    }
    Ok(Zeroizing::new(bytes))
}

#[cfg(unix)]
use std::os::fd::FromRawFd;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn run_script(name: &str, body: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let path = std::env::temp_dir().join(format!("ace-cred-{name}-{}", std::process::id()));
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let result = parse_source(&format!("exec:{}", path.display()));
        std::fs::remove_file(&path).unwrap();
        result
    }

    #[test]
    fn exec_output_is_the_credential() {
        assert_eq!(*run_script("ok", "echo secret").unwrap(), b"secret");
        assert_eq!(*run_script("noargs", "echo \"n=$#\"").unwrap(), b"n=0");
    }

    #[test]
    fn exec_failures_are_rejected() {
        assert!(run_script("status", "echo secret; exit 1").is_err());
        assert!(run_script("empty", "exit 0").is_err());
        assert!(run_script("long", "head -c 5000 /dev/zero").is_err());
        assert!(parse_source("exec:/nonexistent/program").is_err());
        assert!(parse_source("exec:relative").is_err());
        assert!(parse_source("exec:/bin/echo secret").is_err());
    }

    #[test]
    fn an_fd_credential_is_not_inherited_by_children() {
        let path = std::env::temp_dir().join(format!("ace-cred-fd-{}", std::process::id()));
        std::fs::write(&path, b"fd-credential").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let fd = std::os::fd::IntoRawFd::into_raw_fd(file);
        // Clear the close-on-exec flag std sets, as for a descriptor passed in by a parent.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        assert_eq!(*parse_source(&format!("fd:{fd}")).unwrap(), b"fd-credential");
        let inherited = Command::new("/bin/sh")
            .args(["-c", &format!("[ -e /dev/fd/{fd} ]")])
            .status()
            .unwrap()
            .success();
        unsafe { libc::close(fd) };
        assert!(!inherited, "a child can still open the credential descriptor");
    }

    #[test]
    fn malformed_tpm2_sources_are_rejected() {
        for spec in [
            "tpm2:",
            "tpm2:object.ctx",
            "tpm2:--help",
            "tpm2:0x81000002",
            "tpm2:0x81000002,0x81000001",
            "tpm2:0x81000002,0x81000001,srk.name",
            "tpm2:0x81000002,0x81000001,-n",
            "tpm2:0x8100000g,0x81000001,/srk.name",
            "tpm2:0x80000002,0x81000001,/srk.name",
            "tpm2:0x81000002,0x810000011,/srk.name",
            "tpm2:0x81000002,0x81000001,/srk.name,",
            "tpm2:0x81000002,0x81000001,/srk.name,password",
            "tpm2:0x81000002,0x81000001,/srk.name,file:/pw",
            "tpm2:0x81000002,0x81000001,/srk.name,session:/s.ctx",
            "tpm2:0x81000002,0x81000001,/srk.name,pcr:",
            "tpm2:0x81000002,0x81000001,/srk.name,pcr:-x",
            "tpm2:0x81000002,0x81000001,/srk.name,pcr:sha256:7 -x",
        ] {
            assert!(parse_source(spec).is_err(), "{spec}");
        }
    }
}
