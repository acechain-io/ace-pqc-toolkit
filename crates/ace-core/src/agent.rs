// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! Wire protocol shared by `aced` and its clients, and the client itself.
//!
//! One connection carries one request and one reply. A connection is never
//! kept across calls, so a forked worker does not share its parent's stream
//! and `aced` sees the credentials of the process that makes the call.
//!
//! Every frame is `BE32(len) || body`, with `len` at most `MAX_FRAME`.
//!
//! Request body: `version(1) || op(1) || BE64(index)`, then `id`, `alg`,
//! `domain`, `ctx`, and `data`, each as `BE32(len) || bytes`.
//! Reply body: `status(1) || payload`. Status 0 is success.
//!
//! Over vsock, where no kernel reports who the caller is, `aced` first sends
//! a frame of `CHALLENGE_LEN` random bytes. The caller answers with
//! `AUTH_VERSION(1) || public key || signature || request body`, signed with
//! its ML-DSA-65 key over `challenge || request body` in context
//! `ACE-AGENT-AUTH-V1`. A signature therefore holds for one connection only.
//! Replies are not signed: the host can withhold or change them, but cannot
//! make `aced` act for a key it does not hold.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::alg::Alg;
use crate::error::Error;
use crate::file::create_artifact;
use crate::ops::{kem_decapsulate, public_key, sign, sign_digest, verify, x25519_agree};
use crate::session::Session;

pub const MAX_FRAME: usize = 1 << 20;
/// Limit for a whole exchange, not for a single read or write.
pub const IO_TIMEOUT: Duration = Duration::from_secs(2);

const VERSION: u8 = 1;

pub const CHALLENGE_LEN: usize = 32;
const AUTH_VERSION: u8 = 1;
const AUTH_CTX: &[u8] = b"ACE-AGENT-AUTH-V1";
const CALLER_PK_LEN: usize = 1952;
const CALLER_SIG_LEN: usize = 3309;
/// Context of a signed `aced` policy: such a signature is never a caller's
/// authentication, nor the other way round.
const POLICY_CTX: &[u8] = b"ACE-ACED-POLICY-V1";

/// Reply status N is `STATUS[N - 1]`, and `status` gives N. Append only.
const STATUS: [Error; 9] = [
    Error::InvalidArg,
    Error::InvalidMagic,
    Error::AuthFailed,
    Error::UnsupportedAlg,
    Error::BufferTooSmall,
    Error::MemlockFailed,
    Error::Internal,
    Error::Denied,
    Error::Agent,
];

/// The reply status of an error: never 0, which is success. A match rather
/// than a search of `STATUS`, so that a new error does not compile until it
/// has a status.
fn status(err: Error) -> u8 {
    match err {
        Error::InvalidArg => 1,
        Error::InvalidMagic => 2,
        Error::AuthFailed => 3,
        Error::UnsupportedAlg => 4,
        Error::BufferTooSmall => 5,
        Error::MemlockFailed => 6,
        Error::Internal => 7,
        Error::Denied => 8,
        Error::Agent => 9,
    }
}

/// Everything a caller can ask for. There is no operation that returns REV,
/// a seed, or a private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    PublicKey = 1,
    Sign = 2,
    Decapsulate = 3,
    Agree = 4,
    /// Sign a digest: `ctx` names the scheme (`ops::DIGEST_SCHEMES`) and
    /// `data` is the digest. Policies allow it with `sign`.
    SignDigest = 5,
}

impl Op {
    fn from_byte(byte: u8) -> Result<Self, Error> {
        Ok(match byte {
            1 => Self::PublicKey,
            2 => Self::Sign,
            3 => Self::Decapsulate,
            4 => Self::Agree,
            5 => Self::SignDigest,
            _ => return Err(Error::InvalidArg),
        })
    }

    /// The policy operation that allows this one.
    pub fn permission(self) -> Self {
        match self {
            Self::SignDigest => Self::Sign,
            other => other,
        }
    }

    /// Name used in an `aced` policy file.
    pub fn parse(name: &str) -> Result<Self, Error> {
        Ok(match name {
            "public" => Self::PublicKey,
            "sign" => Self::Sign,
            "decapsulate" => Self::Decapsulate,
            "agree" => Self::Agree,
            _ => return Err(Error::InvalidArg),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub op: Op,
    pub alg: Alg,
    pub domain: &'a str,
    pub index: u64,
    pub ctx: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> Request<'a> {
    pub fn execute(&self, session: &Session) -> Result<Zeroizing<Vec<u8>>, Error> {
        let out = match self.op {
            Op::PublicKey => public_key(session, self.alg, self.domain, self.index)?,
            Op::Sign => sign(session, self.alg, self.domain, self.index, self.data, self.ctx)?,
            Op::Decapsulate => {
                kem_decapsulate(session, self.alg, self.domain, self.index, self.data)?
            }
            Op::SignDigest => {
                let scheme = std::str::from_utf8(self.ctx).map_err(|_| Error::InvalidArg)?;
                sign_digest(session, self.alg, self.domain, self.index, scheme, self.data)?
            }
            Op::Agree => {
                if self.alg != Alg::X25519 {
                    return Err(Error::UnsupportedAlg);
                }
                let peer = self.data.try_into().map_err(|_| Error::InvalidArg)?;
                x25519_agree(session, self.domain, self.index, peer)?.to_vec()
            }
        };
        Ok(Zeroizing::new(out))
    }

    pub fn encode(&self, id: &str) -> Result<Vec<u8>, Error> {
        let mut out = vec![VERSION, self.op as u8];
        out.extend_from_slice(&self.index.to_be_bytes());
        for field in [
            id.as_bytes(),
            self.alg.spec_id().as_bytes(),
            self.domain.as_bytes(),
            self.ctx,
            self.data,
        ] {
            if field.len() > MAX_FRAME {
                return Err(Error::InvalidArg);
            }
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        if out.len() > MAX_FRAME {
            return Err(Error::InvalidArg);
        }
        Ok(out)
    }

    /// Returns the identity name and the request addressed to it.
    pub fn decode(body: &'a [u8]) -> Result<(&'a str, Self), Error> {
        let mut rest = body;
        if take(&mut rest, 1)?[0] != VERSION {
            return Err(Error::InvalidArg);
        }
        let op = Op::from_byte(take(&mut rest, 1)?[0])?;
        let index = u64::from_be_bytes(take(&mut rest, 8)?.try_into().unwrap());
        let id = text(field(&mut rest)?)?;
        let alg = Alg::parse(text(field(&mut rest)?)?)?;
        let domain = text(field(&mut rest)?)?;
        let ctx = field(&mut rest)?;
        let data = field(&mut rest)?;
        if !rest.is_empty() {
            return Err(Error::InvalidArg);
        }
        Ok((id, Self { op, alg, domain, index, ctx, data }))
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

fn field<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let len = u32::from_be_bytes(take(rest, 4)?.try_into().unwrap());
    take(rest, len as usize)
}

fn text(bytes: &[u8]) -> Result<&str, Error> {
    std::str::from_utf8(bytes).map_err(|_| Error::InvalidArg)
}

pub fn encode_reply(result: &Result<Zeroizing<Vec<u8>>, Error>) -> Zeroizing<Vec<u8>> {
    match result {
        Ok(payload) => {
            let mut out = Zeroizing::new(Vec::with_capacity(1 + payload.len()));
            out.push(0);
            out.extend_from_slice(payload);
            out
        }
        Err(err) => Zeroizing::new(vec![status(*err)]),
    }
}

fn decode_reply(body: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    match body.split_first() {
        Some((0, payload)) => Ok(Zeroizing::new(payload.to_vec())),
        Some((status, [])) => Err(*STATUS.get(*status as usize - 1).unwrap_or(&Error::Agent)),
        _ => Err(Error::Agent),
    }
}

/// Where `aced` listens: a Unix socket path, or `vsock:CID:PORT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Unix(PathBuf),
    Vsock { cid: u32, port: u32 },
}

impl Target {
    pub fn parse(text: &OsStr) -> Result<Self, Error> {
        let bytes = text.as_bytes();
        let Some(rest) = bytes.strip_prefix(b"vsock:") else {
            return Ok(Self::Unix(PathBuf::from(text)));
        };
        let rest = std::str::from_utf8(rest).map_err(|_| Error::InvalidArg)?;
        let (cid, port) = rest.split_once(':').ok_or(Error::InvalidArg)?;
        let number = |s: &str| {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::InvalidArg);
            }
            s.parse::<u32>().map_err(|_| Error::InvalidArg)
        };
        Ok(Self::Vsock { cid: number(cid)?, port: number(port)? })
    }
}

/// ML-DSA-65 key with which a caller proves itself to `aced` over vsock. Its
/// file holds the 32-byte seed. Policies name it by `id()`, the SHA-256 of
/// the public key.
pub struct CallerKey(Zeroizing<[u8; 32]>);

impl CallerKey {
    /// Creates a new key at `path` with mode 0600. Never overwrites.
    pub fn create(path: &Path) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(seed.as_mut()).map_err(|_| Error::Internal)?;
        create_artifact(path, seed.as_ref()).map_err(|_| Error::InvalidArg)?;
        Ok(Self(seed))
    }

    pub fn load(path: &Path) -> Result<Self, Error> {
        use std::io::Read;
        let file = std::fs::File::open(path).map_err(|_| Error::InvalidArg)?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(33).read_to_end(&mut bytes).map_err(|_| Error::InvalidArg)?;
        let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Error::InvalidArg)?;
        Ok(Self(Zeroizing::new(seed)))
    }

    pub fn public(&self) -> Vec<u8> {
        use fips204::traits::{KeyGen, SerDes};
        fips204::ml_dsa_65::KG::keygen_from_seed(&self.0).0.into_bytes().to_vec()
    }

    pub fn id(&self) -> [u8; 32] {
        Sha256::digest(self.public()).into()
    }

    /// Signs an `aced` policy file as its administrator.
    pub fn sign_policy(&self, policy: &[u8]) -> Result<Vec<u8>, Error> {
        use fips204::traits::{KeyGen, Signer};
        let (_, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&self.0);
        let mut rnd = [0u8; 32];
        getrandom::getrandom(&mut rnd).map_err(|_| Error::Internal)?;
        Ok(sk.try_sign_with_seed(&rnd, policy, POLICY_CTX).map_err(|_| Error::Internal)?.to_vec())
    }

    fn authenticate(&self, challenge: &[u8], body: &[u8]) -> Result<Vec<u8>, Error> {
        use fips204::traits::{KeyGen, SerDes, Signer};
        let (pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&self.0);
        let mut rnd = [0u8; 32];
        getrandom::getrandom(&mut rnd).map_err(|_| Error::Internal)?;
        let mut signed = challenge.to_vec();
        signed.extend_from_slice(body);
        let sig = sk.try_sign_with_seed(&rnd, &signed, AUTH_CTX).map_err(|_| Error::Internal)?;
        let mut out = vec![AUTH_VERSION];
        out.extend_from_slice(&pk.into_bytes());
        out.extend_from_slice(&sig);
        out.extend_from_slice(body);
        if out.len() > MAX_FRAME {
            return Err(Error::InvalidArg);
        }
        Ok(out)
    }
}

/// Checks an `aced` policy against its administrator's ML-DSA-65 public key.
pub fn verify_policy(signer: &[u8], policy: &[u8], signature: &[u8]) -> Result<(), Error> {
    verify(Alg::MlDsa65, signer, policy, signature, POLICY_CTX)
}

/// Checks a caller's answer to `challenge`. Returns the caller's key id and
/// the request body it signed.
pub fn open_authenticated<'a>(
    frame: &'a [u8],
    challenge: &[u8; CHALLENGE_LEN],
) -> Result<([u8; 32], &'a [u8]), Error> {
    let mut rest = frame;
    if take(&mut rest, 1)?[0] != AUTH_VERSION {
        return Err(Error::InvalidArg);
    }
    let pk = take(&mut rest, CALLER_PK_LEN)?;
    let sig = take(&mut rest, CALLER_SIG_LEN)?;
    let mut signed = challenge.to_vec();
    signed.extend_from_slice(rest);
    verify(Alg::MlDsa65, pk, &signed, sig, AUTH_CTX)?;
    Ok((Sha256::digest(pk).into(), rest))
}

/// Handle to an identity held by `aced`. It holds no secret of the identity
/// and no open socket; over vsock it holds the caller's own key.
pub struct AgentClient {
    target: Target,
    id: String,
    key: Option<CallerKey>,
}

impl AgentClient {
    /// A vsock target needs a caller key, and a Unix socket takes none: there
    /// the kernel reports the caller.
    pub fn new(target: Target, id: String, key: Option<CallerKey>) -> Result<Self, Error> {
        if matches!(target, Target::Vsock { .. }) != key.is_some() {
            return Err(Error::InvalidArg);
        }
        Ok(Self { target, id, key })
    }

    pub fn call(&self, request: &Request) -> Result<Zeroizing<Vec<u8>>, Error> {
        let body = request.encode(&self.id)?;
        let reply = self.exchange(&body).map_err(|_| Error::Agent)?;
        decode_reply(&reply)
    }

    fn exchange(&self, body: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let deadline = Instant::now() + IO_TIMEOUT;
        let stream: OwnedFd = match &self.target {
            Target::Unix(path) => connect(path, deadline)?.into(),
            Target::Vsock { cid, port } => connect_vsock(*cid, *port, deadline)?,
        };
        match &self.key {
            None => write_frame(&stream, body, deadline)?,
            Some(key) => {
                let challenge = read_frame(&stream, deadline)?;
                if challenge.len() != CHALLENGE_LEN {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let answer = key
                    .authenticate(&challenge, body)
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                write_frame(&stream, &answer, deadline)?;
            }
        }
        read_frame(&stream, deadline)
    }
}

#[cfg(target_os = "linux")]
fn connect_vsock(cid: u32, port: u32, deadline: Instant) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0)
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = cid;
    addr.svm_port = port;
    let len = std::mem::size_of_val(&addr) as libc::socklen_t;
    if unsafe { libc::connect(fd, (&addr as *const libc::sockaddr_vm).cast(), len) } == 0 {
        return Ok(stream);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::EINPROGRESS) {
        return Err(err);
    }
    wait(&stream, libc::POLLOUT, deadline)?;
    let mut so_error: libc::c_int = 0;
    let mut so_len = std::mem::size_of_val(&so_error) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, (&mut so_error as *mut libc::c_int).cast(), &mut so_len)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if so_error != 0 {
        return Err(io::Error::from_raw_os_error(so_error));
    }
    Ok(stream)
}

#[cfg(not(target_os = "linux"))]
fn connect_vsock(_cid: u32, _port: u32, _deadline: Instant) -> io::Result<OwnedFd> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Like `UnixStream::connect`, which can block without limit on Linux while
/// the listener's backlog is full. Returns a non-blocking stream.
fn connect(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    // Leave room for the terminating NUL. A leading NUL would be an abstract name.
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (to, from) in addr.sun_path.iter_mut().zip(bytes) {
        *to = *from as libc::c_char;
    }

    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(target_vendor = "apple")]
    {
        let on: libc::c_int = 1;
        let len = std::mem::size_of_val(&on) as libc::socklen_t;
        let on = (&on as *const libc::c_int).cast();
        if unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, on, len) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    stream.set_nonblocking(true)?;

    let len = std::mem::size_of_val(&addr) as libc::socklen_t;
    loop {
        let addr = (&addr as *const libc::sockaddr_un).cast();
        if unsafe { libc::connect(fd, addr, len) } == 0 {
            return Ok(stream);
        }
        let err = io::Error::last_os_error();
        // Linux reports a full backlog as EAGAIN, and poll() cannot wait for it.
        if !retry(&err) {
            return Err(err);
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `stream` must be non-blocking; otherwise `deadline` is not enforced.
pub fn read_frame(stream: &impl AsRawFd, deadline: Instant) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut len = [0u8; 4];
    recv_exact(stream, &mut len, deadline)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    recv_exact(stream, &mut body, deadline)?;
    Ok(body)
}

/// `stream` must be non-blocking; otherwise `deadline` is not enforced.
pub fn write_frame(stream: &impl AsRawFd, body: &[u8], deadline: Instant) -> io::Result<()> {
    send_all(stream, &(body.len() as u32).to_be_bytes(), deadline)?;
    send_all(stream, body, deadline)
}

fn recv_exact(stream: &impl AsRawFd, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        wait(stream, libc::POLLIN, deadline)?;
        let got = unsafe { libc::recv(stream.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if got == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if got > 0 {
            buf = &mut buf[got as usize..];
            continue;
        }
        let err = io::Error::last_os_error();
        if !retry(&err) {
            return Err(err);
        }
    }
    Ok(())
}

fn send_all(stream: &impl AsRawFd, mut buf: &[u8], deadline: Instant) -> io::Result<()> {
    // The client runs inside arbitrary OpenSSL hosts. A closed peer must be an
    // error, not a SIGPIPE. On Apple systems `connect` sets SO_NOSIGPIPE instead.
    #[cfg(target_vendor = "apple")]
    const FLAGS: libc::c_int = 0;
    #[cfg(not(target_vendor = "apple"))]
    const FLAGS: libc::c_int = libc::MSG_NOSIGNAL;

    while !buf.is_empty() {
        wait(stream, libc::POLLOUT, deadline)?;
        let sent = unsafe { libc::send(stream.as_raw_fd(), buf.as_ptr().cast(), buf.len(), FLAGS) };
        if sent >= 0 {
            buf = &buf[sent as usize..];
            continue;
        }
        let err = io::Error::last_os_error();
        if !retry(&err) {
            return Err(err);
        }
    }
    Ok(())
}

fn retry(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
}

fn wait(stream: &impl AsRawFd, events: libc::c_short, deadline: Instant) -> io::Result<()> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut fd = libc::pollfd { fd: stream.as_raw_fd(), events, revents: 0 };
        let ready = unsafe { libc::poll(&mut fd, 1, left.as_millis() as libc::c_int + 1) };
        if ready > 0 {
            return Ok(());
        }
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request<'static> {
        Request {
            op: Op::Sign,
            alg: Alg::MlDsa65,
            domain: "tls-server",
            index: 7,
            ctx: b"ctx",
            data: b"message",
        }
    }

    /// Every error crosses the protocol as itself, and none as success: a
    /// forwarding agent's failure must not reach its caller as an empty result.
    #[test]
    fn every_error_keeps_its_status() {
        for err in STATUS {
            assert_ne!(status(err), 0);
            assert_eq!(decode_reply(&encode_reply(&Err(err))), Err(err));
        }
    }

    #[test]
    fn targets_are_paths_or_vsock_addresses() {
        let parse = |s: &str| Target::parse(OsStr::new(s));
        assert_eq!(parse("/run/ace/aced.sock").unwrap(), Target::Unix("/run/ace/aced.sock".into()));
        assert_eq!(parse("vsock:16:5000").unwrap(), Target::Vsock { cid: 16, port: 5000 });
        for bad in ["vsock:", "vsock:16", "vsock:16:", "vsock::5000", "vsock:-1:5000", "vsock:16:+5", "vsock:16:5000:1", "vsock:4294967296:1"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    fn caller() -> CallerKey {
        CallerKey(Zeroizing::new([9u8; 32]))
    }

    #[test]
    fn a_signed_request_opens_only_with_its_challenge() {
        let body = request().encode("default").unwrap();
        let challenge = [1u8; CHALLENGE_LEN];
        let frame = caller().authenticate(&challenge, &body).unwrap();
        let (id, opened) = open_authenticated(&frame, &challenge).unwrap();
        assert_eq!(id, caller().id());
        assert_eq!(opened, body.as_slice());

        assert!(open_authenticated(&frame, &[2u8; CHALLENGE_LEN]).is_err(), "replayed");
        let mut changed = frame.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(open_authenticated(&changed, &challenge).is_err(), "changed request");
        let mut other_key = frame.clone();
        other_key[1] ^= 1;
        assert!(open_authenticated(&other_key, &challenge).is_err(), "changed key");
        for len in 0..1 + CALLER_PK_LEN + CALLER_SIG_LEN {
            assert!(open_authenticated(&frame[..len], &challenge).is_err(), "truncated to {len}");
        }
        let mut version = frame;
        version[0] = AUTH_VERSION + 1;
        assert!(open_authenticated(&version, &challenge).is_err());
    }

    #[test]
    fn caller_keys_load_exactly_32_bytes_and_are_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("ace-caller-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("caller.key");
        let created = CallerKey::create(&path).unwrap();
        assert_eq!(CallerKey::load(&path).unwrap().id(), created.id());
        assert!(CallerKey::create(&path).is_err());
        for len in [31, 33] {
            std::fs::write(dir.join("bad"), vec![0u8; len]).unwrap();
            assert!(CallerKey::load(&dir.join("bad")).is_err(), "{len}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn vsock_needs_a_caller_key_and_unix_takes_none() {
        let vsock = Target::Vsock { cid: 1, port: 1 };
        assert!(AgentClient::new(vsock.clone(), "default".into(), None).is_err());
        assert!(AgentClient::new(vsock, "default".into(), Some(caller())).is_ok());
        let unix = Target::Unix("/run/ace.sock".into());
        assert!(AgentClient::new(unix, "default".into(), Some(caller())).is_err());
    }

    #[test]
    fn request_round_trip() {
        let body = request().encode("default").unwrap();
        assert_eq!(Request::decode(&body).unwrap(), ("default", request()));
    }

    #[test]
    fn malformed_requests_are_rejected() {
        let body = request().encode("default").unwrap();
        for len in 0..body.len() {
            assert!(Request::decode(&body[..len]).is_err(), "truncated to {len}");
        }
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(Request::decode(&trailing).is_err());
        let mut version = body.clone();
        version[0] = VERSION + 1;
        assert!(Request::decode(&version).is_err());
        let mut op = body.clone();
        op[1] = 0;
        assert!(Request::decode(&op).is_err());
        let mut field_len = body;
        field_len[10..14].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(Request::decode(&field_len).is_err());
    }

    #[test]
    fn oversized_request_is_rejected_before_connecting() {
        let data = vec![0u8; MAX_FRAME];
        let big = Request { data: &data, ..request() };
        let client = AgentClient::new(Target::Unix("/nonexistent".into()), "default".into(), None).unwrap();
        assert_eq!(client.call(&big).unwrap_err(), Error::InvalidArg);
        assert_eq!(client.call(&request()).unwrap_err(), Error::Agent);
    }

    #[test]
    fn replies_round_trip_and_unknown_status_is_an_agent_error() {
        let ok = encode_reply(&Ok(Zeroizing::new(vec![1, 2, 3])));
        assert_eq!(*decode_reply(&ok).unwrap(), vec![1, 2, 3]);
        for err in STATUS {
            assert_eq!(decode_reply(&encode_reply(&Err(err))).unwrap_err(), err);
        }
        assert_eq!(decode_reply(&[]).unwrap_err(), Error::Agent);
        assert_eq!(decode_reply(&[200]).unwrap_err(), Error::Agent);
        assert_eq!(decode_reply(&[1, 0]).unwrap_err(), Error::Agent);
    }

    #[test]
    fn a_listener_that_never_accepts_cannot_block_a_call() {
        let path = std::env::temp_dir().join(format!("ace-backlog-{}.sock", std::process::id()));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let deadline = Instant::now() + Duration::from_millis(200);
        // Fill the backlog. macOS then refuses; Linux asks the caller to retry.
        let mut held = Vec::new();
        let err = loop {
            match connect(&path, deadline) {
                Ok(stream) => held.push(stream),
                Err(err) => break err,
            }
        };
        assert!(Instant::now() < deadline + Duration::from_secs(1), "{err}");
        drop(listener);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn slow_sender_hits_the_exchange_deadline() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let sender = std::thread::spawn(move || {
            use std::io::Write;
            let mut theirs = theirs;
            let _ = theirs.write_all(&64u32.to_be_bytes());
            for _ in 0..20 {
                if theirs.write_all(&[0]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        let err = read_frame(&ours, start + Duration::from_millis(200)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_millis(800));
        drop(ours);
        sender.join().unwrap();
    }

    #[test]
    fn oversized_frame_is_rejected_from_its_header() {
        use std::io::Write;
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        theirs.write_all(&(MAX_FRAME as u32 + 1).to_be_bytes()).unwrap();
        let err = read_frame(&ours, Instant::now() + IO_TIMEOUT).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
