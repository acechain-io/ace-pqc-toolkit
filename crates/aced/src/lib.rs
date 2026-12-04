// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, VecDeque};
use std::fs::Permissions;
use std::io::{self, ErrorKind, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use ace_core::agent::{
    encode_reply, open_authenticated, read_frame, verify_policy, write_frame, Request, CHALLENGE_LEN, IO_TIMEOUT,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use ace_core::{Error, Session};
use zeroize::Zeroizing;

mod policy;

pub use policy::Policy;
use policy::Peer;

/// Counted per uid, so one account cannot use up the connections of another.
const MAX_CONNECTIONS_PER_UID: usize = 64;

static CONNECTIONS: Mutex<BTreeMap<u32, usize>> = Mutex::new(BTreeMap::new());

/// vsock connections that have not authenticated yet. Nothing tells their
/// callers apart, so a full pool makes room by shutting its oldest connection:
/// holding connections open cannot lock out a caller that answers in time,
/// since 256 newer connections must arrive before its turn comes.
const MAX_PENDING: usize = 256;
static PENDING: Mutex<VecDeque<(u64, RawFd)>> = Mutex::new(VecDeque::new());
static NEXT_PENDING: AtomicU64 = AtomicU64::new(0);

/// A place in the pending pool, left on drop. It must be dropped before the
/// connection's descriptor is closed, so a shutdown never hits a reused one.
struct Pending(u64);

impl Pending {
    fn enter(fd: RawFd) -> Self {
        let mut pending = PENDING.lock().unwrap();
        if pending.len() >= MAX_PENDING {
            if let Some((_, oldest)) = pending.pop_front() {
                // Its thread sees end of file and leaves.
                unsafe { libc::shutdown(oldest, libc::SHUT_RDWR) };
                tally(&SHUT, "shut unauthenticated vsock connections to make room");
            }
        }
        let id = NEXT_PENDING.fetch_add(1, Ordering::Relaxed);
        pending.push_back((id, fd));
        Pending(id)
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        PENDING.lock().unwrap().retain(|(id, _)| *id != self.0);
    }
}

/// After authentication, each caller key has its own connections, as each uid does.
static KEY_CONNECTIONS: Mutex<BTreeMap<[u8; 32], usize>> = Mutex::new(BTreeMap::new());

struct KeySlot([u8; 32]);

impl KeySlot {
    fn acquire(key: [u8; 32]) -> Option<Self> {
        let mut connections = KEY_CONNECTIONS.lock().unwrap();
        let count = connections.entry(key).or_insert(0);
        if *count >= MAX_CONNECTIONS_PER_UID {
            return None;
        }
        *count += 1;
        Some(KeySlot(key))
    }
}

impl Drop for KeySlot {
    fn drop(&mut self) {
        let mut connections = KEY_CONNECTIONS.lock().unwrap();
        if let Some(count) = connections.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                connections.remove(&self.0);
            }
        }
    }
}

/// Events that anyone who can reach vsock can cause, logged as one line per
/// second at most with their count.
struct Tally {
    count: u64,
    since: Option<Instant>,
}

static SHUT: Mutex<Tally> = Mutex::new(Tally { count: 0, since: None });
static UNSIGNED: Mutex<Tally> = Mutex::new(Tally { count: 0, since: None });

fn tally(tally: &Mutex<Tally>, what: &str) {
    let mut tally = tally.lock().unwrap();
    tally.count += 1;
    let now = Instant::now();
    if tally.since.map_or(true, |since| now.duration_since(since) >= Duration::from_secs(1)) {
        log(format!("{what}: {} since the last report", tally.count));
        tally.count = 0;
        tally.since = Some(now);
    }
}

/// One connection of a uid, returned on drop.
struct Slot(u32);

impl Slot {
    fn acquire(uid: u32) -> Option<Self> {
        let mut connections = CONNECTIONS.lock().unwrap();
        let count = connections.entry(uid).or_insert(0);
        if *count >= MAX_CONNECTIONS_PER_UID {
            return None;
        }
        *count += 1;
        Some(Slot(uid))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut connections = CONNECTIONS.lock().unwrap();
        if let Some(count) = connections.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                connections.remove(&self.0);
            }
        }
    }
}

static LOG: OnceLock<SyncSender<String>> = OnceLock::new();

/// Any local user can cause a log line, so logging must never stop the daemon:
/// a closed stderr is ignored (`eprintln!` would panic), and lines are dropped
/// while a stalled one blocks the writer thread.
fn start_log() -> Result<(), String> {
    let (sender, lines) = sync_channel::<String>(256);
    std::thread::Builder::new()
        .spawn(move || {
            for line in lines {
                let _ = writeln!(io::stderr(), "aced: {line}");
            }
        })
        .map_err(|err| format!("cannot start the log thread: {err}"))?;
    let _ = LOG.set(sender);
    Ok(())
}

fn log(line: String) {
    if let Some(sender) = LOG.get() {
        let _ = sender.try_send(line);
    }
}

struct Identity {
    id: String,
    source: Box<dyn KeySource>,
    /// The policy in force; replaced as a whole on SIGHUP.
    policy: RwLock<Arc<Policy>>,
    policies: PolicySource,
    vsock: bool,
}

impl Identity {
    fn policy(&self) -> Arc<Policy> {
        Arc::clone(&self.policy.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Loads the policy again. A policy that does not read, parse, verify
    /// or, when signed, have a greater serial leaves the current one in force.
    fn reload(&self) {
        let current = self.policy();
        match self.policies.load_for(self.vsock) {
            Ok(next) if self.policies.signer.is_some() && next.serial() <= current.serial() => {
                log(format!(
                    "policy reload refused: serial {:?} is not greater than {:?}",
                    next.serial(),
                    current.serial()
                ));
            }
            Ok(next) => {
                log(format!("policy reloaded (serial {:?})", next.serial()));
                audit(json!({"event": "policy", "serial": next.serial()}));
                *self.policy.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
            }
            Err(err) => log(format!("policy reload refused: {err}")),
        }
    }
}

static AUDIT: OnceLock<SyncSender<String>> = OnceLock::new();

/// One JSON line per event in the audit file. Like the log, it never stops
/// the daemon: lines are dropped while the writer is stalled.
fn start_audit(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| format!("cannot open the audit file {}: {err}", path.display()))?;
    let (sender, lines) = sync_channel::<String>(1024);
    std::thread::Builder::new()
        .spawn(move || {
            for line in lines {
                let _ = writeln!(file, "{line}");
            }
        })
        .map_err(|err| format!("cannot start the audit thread: {err}"))?;
    let _ = AUDIT.set(sender);
    Ok(())
}

fn audit(mut event: serde_json::Value) {
    if let Some(sender) = AUDIT.get() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        event["time"] = json!(now.as_secs_f64());
        if sender.try_send(event.to_string()).is_err() {
            log("audit: a line was dropped; the audit file is not keeping up".into());
        }
    }
}

/// An audit record of one request: who, what, the decision and the result.
/// The request's data appears only as its SHA-256.
fn audit_request(caller: serde_json::Value, id: &str, request: &Request, result: &Result<Zeroizing<Vec<u8>>, Error>, allowed: bool) {
    audit(json!({
        "event": "request",
        "caller": caller,
        "id": id,
        "op": format!("{:?}", request.op),
        "alg": request.alg.spec_id(),
        "domain": request.domain,
        "index": request.index,
        "decision": if allowed { "allow" } else { "deny" },
        "result": match result { Ok(_) => "ok".to_string(), Err(err) => format!("{err:?}") },
        "data_sha256": hex(&Sha256::digest(request.data)),
    }));
}

/// What answers requests: `aced` derives keys from an unsealed identity;
/// other agents can hold keys in other ways and reuse this server, with its
/// policy, peer checks and connection limits.
pub trait KeySource: Send + Sync {
    fn execute(&self, request: &Request) -> Result<Zeroizing<Vec<u8>>, Error>;
}

impl KeySource for Session {
    fn execute(&self, request: &Request) -> Result<Zeroizing<Vec<u8>>, Error> {
        request.execute(self)
    }
}

/// Where to listen: a Unix socket path, or a vsock port (Linux).
pub enum Listen {
    Unix(PathBuf),
    Vsock(u32),
}

/// Where the policy comes from: a file, and, when `signer` is set, the
/// ML-DSA-65 public key of the administrator whose signature over the file
/// (in `PATH.sig`) is required. A signed policy must carry `serial=N`, and a
/// reload must carry a greater one, so that an older signed policy cannot be
/// put back. The same signed file can be given to every node.
pub struct PolicySource {
    pub path: PathBuf,
    pub signer: Option<Vec<u8>>,
}

impl PolicySource {
    /// Reads and checks the policy for `listen`: a socket needs uid=/gid=
    /// rules and vsock needs key= rules.
    pub fn load(&self, listen: &Listen) -> Result<Policy, String> {
        self.load_for(matches!(listen, Listen::Vsock(_)))
    }

    fn load_for(&self, vsock: bool) -> Result<Policy, String> {
        let shown = self.path.display();
        let bytes = std::fs::read(&self.path).map_err(|err| format!("cannot read {shown}: {err}"))?;
        if let Some(signer) = &self.signer {
            let mut sig_path = self.path.as_os_str().to_owned();
            sig_path.push(".sig");
            let sig_path = PathBuf::from(sig_path);
            let sig = std::fs::read(&sig_path).map_err(|err| format!("cannot read {}: {err}", sig_path.display()))?;
            verify_policy(signer, &bytes, &sig).map_err(|_| format!("{shown}: the signature does not verify"))?;
        }
        let text = String::from_utf8(bytes).map_err(|_| format!("{shown}: not UTF-8"))?;
        let policy = Policy::parse(&text).map_err(|err| format!("{shown}: {err}"))?;
        if self.signer.is_some() && policy.serial().is_none() {
            return Err(format!("{shown}: a signed policy needs serial=N"));
        }
        let names_keys = policy.names_keys().map_err(|err| format!("{shown}: {err}"))?;
        if names_keys != vsock {
            return Err(format!("{shown}: a socket needs uid=/gid= rules and vsock needs key= rules"));
        }
        Ok(policy)
    }
}

/// Reads a policy signer's public key: the hex that `ace policy signer`
/// writes, an ML-DSA-65 public key.
pub fn read_signer(path: &Path) -> Result<Vec<u8>, String> {
    let text = std::fs::read_to_string(path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let text = text.trim();
    let bytes: Option<Vec<u8>> = (text.len() % 2 == 0 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect());
    bytes
        .filter(|b| b.len() == 1952)
        .ok_or_else(|| format!("{}: not an ML-DSA-65 public key in hex", path.display()))
}

/// SIGHUP reloads the policy. The signal is blocked in every thread and
/// taken by one that only waits for it.
fn sighup() -> libc::sigset_t {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGHUP);
        set
    }
}

/// Blocks SIGHUP in the calling thread and the threads it starts later.
/// A daemon calls it first thing in `main`: a SIGHUP that arrives while it
/// is still unsealing then waits for `serve` and becomes a reload, instead
/// of ending the process. `serve` calls it as well.
pub fn block_reload_signal() -> Result<(), String> {
    let set = sighup();
    match unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) } {
        0 => Ok(()),
        _ => Err("cannot block SIGHUP".into()),
    }
}

/// Reloads the policy on each SIGHUP, which `serve` has blocked.
fn start_reload(identity: &Arc<Identity>) -> Result<(), String> {
    let identity = Arc::clone(identity);
    let set = sighup();
    unsafe {
        std::thread::Builder::new()
            .spawn(move || loop {
                let mut signal = 0;
                if libc::sigwait(&set, &mut signal) == 0 && signal == libc::SIGHUP {
                    identity.reload();
                }
            })
            .map_err(|err| format!("cannot start the reload thread: {err}"))?;
    }
    Ok(())
}

/// Serves `source` as identity `id` under `policy`, loaded from `policies`,
/// until the process ends. `audit` names a file for one JSON line per event.
pub fn serve(
    id: String,
    source: Box<dyn KeySource>,
    policies: PolicySource,
    policy: Policy,
    on: Listen,
    audit_path: Option<&Path>,
) -> Result<(), String> {
    let vsock = matches!(on, Listen::Vsock(_));
    let identity = Arc::new(Identity { id, source, policy: RwLock::new(Arc::new(policy)), policies, vsock });
    // Before any other thread starts, so that all of them block SIGHUP.
    block_reload_signal()?;
    if let Some(path) = audit_path {
        start_audit(path)?;
    }
    let path = match on {
        Listen::Unix(path) => path,
        Listen::Vsock(port) => {
            let listener =
                vsock::listen(port).map_err(|err| format!("cannot listen on vsock port {port}: {err}"))?;
            start_log()?;
            log(format!("serving {:?} on vsock port {port}", identity.id));
            // After the log, which reports a SIGHUP held back until now.
            start_reload(&identity)?;
            loop {
                match vsock::accept(&listener) {
                    Ok(stream) => accept_vsock(&identity, stream),
                    Err(err) => {
                        log(format!("accept failed: {err}"));
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        }
    };
    let listener =
        listen(&path).map_err(|err| format!("cannot listen on {}: {err}", path.display()))?;
    start_log()?;
    log(format!("serving {:?} on {}", identity.id, path.display()));
    // After the log, which reports a SIGHUP held back until now.
    start_reload(&identity)?;

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => accept(&identity, stream),
            Err(err) => {
                log(format!("accept failed: {err}"));
                // Running out of descriptors would otherwise spin here.
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    Ok(())
}

fn listen(path: &Path) -> io::Result<UnixListener> {
    let listener = match UnixListener::bind(path) {
        Err(err) if err.kind() == ErrorKind::AddrInUse && is_stale(path)? => {
            std::fs::remove_file(path)?;
            UnixListener::bind(path)?
        }
        other => other?,
    };
    // Callers are authorized by kernel-reported credentials, not by file mode.
    std::fs::set_permissions(path, Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// A socket file that nothing listens on, left by an `aced` that was killed.
fn is_stale(path: &Path) -> io::Result<bool> {
    if !std::fs::symlink_metadata(path)?.file_type().is_socket() {
        return Ok(false);
    }
    Ok(matches!(UnixStream::connect(path), Err(err) if err.kind() == ErrorKind::ConnectionRefused))
}

fn accept(identity: &Arc<Identity>, stream: UnixStream) {
    let peer = match peer_of(&stream) {
        Ok(peer) => peer,
        Err(err) => {
            log(format!("cannot identify caller: {err}"));
            return;
        }
    };
    if !identity.policy().knows(peer) {
        log(format!("refused uid={} gid={}: not in policy", peer.uid, peer.gid));
        audit(json!({"event": "refused", "caller": {"uid": peer.uid, "gid": peer.gid}, "reason": "not in policy"}));
        return;
    }
    let Some(slot) = Slot::acquire(peer.uid) else {
        log(format!("refused uid={} gid={}: too many connections", peer.uid, peer.gid));
        return;
    };
    let identity = Arc::clone(identity);
    let spawned = std::thread::Builder::new().spawn(move || {
        let _slot = slot;
        if let Err(err) = serve_stream(&identity, peer, &stream) {
            log(format!("uid={} gid={}: {err}", peer.uid, peer.gid));
        }
    });
    if let Err(err) = spawned {
        log(format!("cannot start a thread: {err}"));
    }
}

fn serve_stream(identity: &Identity, peer: Peer, stream: &UnixStream) -> io::Result<()> {
    let deadline = Instant::now() + IO_TIMEOUT;
    stream.set_nonblocking(true)?;
    let body = read_frame(stream, deadline)?;
    let caller = json!({"uid": peer.uid, "gid": peer.gid});
    let result = Request::decode(&body).and_then(|(id, request)| {
        if id != identity.id || !identity.policy().allows(peer, &request) {
            // Debug formatting escapes control characters chosen by the caller.
            log(format!(
                "denied uid={} gid={} id={:?} op={:?} alg={} domain={:?} index={}",
                peer.uid,
                peer.gid,
                id,
                request.op,
                request.alg.spec_id(),
                request.domain,
                request.index
            ));
            audit_request(caller.clone(), id, &request, &Err(Error::Denied), false);
            return Err(Error::Denied);
        }
        let result = identity.source.execute(&request);
        audit_request(caller.clone(), id, &request, &result, true);
        result
    });
    write_frame(stream, &encode_reply(&result), deadline)
}

fn accept_vsock(identity: &Arc<Identity>, stream: OwnedFd) {
    let pending = Pending::enter(stream.as_raw_fd());
    let identity = Arc::clone(identity);
    let spawned = std::thread::Builder::new().spawn(move || {
        // `pending` is declared after `stream`, so it is dropped first.
        let pending = pending;
        let _ = serve_key(&identity, &stream, pending);
    });
    if let Err(err) = spawned {
        log(format!("cannot start a thread: {err}"));
    }
}

/// The caller signs this connection's challenge together with its request,
/// and the policy is looked up by its key. Errors before authentication are
/// not logged one by one: anyone who can reach vsock can cause them.
fn serve_key(identity: &Identity, stream: &OwnedFd, pending: Pending) -> io::Result<()> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut challenge = [0u8; CHALLENGE_LEN];
    getrandom(&mut challenge)?;
    write_frame(stream, &challenge, deadline)?;
    let frame = read_frame(stream, deadline)?;
    let authenticated = open_authenticated(&frame, &challenge);
    drop(pending);
    let result = match authenticated {
        Err(_) => {
            tally(&UNSIGNED, "denied vsock connections without a valid caller signature");
            Err(Error::Denied)
        }
        Ok((key, body)) => match KeySlot::acquire(key) {
            None => {
                log(format!("refused key={}: too many connections", hex(&key)));
                Err(Error::Denied)
            }
            Some(_slot) => Request::decode(body).and_then(|(id, request)| {
                let caller = json!({"key": hex(&key)});
                if id != identity.id || !identity.policy().allows_key(&key, &request) {
                    log(format!(
                        "denied key={} id={:?} op={:?} alg={} domain={:?} index={}",
                        hex(&key),
                        id,
                        request.op,
                        request.alg.spec_id(),
                        request.domain,
                        request.index
                    ));
                    audit_request(caller, id, &request, &Err(Error::Denied), false);
                    return Err(Error::Denied);
                }
                let result = identity.source.execute(&request);
                audit_request(caller, id, &request, &result, true);
                result
            }),
        },
    };
    write_frame(stream, &encode_reply(&result), deadline)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn getrandom(buf: &mut [u8]) -> io::Result<()> {
    let mut file = std::fs::File::open("/dev/urandom")?;
    std::io::Read::read_exact(&mut file, buf)
}

#[cfg(target_os = "linux")]
mod vsock {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    pub fn listen(port: u32) -> io::Result<OwnedFd> {
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let listener = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = libc::VMADDR_CID_ANY;
        addr.svm_port = port;
        let len = std::mem::size_of_val(&addr) as libc::socklen_t;
        if unsafe { libc::bind(fd, (&addr as *const libc::sockaddr_vm).cast(), len) } != 0
            || unsafe { libc::listen(fd, 128) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(listener)
    }

    /// The stream is non-blocking, as the frame functions need.
    pub fn accept(listener: &OwnedFd) -> io::Result<OwnedFd> {
        let fd = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

#[cfg(not(target_os = "linux"))]
mod vsock {
    use std::io;
    use std::os::fd::OwnedFd;

    pub fn listen(_port: u32) -> io::Result<OwnedFd> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "vsock needs Linux"))
    }

    pub fn accept(_listener: &OwnedFd) -> io::Result<OwnedFd> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_of(stream: &UnixStream) -> io::Result<Peer> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Peer { uid: cred.uid, gid: cred.gid })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn peer_of(stream: &UnixStream) -> io::Result<Peer> {
    let mut peer = Peer { uid: 0, gid: 0 };
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut peer.uid, &mut peer.gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_core::agent::{AgentClient, Op, Target};
    use ace_core::{public_key, x25519_agree, Alg};

    #[test]
    fn one_uid_cannot_use_up_another_uids_connections() {
        let held: Vec<_> =
            (0..MAX_CONNECTIONS_PER_UID).map(|_| Slot::acquire(70_001).unwrap()).collect();
        assert!(Slot::acquire(70_001).is_none());
        assert!(Slot::acquire(70_002).is_some());
        drop(held);
        assert!(Slot::acquire(70_001).is_some());
        assert!(!CONNECTIONS.lock().unwrap().contains_key(&70_001));
    }

    #[test]
    fn a_full_pending_pool_shuts_its_oldest_connection() {
        let pairs: Vec<_> = (0..MAX_PENDING + 1).map(|_| UnixStream::pair().unwrap()).collect();
        let mut held: Vec<Pending> = pairs[..MAX_PENDING].iter().map(|(ours, _)| Pending::enter(ours.as_raw_fd())).collect();
        // The newest arrival takes the place of the oldest, which is shut.
        held.push(Pending::enter(pairs[MAX_PENDING].0.as_raw_fd()));
        let mut buf = [0u8; 1];
        use std::io::Read;
        assert_eq!((&pairs[0].1).read(&mut buf).unwrap(), 0, "the oldest was not shut");
        pairs[1].1.set_nonblocking(true).unwrap();
        assert!((&pairs[1].1).read(&mut buf).is_err(), "a newer one was shut");
        assert_eq!(PENDING.lock().unwrap().len(), MAX_PENDING);
        drop(held);
        assert!(PENDING.lock().unwrap().is_empty());
    }

    fn identity(policies: PolicySource) -> Identity {
        let policy = policies.load_for(false).unwrap();
        Identity {
            id: "default".into(),
            source: Box::new(Session::from_rev(&[0x11; 32]).unwrap()),
            policy: RwLock::new(Arc::new(policy)),
            policies,
            vsock: false,
        }
    }

    #[test]
    fn signed_policies_verify_and_only_move_forward() {
        use ace_core::agent::CallerKey;
        let dir = std::env::temp_dir().join(format!("aced-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let admin = CallerKey::create(&dir.join("admin")).unwrap();
        let other = CallerKey::create(&dir.join("other")).unwrap();
        let path = dir.join("policy");
        let write = |text: &str, key: &CallerKey| {
            std::fs::write(&path, text).unwrap();
            std::fs::write(dir.join("policy.sig"), key.sign_policy(text.as_bytes()).unwrap()).unwrap();
        };
        let rule = "uid=1 ops=public alg=Ed25519 domain=signing index=0";
        let policies = PolicySource { path: path.clone(), signer: Some(admin.public()) };

        write(&format!("serial=2\n{rule}"), &admin);
        let identity = identity(policies);
        assert_eq!(identity.policy().serial(), Some(2));

        // Each of these leaves serial 2 in force.
        for (text, key) in [
            (format!("serial=3\n{rule}"), &other),     // another key's signature
            (format!("serial=2\n{rule}"), &admin),     // the same serial
            (format!("serial=1\n{rule}"), &admin),     // an older serial
            (rule.to_string(), &admin),                 // no serial
            (format!("serial=3\nuid=1 ops=x"), &admin), // does not parse
        ] {
            write(&text, key);
            identity.reload();
            assert_eq!(identity.policy().serial(), Some(2), "{text}");
        }
        write(&format!("serial=3\n{rule}"), &admin);
        std::fs::write(&path, format!("serial=3\nuid=2 {}", &rule[6..])).unwrap(); // changed after signing
        identity.reload();
        assert_eq!(identity.policy().serial(), Some(2));
        std::fs::remove_file(dir.join("policy.sig")).unwrap();
        identity.reload();
        assert_eq!(identity.policy().serial(), Some(2));

        write(&format!("serial=3\nuid=2 {}", &rule[6..]), &admin);
        identity.reload();
        assert_eq!(identity.policy().serial(), Some(3));
        assert!(identity.policy().allows(crate::policy::Peer { uid: 2, gid: 2 }, &Request {
            op: Op::PublicKey, alg: Alg::Ed25519, domain: "signing", index: 0, ctx: &[], data: &[],
        }));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unsigned_policy_reloads_without_a_serial() {
        let dir = std::env::temp_dir().join(format!("aced-unsigned-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("policy");
        let request = Request { op: Op::PublicKey, alg: Alg::Ed25519, domain: "signing", index: 0, ctx: &[], data: &[] };
        std::fs::write(&path, "uid=1 ops=public alg=Ed25519 domain=signing index=0").unwrap();
        let identity = identity(PolicySource { path: path.clone(), signer: None });
        assert!(identity.policy().allows(crate::policy::Peer { uid: 1, gid: 1 }, &request));
        std::fs::write(&path, "uid=2 ops=public alg=Ed25519 domain=signing index=0").unwrap();
        identity.reload();
        assert!(!identity.policy().allows(crate::policy::Peer { uid: 1, gid: 1 }, &request));
        assert!(identity.policy().allows(crate::policy::Peer { uid: 2, gid: 2 }, &request));
        // A vsock policy does not fit a socket server.
        std::fs::write(&path, format!("key={} ops=public alg=Ed25519 domain=signing index=0", "00".repeat(32))).unwrap();
        identity.reload();
        assert!(identity.policy().allows(crate::policy::Peer { uid: 2, gid: 2 }, &request));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn x25519_agreement_over_a_socket_matches_the_local_result() {
        let path = std::env::temp_dir().join(format!("aced-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = listen(&path).unwrap();
        let uid = unsafe { libc::geteuid() };
        let identity = Arc::new(Identity {
            id: "default".into(),
            source: Box::new(Session::from_rev(&[0x11; 32]).unwrap()),
            policy: RwLock::new(Arc::new(
                Policy::parse(&format!("uid={uid} ops=agree alg=X25519 domain=encryption index=0")).unwrap(),
            )),
            policies: PolicySource { path: PathBuf::new(), signer: None },
            vsock: false,
        });
        let server = Arc::clone(&identity);
        let accepting = std::thread::spawn(move || {
            for _ in 0..2 {
                accept(&server, listener.accept().unwrap().0);
            }
        });

        let other = Session::from_rev(&[0x22; 32]).unwrap();
        let peer = public_key(&other, Alg::X25519, "encryption", 0).unwrap();
        let request = Request {
            op: Op::Agree,
            alg: Alg::X25519,
            domain: "encryption",
            index: 0,
            ctx: &[],
            data: &peer,
        };
        let client = AgentClient::new(Target::Unix(path.clone()), "default".into(), None).unwrap();
        let shared = client.call(&request).unwrap();
        let ours = public_key(&Session::from_rev(&[0x11; 32]).unwrap(), Alg::X25519, "encryption", 0).unwrap();
        let expected = x25519_agree(&other, "encryption", 0, ours.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(shared.as_slice(), expected);
        let denied = client.call(&Request { op: Op::PublicKey, ..request });
        assert_eq!(denied.unwrap_err(), Error::Denied);

        accepting.join().unwrap();
        std::fs::remove_file(&path).unwrap();
    }
}
