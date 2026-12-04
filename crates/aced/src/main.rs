// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! aced: holds one ACE identity and serves it under a policy.

use std::path::PathBuf;
use std::process::ExitCode;

use ace_core::{harden_process, unseal_file};
use aced::{block_reload_signal, read_signer, serve, Listen, PolicySource};

struct Args {
    sa: PathBuf,
    listen: Listen,
    policy: PathBuf,
    signer: Option<PathBuf>,
    audit: Option<PathBuf>,
    id: String,
}

fn main() -> ExitCode {
    harden_process();
    if let Err(err) = block_reload_signal() {
        eprintln!("aced: {err}");
        return ExitCode::FAILURE;
    }
    let Some(args) = parse_args() else {
        eprintln!(
            "\
usage: aced --sa FILE (--socket PATH | --vsock PORT) --policy POLICY [--id NAME]
            [--policy-signer PUBLIC_KEY_FILE] [--audit FILE]

Unseals FILE once and serves it on PATH, or on vsock PORT (Linux), to the
callers listed in the policy. On a socket the policy names uids and gids; on
vsock it names caller keys made with ace agent-key.
Credential: ACE_CRED_SOURCE or ACE_PASSPHRASE. ACE_CRED_SOURCE is one of
env:NAME, file:PATH, fd:N, tpm2:HANDLE,SALT,NAME[,pcr:SEL], exec:/PROGRAM.
NAME defaults to \"default\" and is the id= value in ace://agent= URIs.
Policy line: uid=N ops=public,sign alg=ML-DSA-65 domain=tls-server index=0
         or: key=HEX ops=sign alg=ML-DSA-65 domain=tls-server index=0
SIGHUP reloads the policy; one that does not parse or verify leaves the
current one in force. With --policy-signer, the policy must be signed by
that administrator key (POLICY.sig, from ace policy sign) and carry serial=N,
and a reload must carry a greater serial. --audit appends one JSON line per
request and policy change to FILE."
        );
        return ExitCode::from(2);
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("aced: {err}");
            ExitCode::FAILURE
        }
    }
}

fn parse_args() -> Option<Args> {
    let (mut sa, mut socket, mut vsock, mut policy, mut id) = (None, None, None, None, None);
    let (mut signer, mut audit) = (None, None);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--sa" => &mut sa,
            "--socket" => &mut socket,
            "--vsock" => &mut vsock,
            "--policy" => &mut policy,
            "--id" => &mut id,
            "--policy-signer" => &mut signer,
            "--audit" => &mut audit,
            _ => return None,
        };
        if slot.replace(args.next()?).is_some() {
            return None;
        }
    }
    let listen = match (socket, vsock) {
        (Some(path), None) => Listen::Unix(path.into()),
        (None, Some(port)) if port.bytes().all(|b| b.is_ascii_digit()) => Listen::Vsock(port.parse().ok()?),
        _ => return None,
    };
    Some(Args {
        sa: sa?.into(),
        listen,
        policy: policy?.into(),
        signer: signer.map(PathBuf::from),
        audit: audit.map(PathBuf::from),
        id: id.unwrap_or_else(|| "default".into()),
    })
}

fn run(args: Args) -> Result<(), String> {
    let signer = args.signer.as_deref().map(read_signer).transpose()?;
    let policies = PolicySource { path: args.policy, signer };
    let policy = policies.load(&args.listen)?;
    let session = unseal_file(&args.sa)
        .map_err(|err| format!("unseal {} failed: {err}", args.sa.display()))?;
    serve(args.id, Box::new(session), policies, policy, args.listen, args.audit.as_deref())
}
