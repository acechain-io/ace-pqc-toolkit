// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use ace_core::{
    create_artifact, harden_process, load_new_credential, load_process_credential, public_key, read_artifact, replace_artifact, rotate, seal, unseal_file, wrap_for_import, Alg, Profile, SealedArtifact,
};
use sha2::{Digest, Sha256};

mod anchor;
mod trustchain;

fn main() -> ExitCode {
    // ace holds REV and credentials; a crash must not write them to a core file.
    harden_process();
    restore_sigpipe();
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        usage();
        return ExitCode::from(2);
    };
    let result = match cmd.as_str() {
        "init" => cmd_init(&mut args),
        "inspect" => cmd_inspect(&mut args),
        "issue" => cmd_issue(&mut args),
        "dns" => trustchain::cmd_dns(&mut args),
        "rotate" => cmd_rotate(&mut args),
        "wrap-key" => cmd_wrap_key(&mut args),
        "agent-key" => cmd_agent_key(&mut args),
        "policy" => cmd_policy(&mut args),
        "anchor" => anchor::cmd_anchor(&mut args),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => {
            eprintln!("ace: unknown command {other}");
            usage();
            Err(2)
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

fn restore_sigpipe() {
    #[cfg(unix)]
    unsafe {
        extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
        }
        signal(13, 0);
    }
}

fn usage() {
    eprintln!(
        "\
usage:
  ace init [-o FILE] [--profile mobile|standard|paranoid]
  ace inspect FILE [-a ALG]... [-d DOMAIN] [-i INDEX]
  ace issue FILE -o CERT -n CN [--san NAME]... [-a ALG] [-d DOMAIN] [-i INDEX] [--days N] [--csr]
  ace dns FILE -n NAME [-a ALG] [-d DOMAIN] [-i INDEX] [--port N]
  ace dns FILE -n NAME [-a ALG] [-d DOMAIN] [-i INDEX] --xid [--epoch N]
  ace rotate IN OUT [--profile mobile|standard|paranoid]
  ace agent-key (-o NEWFILE | FILE)
  ace policy signer KEY
  ace policy sign KEY POLICY
  ace anchor record FILE -n NAME [-d DOMAIN] [--count N]
  ace anchor label FILE -n NAME [-d DOMAIN] [--count N]
  ace anchor proof FILE -n NAME -a ALG [-d DOMAIN] [-i INDEX] [--count N]
  ace anchor sign FILE --seq N [--previous STATEMENT] [--revoke ALG:MIN]...
      [--authorize ALG:INDEX:HEX]... [--next RECORD] [-d DOMAIN] [--count N] -o OUT
  ace anchor verify (--anchor RECORD | --state PIN) [--state PIN]
      (--proof RECORD | -a ALG [-d DOMAIN] [-i INDEX]) (--public HEX | --spki DER)
      [--statement BUNDLE] [--server-name NAME --san NAME...]
  ace wrap-key FILE -a P-256|Ed25519 [-d DOMAIN] [-i INDEX] --to RSA.der --to-sha256 HEX -o OUT

Credential: ACE_CRED_SOURCE or ACE_PASSPHRASE. ACE_CRED_SOURCE is one of
env:NAME, file:PATH, fd:N, tpm2:HANDLE,SALT,NAME[,pcr:SEL], exec:/PROGRAM.
rotate changes the credential and keeps every key. It reads the new one from
ACE_CRED_SOURCE_NEW or ACE_PASSPHRASE_NEW. IN and OUT may be the same file.
init and rotate never overwrite a file, except IN itself when OUT is the same
path. They never write through a symlink.
Old copies of the artifact still open with the old credential.
Artifacts are ACE-GF sealed artifacts (draft-acelabs-acegf-protocol, 74 bytes).
--profile is the ACE-GF Sealing Profile: mobile (Argon2id 64 MiB), standard
(256 MiB, the default) or paranoid (1 GiB). Credentials are UTF-8 and are
NFKC-normalized. Keys are ACE-GF Derive outputs; -d is a registered Usage
Domain: signing, encryption, authentication, key-wrapping, tls-server
(default), tls-client, or key-anchor; -i is below 2^32.
inspect defaults to domain tls-server, index 0, and ML-DSA-65, Ed25519,
ML-KEM-768, X25519. -a all lists every derived algorithm.
fingerprint is SHA-256 of the raw public-key bytes.
The uri line is what OpenSSL and patched nginx use as the key.
issue signs a certificate with OpenSSL 3.5 and prints the nginx server lines.
dns prints a TLSA 3 1 1 record for a DNSSEC zone. The port defaults to 443.
--xid prints the _xid record instead.
anchor is a hash-only trust anchor for DANE: record prints the anchor's TXT
record, proof a key's inclusion proof, sign an SLH-DSA statement that revokes
keys, authorizes keys outside the tree, or names a next anchor, and verify
checks a public key against a pinned anchor. --state keeps the client's pin:
the anchor, the last statement's seq and hash, and every revocation seen;
revocations are never lifted. label prints the DNS name that binds the anchor
in a CA-issued certificate (issue --san); verify --server-name, with the
certificate's names in --san, requires the certificate to name both the
server and the label, so that a first pin rests on the CA and Certificate
Transparency rather than on DNSSEC alone. A statement bundle is statement
files back to back, oldest first, as a site publishes them; verify applies
those that continue from the pin, following hand-overs. Statements must
repeat earlier revocations, and seq grows across hand-overs; --previous takes
the last statement of a bundle and copies its revocations.
See docs/DANE_PQ_ANCHOR.md.
agent-key creates a caller key for aced over vsock, or reads one, and prints
the key= value that names it in the aced policy.
policy signs aced policies: KEY is a key from agent-key, held by the policy
administrator. signer prints its public key, the file aced --policy-signer
reads; sign writes POLICY.sig. A signed policy must carry serial=N, greater
than the serial of the policy it replaces.
wrap-key encrypts one derived private key to an HSM's RSA public key (DER
SubjectPublicKeyInfo, 3072 bits or more) for import as a non-extractable key.
--to-sha256 is the key's SHA-256 as obtained from the HSM over a trusted path.
OUT is in the CKM_RSA_AES_KEY_WRAP format; its first rsa-oaep-bytes bytes
unwrap with CKM_RSA_PKCS_OAEP and the rest with CKM_AES_KEY_WRAP_PAD.
Set ACE_PROVIDER to ace_provider.so or .dylib, and OPENSSL to the 3.5 binary."
    );
}

struct Flags {
    profile: Option<Profile>,
    output: Option<String>,
    domain: String,
    saw_domain: bool,
    index: u64,
    saw_index: bool,
    algs: Vec<String>,
    positional: Vec<String>,
    cn: Option<String>,
    days: Option<u32>,
    csr: bool,
    provider: Option<String>,
    epoch: Option<u64>,
    port: Option<u16>,
    xid: bool,
    to: Option<String>,
    to_sha256: Option<String>,
    sans: Vec<String>,
}

fn parse_flags(args: &mut impl Iterator<Item = String>) -> Result<Flags, u8> {
    let mut flags = Flags {
        profile: None,
        output: None,
        domain: "tls-server".to_string(),
        saw_domain: false,
        index: 0,
        saw_index: false,
        algs: Vec::new(),
        positional: Vec::new(),
        cn: None,
        days: None,
        csr: false,
        provider: None,
        epoch: None,
        port: None,
        xid: false,
        to: None,
        to_sha256: None,
        sans: Vec::new(),
    };
    while let Some(arg) = args.next() {
        let value = match arg.as_str() {
            "--profile" | "-a" | "-d" | "-i" | "-n" | "--days" | "--provider" | "--epoch"
            | "--port" | "--to" | "--to-sha256" | "--san" => {
                args.next().ok_or_else(|| {
                    eprintln!("ace: {arg} needs a value");
                    2
                })?
            }
            "--csr" => {
                flags.csr = true;
                continue;
            }
            "--xid" => {
                flags.xid = true;
                continue;
            }
            "-o" => {
                let path = args.next().ok_or_else(|| {
                    eprintln!("ace: -o needs a path");
                    2
                })?;
                flags.output = Some(path);
                continue;
            }
            _ if arg.starts_with('-') => {
                eprintln!("ace: unknown option {arg}");
                return Err(2);
            }
            _ => {
                flags.positional.push(arg);
                continue;
            }
        };
        match arg.as_str() {
            "--profile" => {
                flags.profile = Some(Profile::parse(&value).map_err(|_| {
                    eprintln!("ace: --profile is mobile, standard, or paranoid");
                    2
                })?);
            }
            "-a" => flags.algs.push(value),
            "-d" => {
                flags.saw_domain = true;
                flags.domain = value;
            }
            "-i" => {
                flags.saw_index = true;
                flags.index = value.parse().map_err(|_| {
                    eprintln!("ace: -i is not an integer");
                    2
                })?;
            }
            "-n" => flags.cn = Some(value),
            "--days" => {
                flags.days = Some(value.parse().map_err(|_| {
                    eprintln!("ace: --days is not an integer");
                    2
                })?);
            }
            "--provider" => flags.provider = Some(value),
            "--to" => flags.to = Some(value),
            "--to-sha256" => flags.to_sha256 = Some(value),
            "--san" => flags.sans.push(value),
            "--epoch" => {
                flags.epoch = Some(value.parse().map_err(|_| {
                    eprintln!("ace: --epoch is not an integer");
                    2
                })?);
            }
            "--port" => {
                flags.port = Some(value.parse().map_err(|_| {
                    eprintln!("ace: --port is not a port number");
                    2
                })?);
            }
            _ => unreachable!(),
        }
    }
    Ok(flags)
}

fn reject_identity_flags(cmd: &str, flags: &Flags) -> Result<(), u8> {
    if flags.saw_domain || flags.saw_index || !flags.algs.is_empty() {
        eprintln!("ace {cmd}: algorithm, domain, and index are selected with inspect");
        return Err(2);
    }
    Ok(())
}

/// The ACE-GF Sealing Profile for a new artifact; Standard unless chosen.
fn profile(flags: &Flags) -> Profile {
    flags.profile.unwrap_or(Profile::Standard)
}

fn reject_issue_flags(cmd: &str, flags: &Flags) -> Result<(), u8> {
    if flags.cn.is_some()
        || flags.csr
        || flags.days.is_some()
        || flags.provider.is_some()
        || flags.epoch.is_some()
        || flags.port.is_some()
        || flags.xid
        || flags.to.is_some()
        || flags.to_sha256.is_some()
        || !flags.sans.is_empty()
    {
        eprintln!("ace {cmd}: -n, --csr, --days, --provider, --epoch, --port, --xid, --san, --to, and --to-sha256 belong to issue, dns, or wrap-key");
        return Err(2);
    }
    Ok(())
}

fn cmd_init(args: &mut impl Iterator<Item = String>) -> Result<(), u8> {
    let flags = parse_flags(args)?;
    reject_identity_flags("init", &flags)?;
    reject_issue_flags("init", &flags)?;
    if flags.positional.len() > 1 || (flags.output.is_some() && !flags.positional.is_empty()) {
        eprintln!("ace init: too many arguments");
        return Err(2);
    }
    let path = flags
        .output
        .clone()
        .or_else(|| flags.positional.first().cloned())
        .unwrap_or_else(|| "identity.sa".to_string());
    let cred = load_process_credential().map_err(|err| {
        eprintln!("ace: credential unavailable ({err}); set ACE_CRED_SOURCE or ACE_PASSPHRASE");
        1
    })?;
    let sa = seal(profile(&flags), cred.as_slice()).map_err(|err| {
        eprintln!("ace: seal failed ({err})");
        1
    })?;
    write_sa(Path::new(&path), &sa, create_artifact)?;
    println!("{path}");
    Ok(())
}

fn cmd_inspect(args: &mut impl Iterator<Item = String>) -> Result<(), u8> {
    let flags = parse_flags(args)?;
    reject_issue_flags("inspect", &flags)?;
    if flags.profile.is_some() || flags.output.is_some() {
        eprintln!("ace inspect: only FILE, -a, -d, and -i are accepted");
        return Err(2);
    }
    if flags.positional.len() != 1 {
        eprintln!("ace inspect: expected one FILE");
        return Err(2);
    }
    if flags.domain.is_empty() {
        eprintln!("ace inspect: domain is empty");
        return Err(2);
    }
    let path = &flags.positional[0];
    let session = unseal_file(Path::new(path)).map_err(|err| {
        eprintln!("ace: unseal failed ({err})");
        1
    })?;
    let bytes = read_artifact(Path::new(path)).map_err(|_| {
        eprintln!("ace: cannot read {path}");
        1
    })?;
    let sa = ace_core::parse_sa_bytes(&bytes).map_err(|err| {
        eprintln!("ace: artifact rejected ({err})");
        1
    })?;
    let absolute = std::fs::canonicalize(path).map_err(|_| {
        eprintln!("ace: cannot resolve {path}");
        1
    })?;
    let absolute = absolute.to_str().ok_or_else(|| {
        eprintln!("ace: path is not valid UTF-8");
        1
    })?;
    // Without -a, or with -a all, the algorithms the domain permits; an
    // algorithm named with -a must be permitted.
    let named = !flags.algs.is_empty() && !flags.algs.iter().any(|a| a == "all");
    let names: Vec<String> = selected_algs(&flags.algs)?
        .into_iter()
        .filter(|name| named || Alg::parse(name).is_ok_and(|a| a.permitted_in(&flags.domain)))
        .collect();
    println!("file: {absolute}");
    println!("profile: {}", sa.profile().name());
    println!("auth_index: {}", sa.auth_index());
    println!("domain: {}", flags.domain);
    println!("index: {}", flags.index);
    for name in names {
        let alg = Alg::parse(&name).map_err(|_| {
            eprintln!("ace inspect: unknown algorithm {name}");
            2
        })?;
        if !alg.permitted_in(&flags.domain) {
            eprintln!(
                "ace inspect: {} keys are not permitted in domain {}; signature algorithms take signing, \
                 authentication, tls-server, tls-client or key-anchor, the others encryption or key-wrapping",
                alg.spec_id(),
                flags.domain
            );
            return Err(2);
        }
        let pk = public_key(&session, alg, &flags.domain, flags.index).map_err(|err| {
            eprintln!("ace: public key {} failed ({err})", alg.spec_id());
            1
        })?;
        println!("algorithm: {}", alg.spec_id());
        println!("public: {}", hex(&pk));
        println!("fingerprint: {}", fingerprint(&pk));
        println!("uri: {}", ace_uri(absolute, alg.spec_id(), &flags.domain, flags.index));
    }
    Ok(())
}

/// A DNS host name, or a wildcard one: labels of letters, digits, and '-'.
fn host_name_ok(name: &str) -> bool {
    let name = name.strip_prefix("*.").unwrap_or(name);
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn cmd_issue(args: &mut impl Iterator<Item = String>) -> Result<(), u8> {
    let flags = parse_flags(args)?;
    if flags.profile.is_some() {
        eprintln!("ace issue: the profile is fixed when the artifact is created");
        return Err(2);
    }
    if flags.port.is_some() || flags.xid {
        eprintln!("ace issue: --port and --xid belong to dns");
        return Err(2);
    }
    if flags.positional.len() != 1 || flags.output.is_none() {
        eprintln!("ace issue: expected FILE and -o CERT");
        return Err(2);
    }
    let cn = flags.cn.as_deref().ok_or_else(|| {
        eprintln!("ace issue: -n CN is required");
        2
    })?;
    // OpenSSL's -subj reads '/' as a new RDN, '+' as a multi-valued one and
    // '\' as an escape.
    if cn.is_empty() || cn.chars().any(|c| matches!(c, '/' | '+' | '\\') || c.is_control()) {
        eprintln!("ace issue: CN must not be empty or contain '/', '+', or '\\'");
        return Err(2);
    }
    if flags.domain.is_empty() {
        eprintln!("ace issue: domain is empty");
        return Err(2);
    }
    // Names go into an OpenSSL config value, where ',' and '$' have meaning:
    // host names only.
    if flags.sans.iter().any(|n| !host_name_ok(n)) || (!flags.sans.is_empty() && !host_name_ok(cn)) {
        eprintln!("ace issue: --san, and -n with --san, take a DNS host name (letters, digits, '-', '.', a leading '*.')");
        return Err(2);
    }
    if flags.algs.len() > 1 {
        eprintln!("ace issue: pass one -a, or omit it for ML-DSA-65");
        return Err(2);
    }
    let days = flags.days.unwrap_or(365);
    if !flags.csr && days == 0 {
        eprintln!("ace issue: --days must be at least 1");
        return Err(2);
    }
    let alg = Alg::parse(flags.algs.first().map(String::as_str).unwrap_or("ML-DSA-65")).map_err(|_| {
        eprintln!("ace issue: unknown algorithm");
        2
    })?;
    let sigalg = tls_sigalg(alg).ok_or_else(|| {
        eprintln!("ace issue: {} cannot sign a certificate", alg.spec_id());
        2
    })?;
    let path = &flags.positional[0];
    let session = unseal_file(Path::new(path)).map_err(|err| {
        eprintln!("ace: unseal failed ({err})");
        1
    })?;
    let absolute = std::fs::canonicalize(path).map_err(|_| {
        eprintln!("ace: cannot resolve {path}");
        1
    })?;
    let absolute = absolute.to_str().ok_or_else(|| {
        eprintln!("ace: path is not valid UTF-8");
        1
    })?;
    let pk = public_key(&session, alg, &flags.domain, flags.index).map_err(|err| {
        eprintln!("ace: public key {} failed ({err})", alg.spec_id());
        1
    })?;
    let uri = ace_uri(absolute, alg.spec_id(), &flags.domain, flags.index);
    let provider = provider_path(flags.provider.as_deref())?;
    let openssl = env::var("OPENSSL").unwrap_or_else(|_| "openssl".to_string());
    require_openssl_35(&openssl)?;
    let out = flags.output.unwrap();
    if let Some(parent) = Path::new(&out).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|_| {
                eprintln!("ace: cannot create {}", parent.display());
                1
            })?;
        }
    }
    let tmp = TempDir::new()?;
    let cnf = tmp.path.join("openssl.cnf");
    std::fs::write(&cnf, provider_cnf(&provider)).map_err(|_| {
        eprintln!("ace: cannot write OpenSSL config");
        1
    })?;
    let mut cmd = Command::new(&openssl);
    cmd.env("OPENSSL_CONF", &cnf);
    prepend_library_path(&mut cmd, &provider);
    cmd.arg("req").arg("-new");
    if !flags.sans.is_empty() {
        // The CN first, then the extra names, such as an anchor's label.
        let names: Vec<String> =
            std::iter::once(cn).chain(flags.sans.iter().map(String::as_str)).map(|n| format!("DNS:{n}")).collect();
        cmd.arg("-addext").arg(format!("subjectAltName={}", names.join(",")));
    }
    if flags.csr {
        cmd.arg("-key").arg(&uri).arg("-subj").arg(format!("/CN={cn}")).arg("-out").arg(&out);
    } else {
        cmd.arg("-x509")
            .arg("-key")
            .arg(&uri)
            .arg("-subj")
            .arg(format!("/CN={cn}"))
            .arg("-days")
            .arg(days.to_string())
            .arg("-out")
            .arg(&out);
    }
    let status = cmd.status().map_err(|_| {
        eprintln!("ace issue: cannot run {openssl}");
        1
    })?;
    if !status.success() {
        eprintln!("ace issue: openssl req failed");
        return Err(1);
    }
    let produced = std::fs::canonicalize(&out).map_err(|_| {
        eprintln!("ace: cannot resolve {out}");
        1
    })?;
    let produced = produced.to_str().ok_or_else(|| {
        eprintln!("ace: certificate path is not valid UTF-8");
        1
    })?;
    println!("algorithm: {}", alg.spec_id());
    println!("fingerprint: {}", fingerprint(&pk));
    println!("uri: {uri}");
    if flags.csr {
        println!("csr: {produced}");
    } else {
        println!("certificate: {produced}");
        println!("ssl_certificate \"{produced}\";");
    }
    println!("ssl_certificate_key \"{uri}\";");
    println!("ssl_protocols TLSv1.3;");
    println!("ssl_conf_command Groups X25519MLKEM768;");
    println!("ssl_conf_command SignatureAlgorithms {sigalg};");
    Ok(())
}

fn tls_sigalg(alg: Alg) -> Option<&'static str> {
    match alg {
        Alg::MlDsa44 => Some("mldsa44"),
        Alg::MlDsa65 => Some("mldsa65"),
        Alg::MlDsa87 => Some("mldsa87"),
        Alg::Ed25519 => Some("ed25519"),
        Alg::P256 => Some("ecdsa_secp256r1_sha256"),
        _ => None,
    }
}

fn provider_path(flag: Option<&str>) -> Result<PathBuf, u8> {
    let raw = if let Some(path) = flag {
        path.to_string()
    } else {
        env::var("ACE_PROVIDER").map_err(|_| {
            eprintln!("ace issue: set ACE_PROVIDER to ace_provider.so or .dylib, or pass --provider");
            2
        })?
    };
    let path = PathBuf::from(&raw);
    if !path.is_file() {
        eprintln!("ace issue: provider not found at {raw}");
        return Err(1);
    }
    path.canonicalize().map_err(|_| {
        eprintln!("ace issue: cannot resolve {raw}");
        1
    })
}

fn require_openssl_35(openssl: &str) -> Result<(), u8> {
    let output = Command::new(openssl).arg("version").output().map_err(|_| {
        eprintln!("ace issue: cannot run {openssl}; set OPENSSL to OpenSSL 3.5");
        1
    })?;
    let text = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() || !text.starts_with("OpenSSL 3.5") {
        eprintln!(
            "ace issue: {openssl} must be OpenSSL 3.5 (got {})",
            text.trim()
        );
        return Err(1);
    }
    Ok(())
}

fn provider_cnf(provider: &Path) -> String {
    let module = provider.display();
    format!(
        "\
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
alg_section = algorithm_sect
ssl_conf = ssl_sect

[provider_sect]
default = default_sect
ace = ace_sect

[default_sect]
activate = 1

[ace_sect]
activate = 1
module = \"{module}\"

[algorithm_sect]
default_properties = \"?provider=default\"

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
Groups = X25519MLKEM768:X25519:prime256v1
MinProtocol = TLSv1.2
"
    )
}

fn prepend_library_path(cmd: &mut Command, provider: &Path) {
    let mut dirs = Vec::new();
    if let Ok(dir) = env::var("ACE_FFI_DIR") {
        dirs.push(dir);
    }
    if let Some(parent) = provider.parent() {
        dirs.push(parent.display().to_string());
    }
    if dirs.is_empty() {
        return;
    }
    for key in ["DYLD_LIBRARY_PATH", "LD_LIBRARY_PATH"] {
        let mut value = dirs.join(":");
        if let Ok(old) = env::var(key) {
            if !old.is_empty() {
                value.push(':');
                value.push_str(&old);
            }
        }
        cmd.env(key, value);
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Result<Self, u8> {
        // OpenSSL loads a module named by a file in here, so the directory must
        // be new and private. An existing one is an error, never reused.
        let mut random = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| {
                eprintln!("ace: cannot read /dev/urandom");
                1
            })?;
        let path = env::temp_dir().join(format!("ace-issue-{}", hex(&random)));
        std::fs::DirBuilder::new().mode(0o700).create(&path).map_err(|_| {
            eprintln!("ace: cannot create {}", path.display());
            1
        })?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn selected_algs(requested: &[String]) -> Result<Vec<String>, u8> {
    const DEFAULT: &[&str] = &["ML-DSA-65", "Ed25519", "ML-KEM-768", "X25519"];
    const ALL: &[&str] = &[
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "Ed25519",
        "P-256",
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "X25519",
        "X25519MLKEM768",
    ];
    let source: Vec<String> = if requested.is_empty() {
        DEFAULT.iter().map(|s| (*s).to_string()).collect()
    } else {
        requested.to_vec()
    };
    let mut names = Vec::new();
    for name in source {
        if name == "all" {
            for alg in ALL {
                push_unique(&mut names, (*alg).to_string());
            }
        } else {
            push_unique(&mut names, name);
        }
    }
    if names.is_empty() {
        eprintln!("ace inspect: no algorithm selected");
        return Err(2);
    }
    Ok(names)
}

fn push_unique(names: &mut Vec<String>, name: String) {
    if !names.iter().any(|existing| existing == &name) {
        names.push(name);
    }
}

fn fingerprint(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn ace_uri(path: &str, alg: &str, domain: &str, index: u64) -> String {
    format!(
        "ace://sa={}?alg={}&domain={}&index={}",
        encode_query(path),
        encode_query(alg),
        encode_query(domain),
        index
    )
}

fn encode_query(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn cmd_rotate(args: &mut impl Iterator<Item = String>) -> Result<(), u8> {
    let flags = parse_flags(args)?;
    reject_identity_flags("rotate", &flags)?;
    reject_issue_flags("rotate", &flags)?;
    if flags.output.is_some() {
        eprintln!("ace rotate: expected IN OUT");
        return Err(2);
    }
    if flags.positional.len() != 2 {
        eprintln!("ace rotate: expected IN OUT");
        return Err(2);
    }
    let old = load_process_credential().map_err(|err| {
        eprintln!("ace: credential unavailable ({err}); set ACE_CRED_SOURCE or ACE_PASSPHRASE");
        1
    })?;
    let new = load_new_credential().map_err(|err| {
        eprintln!("ace: new credential unavailable ({err}); set ACE_CRED_SOURCE_NEW or ACE_PASSPHRASE_NEW");
        1
    })?;
    let bytes = read_artifact(Path::new(&flags.positional[0])).map_err(|_| {
        eprintln!("ace: cannot read {}", flags.positional[0]);
        1
    })?;
    let sa = ace_core::parse_sa_bytes(&bytes).map_err(|err| {
        eprintln!("ace: artifact rejected ({err})");
        1
    })?;
    // The artifact keeps its profile unless --profile names another.
    let rotated = rotate(&sa, old.as_slice(), new.as_slice(), flags.profile.unwrap_or(sa.profile())).map_err(|err| {
        eprintln!("ace: rotate failed ({err})");
        1
    })?;
    // Only the artifact being rotated may be replaced, never another identity.
    let same = flags.positional[0] == flags.positional[1];
    let write = if same { replace_artifact } else { create_artifact };
    write_sa(Path::new(&flags.positional[1]), &rotated, write)?;
    println!("{}", flags.positional[1]);
    Ok(())
}

fn cmd_agent_key(args: &mut impl Iterator<Item = String>) -> Result<(), u8> {
    use ace_core::agent::CallerKey;
    let args: Vec<String> = args.collect();
    let key = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["-o", path] => CallerKey::create(Path::new(path)).map_err(|_| {
            eprintln!("ace agent-key: cannot create {path}; it must not exist yet");
            1
        })?,
        [path] if !path.starts_with('-') => CallerKey::load(Path::new(path)).map_err(|_| {
            eprintln!("ace agent-key: {path} is not a caller key");
            1
        })?,
        _ => {
            eprintln!("ace agent-key: expected -o NEWFILE or FILE");
            return Err(2);
        }
    };
    println!("key={}", hex(&key.id()));
    Ok(())
}

fn cmd_policy(args: &mut impl Iterator<Item = String>) -> Result<(), u8> {
    use ace_core::agent::CallerKey;
    let args: Vec<String> = args.collect();
    let load = |path: &str| {
        CallerKey::load(Path::new(path)).map_err(|_| {
            eprintln!("ace policy: {path} is not a key from ace agent-key");
            1
        })
    };
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["signer", key] => {
            println!("{}", hex(&load(key)?.public()));
            Ok(())
        }
        ["sign", key, policy] => {
            let key = load(key)?;
            let text = std::fs::read(policy).map_err(|err| {
                eprintln!("ace policy: cannot read {policy}: {err}");
                1
            })?;
            let sig = key.sign_policy(&text).map_err(|_| {
                eprintln!("ace policy: signing failed");
                1
            })?;
            // Written beside and renamed, so that aced never reads half a
            // signature. The temporary file must be new (O_EXCL), so neither
            // a file already there nor a planted symlink is written through.
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let (tmp, out) = (format!("{policy}.sig.{}.tmp", std::process::id()), format!("{policy}.sig"));
            let written = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&tmp)
                .and_then(|mut file| file.write_all(&sig).and_then(|()| file.sync_all()))
                .and_then(|()| std::fs::rename(&tmp, &out));
            if written.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            written.map_err(|err| {
                eprintln!("ace policy: cannot write {out}: {err}");
                1
            })?;
            println!("{out}");
            Ok(())
        }
        _ => {
            eprintln!("ace policy: expected signer KEY or sign KEY POLICY");
            Err(2)
        }
    }
}

fn cmd_wrap_key(args: &mut impl Iterator<Item = String>) -> Result<(), u8> {
    let flags = parse_flags(args)?;
    let (Some(to), Some(expected), Some(output), [path], [alg]) = (
        flags.to.as_deref(),
        flags.to_sha256.as_deref(),
        flags.output.as_deref(),
        flags.positional.as_slice(),
        flags.algs.as_slice(),
    ) else {
        eprintln!("ace wrap-key: expected FILE, one -a, --to, --to-sha256, and -o");
        return Err(2);
    };
    if flags.profile.is_some()
        || flags.cn.is_some()
        || flags.csr
        || flags.days.is_some()
        || flags.provider.is_some()
        || flags.epoch.is_some()
        || flags.port.is_some()
        || flags.xid
        || flags.domain.is_empty()
    {
        eprintln!("ace wrap-key: only FILE, -a, -d, -i, --to, --to-sha256, and -o are accepted");
        return Err(2);
    }
    let alg = Alg::parse(alg).map_err(|_| {
        eprintln!("ace wrap-key: unknown algorithm {alg}");
        2
    })?;
    let wrapping_key = std::fs::read(to).map_err(|_| {
        eprintln!("ace: cannot read {to}");
        1
    })?;
    // The file could have been swapped on its way here; the digest came another way.
    if fingerprint(&wrapping_key) != expected.to_ascii_lowercase() {
        eprintln!("ace wrap-key: SHA-256 of {to} does not match --to-sha256");
        return Err(1);
    }
    let session = unseal_file(Path::new(path)).map_err(|err| {
        eprintln!("ace: unseal failed ({err})");
        1
    })?;
    let public = public_key(&session, alg, &flags.domain, flags.index).map_err(|err| {
        eprintln!("ace: public key {} failed ({err})", alg.spec_id());
        1
    })?;
    let wrapped = wrap_for_import(&session, alg, &flags.domain, flags.index, &wrapping_key)
        .map_err(|err| {
            match err {
                ace_core::Error::UnsupportedAlg => eprintln!(
                    "ace wrap-key: only P-256 and Ed25519 keys are wrapped; RSA would not protect a post-quantum key"
                ),
                _ => eprintln!("ace wrap-key: {to} is not an RSA key of 3072 to 16384 bits ({err})"),
            }
            1
        })?;
    create_artifact(Path::new(output), &wrapped.bytes).map_err(|err| {
        eprintln!("ace: cannot create {output} ({err})");
        1
    })?;
    println!("wrapped: {output}");
    println!("algorithm: {}", alg.spec_id());
    println!("domain: {}", flags.domain);
    println!("index: {}", flags.index);
    println!("public: {}", hex(&public));
    println!("fingerprint: {}", fingerprint(&public));
    println!("rsa-oaep-bytes: {}", wrapped.rsa_len);
    Ok(())
}

fn write_sa(
    path: &Path,
    sa: &SealedArtifact,
    write: fn(&Path, &[u8]) -> std::io::Result<()>,
) -> Result<(), u8> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|_| {
                eprintln!("ace: cannot create {}", parent.display());
                1
            })?;
        }
    }
    write(path, sa.to_pem().as_bytes()).map_err(|err| {
        eprintln!("ace: cannot write {}: {err}", path.display());
        1
    })
}

#[cfg(test)]
mod tests {
    use super::trustchain::{dnssec_https, spki, tlsa};
    use super::{ace_uri, encode_query, fingerprint, hex, host_name_ok, TempDir};
    use ace_core::Alg;
    use std::os::unix::fs::PermissionsExt;

    /// Names reach an OpenSSL config value: nothing that splits or expands it.
    #[test]
    fn issue_takes_host_names_only() {
        for good in ["example.com", "*.example.com", "ka-abc234.www.example.com", "a-b.c"] {
            assert!(host_name_ok(good), "{good}");
        }
        for bad in ["", "a,DNS:evil.com", "$ENV::HOME", "a b", "-a.com", "a..com", "a.com.", "*", "a.*.com", "x@y"] {
            assert!(!host_name_ok(bad), "{bad}");
        }
    }

    #[test]
    fn fingerprint_is_sha256_of_the_raw_public_key() {
        assert_eq!(
            fingerprint(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            fingerprint(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn uri_keeps_a_plain_path_and_encodes_query_delimiters() {
        assert_eq!(
            ace_uri("/opt/ace/sa/identity.sa", "ML-DSA-65", "tls-server", 0),
            "ace://sa=/opt/ace/sa/identity.sa?alg=ML-DSA-65&domain=tls-server&index=0"
        );
        assert_eq!(encode_query("a b&c"), "a%20b%26c");
        assert_eq!(
            encode_query("service-auth:example.com"),
            "service-auth:example.com"
        );
    }

    #[test]
    fn dnssec_record_is_one_pasteable_https_rr() {
        assert_eq!(
            dnssec_https("example.com", "ab", "ML-DSA-65", "tls-server", 0, 0),
            "_xid.example.com. IN HTTPS 1 . xid-fp=\"ab\" xid-alg=\"acegf-v1\" xid-sig=\"ML-DSA-65\" xid-context=\"tls-server:0\" xid-epoch=\"0\""
        );
    }

    #[test]
    fn tlsa_record_uses_port_and_absolute_name() {
        assert_eq!(
            tlsa("example.com", 8443, "ab"),
            "_8443._tcp.example.com. IN TLSA 3 1 1 ab"
        );
        assert_eq!(tlsa("example.com.", 443, "ab"), "_443._tcp.example.com. IN TLSA 3 1 1 ab");
    }

    #[test]
    fn spki_headers_match_the_standard_encodings() {
        for (alg, header) in [
            (Alg::Ed25519, "302a300506032b6570032100"),
            (Alg::P256, "3059301306072a8648ce3d020106082a8648ce3d030107034200"),
            (Alg::MlDsa44, "30820532300b060960864801650304031103820521" ),
            (Alg::MlDsa65, "308207b2300b0609608648016503040312038207a1"),
            (Alg::MlDsa87, "30820a32300b060960864801650304031303820a21"),
        ] {
            let pk = vec![0xaa; alg.public_len()];
            let der = spki(alg, &pk).unwrap();
            assert!(hex(&der).starts_with(header), "{}", alg.spec_id());
            assert!(der.ends_with(&pk));
        }
        assert!(spki(Alg::X25519, &[0; 32]).is_none());
    }

    #[test]
    fn temp_dirs_are_private_and_distinct() {
        let (a, b) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        assert_ne!(a.path, b.path);
        assert_eq!(std::fs::metadata(&a.path).unwrap().permissions().mode() & 0o777, 0o700);
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}
