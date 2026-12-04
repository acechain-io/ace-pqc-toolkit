// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! `ace-migrate apply`: for each plan entry, a certificate for the ACE key,
//! the nginx directives switched to it, `nginx -t`, a reload, and a check
//! that the endpoint serves the new key; on any failure the configuration
//! is restored. The result log makes a second run skip what is done.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::acme::{self, Acme};
use crate::endpoint;
use crate::inventory::canonical;
use crate::nginx;
use crate::plan::{usable_name, Entry, Plan, Source};
use crate::scan;

/// How long a reloaded nginx may take to serve the new key.
const VERIFY_FOR: Duration = Duration::from_secs(15);
/// TTL of published TLSA records.
const TLSA_TTL: u32 = 300;

pub struct Options {
    pub plan: PathBuf,
    pub log: PathBuf,
    pub acme_directory: Option<String>,
    pub acme_email: Option<String>,
    pub acme_ca: Option<String>,
    pub webroot: Option<String>,
    pub dns: Option<Dns>,
    pub dry_run: bool,
}

pub struct Dns {
    pub server: String,
    pub tsig_key: String,
    pub zone: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Verified,
    Failed,
    AwaitingCertificate,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Outcome {
    pub id: String,
    pub status: Status,
    pub message: Option<String>,
    pub fingerprint: Option<String>,
    pub certificate: Option<String>,
    pub old_key: String,
    pub backups: Vec<String>,
    pub tlsa: Vec<String>,
    pub dns: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Log {
    pub entries: Vec<Outcome>,
    /// Old key files that no planned configuration names any more. They are
    /// never deleted here: destroy them once the operator has confirmed.
    pub old_keys_ready_to_destroy: Vec<String>,
    pub old_keys_still_referenced: Vec<String>,
    /// Why no old key could be called unused: a configuration did not parse.
    #[serde(default)]
    pub old_keys_undetermined: Option<String>,
}

pub fn default_log(plan: &Path) -> PathBuf {
    let name = plan.file_name().map_or("plan".into(), |n| n.to_string_lossy().into_owned());
    let stem = name.strip_suffix(".json").unwrap_or(&name);
    plan.with_file_name(format!("{stem}.result.json"))
}

/// Ok(true) when every entry is verified or waits for its certificate.
pub fn run(opts: &Options) -> Result<bool, String> {
    let text = std::fs::read_to_string(&opts.plan).map_err(|err| format!("{}: {err}", opts.plan.display()))?;
    let plan: Plan = serde_json::from_str(&text).map_err(|err| format!("{}: {err}", opts.plan.display()))?;
    // Only a log that does not exist yet starts empty: one that cannot be
    // read must not be overwritten, as it records old keys and backups.
    let mut log: Log = match std::fs::read_to_string(&opts.log) {
        Ok(text) => serde_json::from_str(&text).map_err(|err| format!("{}: {err}", opts.log.display()))?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Log::default(),
        Err(err) => return Err(format!("{}: {err}", opts.log.display())),
    };
    let mut ok = true;
    for entry in &plan.entries {
        let previous = log.entries.iter().position(|o| o.id == entry.id);
        if let Some(i) = previous.filter(|&i| log.entries[i].status == Status::Verified) {
            let outcome = &mut log.entries[i];
            if opts.dns.is_some() && outcome.dns.as_deref() != Some("published") && !opts.dry_run {
                publish_tlsa(&plan, entry, opts, outcome);
                ok &= dns_ok(outcome);
                save(&opts.log, &log)?;
            }
            println!("{}: already verified, skipped", entry.id);
            continue;
        }
        if opts.dry_run {
            dry_run(&plan, entry, opts);
            continue;
        }
        let outcome = migrate(&plan, entry, opts);
        match outcome.status {
            Status::Verified => {
                ok &= dns_ok(&outcome);
                println!("{}: verified {}", entry.id, outcome.certificate.as_deref().unwrap_or(""));
            }
            Status::AwaitingCertificate => println!("{}: {}", entry.id, outcome.message.as_deref().unwrap_or("")),
            Status::Failed => {
                ok = false;
                println!("{}: failed: {}", entry.id, outcome.message.as_deref().unwrap_or(""));
            }
        }
        match previous {
            Some(i) => log.entries[i] = outcome,
            None => log.entries.push(outcome),
        }
        save(&opts.log, &log)?;
    }
    if !opts.dry_run {
        old_keys(&plan, &mut log);
        save(&opts.log, &log)?;
        for key in &log.old_keys_ready_to_destroy {
            println!("ready to destroy after confirmation: {key}");
        }
        if let Some(reason) = &log.old_keys_undetermined {
            println!("old keys: none can be called unused, because {reason}");
        }
    }
    Ok(ok)
}

/// A verified entry whose records did not go out fails the run, so that
/// the operator runs it again; only the records are retried.
fn dns_ok(outcome: &Outcome) -> bool {
    match outcome.dns.as_deref() {
        Some(failure) if failure != "published" => {
            println!("{}: TLSA {failure}", outcome.id);
            false
        }
        _ => true,
    }
}

fn save(path: &Path, log: &Log) -> Result<(), String> {
    let text = serde_json::to_string_pretty(log).map_err(|err| err.to_string())?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text + "\n")
        .and_then(|_| std::fs::rename(&tmp, path))
        .map_err(|err| format!("{}: {err}", path.display()))
}

fn dry_run(plan: &Plan, entry: &Entry, opts: &Options) {
    let source = match source(entry, opts) {
        Ok(Source::Acme { directory, webroot }) => format!("ACME from {directory}, http-01 in {webroot}"),
        Ok(Source::SelfSigned) => "self-signed".into(),
        Ok(Source::Csr) => format!("CSR at {}", entry.csr),
        Err(err) => format!("error: {err}"),
    };
    let check = rewritten(entry).map_or_else(|err| format!("cannot rewrite: {err}"), |_| "can be rewritten".into());
    println!(
        "{}: {} index {} ({source}); {}:{} key {} -> {}; certificate {} -> {}; {check}; artifact {}",
        entry.id,
        plan.alg,
        entry.index,
        entry.key.config,
        entry.key.line,
        entry.key.raw,
        entry.key_uri,
        entry.certificate.raw,
        entry.new_certificate,
        plan.artifact
    );
}

fn migrate(plan: &Plan, entry: &Entry, opts: &Options) -> Outcome {
    let mut outcome = Outcome {
        id: entry.id.clone(),
        status: Status::Failed,
        message: None,
        fingerprint: None,
        certificate: None,
        old_key: entry.key.value.clone(),
        backups: Vec::new(),
        tlsa: Vec::new(),
        dns: None,
        updated_at: scan::rfc3339(scan::now()),
    };
    let result = (|| {
        let fingerprint = ace_fingerprint(plan, entry)?;
        outcome.fingerprint = Some(fingerprint.clone());
        if !certificate(plan, entry, opts, &fingerprint)? {
            return Ok(Status::AwaitingCertificate);
        }
        outcome.certificate = Some(entry.new_certificate.clone());
        install(entry, &fingerprint, &backup_dir(&opts.log), &mut outcome.backups)?;
        Ok(Status::Verified)
    })();
    match result {
        Ok(status) => {
            outcome.status = status;
            if status == Status::AwaitingCertificate {
                outcome.message = Some(format!(
                    "send {} to the CA and place the certificate at {}, then run apply again",
                    entry.csr, entry.new_certificate
                ));
            }
        }
        Err(err) => outcome.message = Some(err),
    }
    if outcome.status == Status::Verified && opts.dns.is_some() {
        publish_tlsa(plan, entry, opts, &mut outcome);
    }
    outcome
}

fn tool(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.to_string())
}

fn run_tool(cmd: &mut Command, what: &str) -> Result<String, String> {
    let out = cmd.stdin(Stdio::null()).output().map_err(|err| format!("{what}: {err}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = stderr.lines().rev().take(3).collect();
        return Err(format!("{what} failed: {}", tail.into_iter().rev().collect::<Vec<_>>().join(" / ")));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn ace(plan: &Plan, entry: &Entry, command: &str) -> Command {
    let mut cmd = Command::new(tool("ACE", "ace"));
    cmd.args([command, &plan.artifact, "-a", &plan.alg, "-d", &plan.domain, "-i", &entry.index.to_string()]);
    cmd
}

/// SHA-256 of the derived public key, as `ace inspect` prints it.
fn ace_fingerprint(plan: &Plan, entry: &Entry) -> Result<String, String> {
    let out = run_tool(&mut ace(plan, entry, "inspect"), "ace inspect")?;
    out.lines()
        .find_map(|l| l.strip_prefix("fingerprint: "))
        .map(str::to_string)
        .ok_or_else(|| "ace inspect printed no fingerprint".into())
}

fn certificate_names(entry: &Entry) -> Result<Vec<String>, String> {
    let names: Vec<String> = entry.server_names.iter().filter(|n| usable_name(n)).cloned().collect();
    if names.is_empty() {
        return Err("no server_name can be a certificate name".into());
    }
    Ok(names)
}

/// `ace issue` puts the CN first in subjectAltName and then each --san; a
/// single name is repeated so that the certificate has a subjectAltName,
/// which browsers and ACME CAs require.
fn ace_issue(plan: &Plan, entry: &Entry, csr: bool, out: &str) -> Result<(), String> {
    let names = certificate_names(entry)?;
    let mut cmd = ace(plan, entry, "issue");
    cmd.args(["-n", &names[0]]);
    let sans = if names.len() == 1 { &names[..] } else { &names[1..] };
    for name in sans {
        cmd.args(["--san", name]);
    }
    if csr {
        cmd.arg("--csr");
    }
    cmd.args(["-o", out]);
    run_tool(&mut cmd, "ace issue").map(|_| ())
}

fn source(entry: &Entry, opts: &Options) -> Result<Source, String> {
    Ok(match &entry.source {
        Source::Acme { directory, webroot } => Source::Acme {
            directory: opts.acme_directory.clone().unwrap_or_else(|| directory.clone()),
            webroot: opts.webroot.clone().unwrap_or_else(|| webroot.clone()),
        },
        Source::SelfSigned => Source::SelfSigned,
        Source::Csr => Source::Csr,
    })
}

fn leaf_fingerprint(path: &str) -> Result<String, String> {
    let contents = scan::read_file(Path::new(path))?;
    let leaf = contents.certificates.first().ok_or_else(|| format!("{path}: no certificate"))?;
    Ok(scan::certificate(leaf, 0)?.key_fingerprint)
}

/// Whether the entry's new certificate is in place, obtaining it if it can.
/// A certificate already there, from a CA after a CSR or from an earlier
/// run, is used when it is for the ACE key.
fn certificate(plan: &Plan, entry: &Entry, opts: &Options, fingerprint: &str) -> Result<bool, String> {
    let path = &entry.new_certificate;
    if !Path::new(path).exists() {
        match source(entry, opts)? {
            Source::SelfSigned => ace_issue(plan, entry, false, path)?,
            Source::Csr => {
                if !Path::new(&entry.csr).exists() {
                    ace_issue(plan, entry, true, &entry.csr)?;
                }
                return Ok(false);
            }
            Source::Acme { directory, webroot } => {
                ace_issue(plan, entry, true, &entry.csr)?;
                let pem = std::fs::read(&entry.csr).map_err(|err| format!("{}: {err}", entry.csr))?;
                let csr = x509_parser::pem::parse_x509_pem(&pem)
                    .map_err(|_| format!("{}: not a PEM request", entry.csr))?
                    .1
                    .contents;
                let acme = Acme {
                    directory: &directory,
                    email: opts.acme_email.as_deref(),
                    ca: opts.acme_ca.as_deref(),
                };
                let chain = acme::obtain(&acme, &certificate_names(entry)?, Path::new(&webroot), &csr)?;
                std::fs::write(path, chain).map_err(|err| format!("{path}: {err}"))?;
            }
        }
    }
    let found = leaf_fingerprint(path)?;
    if found != fingerprint {
        return Err(format!("{path} is for key {found}, not the ACE key {fingerprint}"));
    }
    Ok(true)
}

/// The configuration files with the entry's two directives changed.
fn rewritten(entry: &Entry) -> Result<Vec<(String, String, String)>, String> {
    let mut files: Vec<(String, String, String)> = Vec::new();
    let edits = [
        (&entry.key, "ssl_certificate_key", entry.key_uri.as_str()),
        (&entry.certificate, "ssl_certificate", entry.new_certificate.as_str()),
    ];
    for (reference, name, new) in edits {
        let i = match files.iter().position(|f| f.0 == reference.config) {
            Some(i) => i,
            None => {
                let text = std::fs::read_to_string(&reference.config).map_err(|err| format!("{}: {err}", reference.config))?;
                files.push((reference.config.clone(), text.clone(), text));
                files.len() - 1
            }
        };
        files[i].2 = nginx::rewrite(&files[i].2, &[(name, reference.line, &reference.raw, new)])
            .map_err(|err| format!("{}: {err}", reference.config))?;
    }
    Ok(files)
}

fn nginx(root: &str, args: &[&str], what: &str) -> Result<(), String> {
    run_tool(Command::new(tool("NGINX", "nginx")).args(args).args(["-c", root]), what).map(|_| ())
}

fn backup_dir(log: &Path) -> PathBuf {
    let name = log.file_name().map_or("result".into(), |n| n.to_string_lossy().into_owned());
    log.with_file_name(format!("{}.backups", name.strip_suffix(".json").unwrap_or(&name)))
}

/// Rewrites, tests, reloads and verifies; restores the files on failure.
/// Backups sit in `dir`, apart from the configuration, where no include
/// glob can pick them up.
fn install(entry: &Entry, fingerprint: &str, dir: &Path, backups: &mut Vec<String>) -> Result<(), String> {
    let files = rewritten(entry)?;
    std::fs::create_dir_all(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    for (n, (path, original, _)) in files.iter().enumerate() {
        let base = Path::new(path).file_name().map_or("config".into(), |f| f.to_string_lossy().into_owned());
        let backup = dir.join(format!("{}.{n}.{base}", entry.id));
        std::fs::write(&backup, original).map_err(|err| format!("{}: {err}", backup.display()))?;
        backups.push(backup.display().to_string());
    }
    let restore = |reload: bool, why: String| -> String {
        let mut why = why;
        for (path, original, _) in &files {
            if let Err(err) = replace_file(Path::new(path), original.as_bytes()) {
                why.push_str(&format!("; restoring {path} failed: {err}"));
            }
        }
        // Only a reload put the changed configuration into service.
        if reload {
            if let Err(err) = nginx(&entry.root_config, &["-s", "reload"], "nginx -s reload") {
                why.push_str(&format!("; reload after restoring: {err}"));
            }
        }
        why + "; configuration restored"
    };
    for (path, _, changed) in &files {
        if let Err(err) = replace_file(Path::new(path), changed.as_bytes()) {
            return Err(restore(false, format!("{path}: {err}")));
        }
    }
    nginx(&entry.root_config, &["-t"], "nginx -t").map_err(|err| restore(false, err))?;
    nginx(&entry.root_config, &["-s", "reload"], "nginx -s reload").map_err(|err| restore(true, err))?;
    verify(entry, fingerprint).map_err(|err| restore(true, err))
}

/// The endpoint presents the ACE key, once the new workers answer.
fn verify(entry: &Entry, fingerprint: &str) -> Result<(), String> {
    let sni = entry.server_names.iter().find(|n| usable_name(n) && !n.starts_with("*.")).map(String::as_str);
    let start = Instant::now();
    loop {
        let served = endpoint::fetch_chain(&entry.connect, sni)
            .and_then(|chain| scan::certificate(&chain[0], 0))
            .map(|leaf| leaf.key_fingerprint);
        match served {
            Ok(found) if found == fingerprint => return Ok(()),
            _ if start.elapsed() < VERIFY_FOR => std::thread::sleep(Duration::from_millis(200)),
            Ok(found) => return Err(format!("{} serves key {found}, not {fingerprint}", entry.connect)),
            Err(err) => return Err(err),
        }
    }
}

/// TLSA 3 1 1 for every name of the entry inside the zone, added beside any
/// old record: clients that cached the old one keep working until it is
/// withdrawn.
fn publish_tlsa(plan: &Plan, entry: &Entry, opts: &Options, outcome: &mut Outcome) {
    let Some(dns) = &opts.dns else { return };
    let zone = dns.zone.trim_end_matches('.');
    let result = (|| {
        let mut records = Vec::new();
        for name in entry.server_names.iter().filter(|n| usable_name(n) && !n.starts_with("*.")) {
            if name != zone && !name.ends_with(&format!(".{zone}")) {
                continue;
            }
            let mut cmd = ace(plan, entry, "dns");
            cmd.args(["-n", name, "--port", &entry.port.to_string()]);
            records.push(run_tool(&mut cmd, "ace dns")?.trim().to_string());
        }
        if records.is_empty() {
            return Err(format!("no server name in zone {zone}"));
        }
        nsupdate(dns, &records)?;
        Ok(records)
    })();
    match result {
        Ok(records) => {
            outcome.tlsa = records;
            outcome.dns = Some("published".into());
        }
        Err(err) => outcome.dns = Some(format!("failed: {err}")),
    }
}

/// `NAME. IN TLSA 3 1 1 HEX` as an RFC 2136 update, signed with TSIG.
fn nsupdate_script(dns: &Dns, records: &[String]) -> Result<String, String> {
    let server = match dns.server.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => format!("{host} {port}"),
        _ => dns.server.clone(),
    };
    let mut script = format!("server {server}\nzone {}\n", dns.zone);
    for record in records {
        let (name, rest) = record.split_once(' ').ok_or_else(|| format!("unexpected record {record}"))?;
        script.push_str(&format!("update add {name} {TLSA_TTL} {rest}\n"));
    }
    script.push_str("send\n");
    Ok(script)
}

fn nsupdate(dns: &Dns, records: &[String]) -> Result<(), String> {
    use std::io::Write;
    let script = nsupdate_script(dns, records)?;
    let mut child = Command::new(tool("NSUPDATE", "nsupdate"))
        .args(["-k", &dns.tsig_key])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("nsupdate: {err}"))?;
    child.stdin.take().expect("piped").write_all(script.as_bytes()).map_err(|err| format!("nsupdate: {err}"))?;
    let out = child.wait_with_output().map_err(|err| format!("nsupdate: {err}"))?;
    if !out.status.success() {
        return Err(format!("nsupdate failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

/// Old key files of verified entries, split by whether a planned
/// configuration still names them.
fn old_keys(plan: &Plan, log: &mut Log) {
    let mut roots: Vec<&str> = plan.entries.iter().map(|e| e.root_config.as_str()).collect();
    roots.sort();
    roots.dedup();
    // A configuration that does not parse may still name any key: then no
    // key is called unused.
    let mut referenced = Vec::new();
    for root in roots {
        match nginx::key_files(Path::new(root)) {
            Ok(keys) => referenced.extend(keys.iter().map(|k| canonical(k))),
            Err(err) => {
                log.old_keys_ready_to_destroy.clear();
                log.old_keys_still_referenced.clear();
                log.old_keys_undetermined = Some(format!("{root} does not parse: {err}"));
                return;
            }
        }
    }
    log.old_keys_undetermined = None;
    let mut ready = Vec::new();
    let mut still = Vec::new();
    for outcome in log.entries.iter().filter(|o| o.status == Status::Verified) {
        let key = canonical(&outcome.old_key);
        let list = if referenced.contains(&key) { &mut still } else { &mut ready };
        if !list.contains(&key) {
            list.push(key);
        }
    }
    log.old_keys_ready_to_destroy = ready;
    log.old_keys_still_referenced = still;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nsupdate_adds_records_with_a_ttl() {
        let dns = Dns { server: "127.0.0.1:5300".into(), tsig_key: "k".into(), zone: "example.test".into() };
        let script = nsupdate_script(&dns, &["_443._tcp.www.example.test. IN TLSA 3 1 1 ab12".into()]).unwrap();
        assert_eq!(
            script,
            "server 127.0.0.1 5300\nzone example.test\nupdate add _443._tcp.www.example.test. 300 IN TLSA 3 1 1 ab12\nsend\n"
        );
        let v6 = Dns { server: "2001:db8::53".into(), ..dns };
        assert!(nsupdate_script(&v6, &[]).unwrap().starts_with("server 2001:db8::53\n"));
    }

    #[test]
    fn log_names_follow_the_plan() {
        assert_eq!(default_log(Path::new("/w/plan.json")), Path::new("/w/plan.result.json"));
        assert_eq!(backup_dir(Path::new("/w/plan.result.json")), Path::new("/w/plan.result.backups"));
    }
}

/// Replaces a configuration file whole or not at all: a new file beside it,
/// with its owner and mode, renamed over it. Writing in place would leave a
/// truncated configuration if the disk filled or the process died, and nginx
/// would not start again. A symlink (as in sites-enabled) is kept: the file
/// it points to is the one replaced.
fn replace_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let target = std::fs::canonicalize(path)?;
    let meta = std::fs::metadata(&target)?;
    let mut tmp = target.clone().into_os_string();
    tmp.push(format!(".ace-migrate.{}.tmp", std::process::id()));
    let tmp = std::path::PathBuf::from(tmp);
    let written = (|| {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        file.write_all(contents)?;
        let new = file.metadata()?;
        if (new.uid(), new.gid()) != (meta.uid(), meta.gid()) {
            std::os::unix::fs::fchown(&file, Some(meta.uid()), Some(meta.gid()))?;
        }
        file.set_permissions(meta.permissions())?;
        file.sync_all()?;
        std::fs::rename(&tmp, &target)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}
