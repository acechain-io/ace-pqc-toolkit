// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! ace-migrate: replaces the private key files of TLS servers with keys
//! derived from an ACE sealed artifact. Existing keys cannot become derived
//! keys; they are replaced, and their files are left for the operator to
//! destroy.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod acme;
mod apply;
mod der;
mod endpoint;
mod inventory;
mod nginx;
mod plan;
mod scan;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result = match args.next().as_deref() {
        Some("inventory") => cmd_inventory(args),
        Some("plan") => cmd_plan(args),
        Some("apply") => cmd_apply(args),
        Some("-h" | "--help" | "help") => {
            usage();
            Ok(())
        }
        _ => {
            usage();
            Err(2)
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

fn usage() {
    eprintln!(
        "\
usage:
  ace-migrate inventory [--path DIR_OR_FILE]... [--nginx-conf FILE]... [--endpoint HOST:PORT]...
      [--format json|md] -o OUT
  ace-migrate plan --inventory INVENTORY.json --artifact PATH [--alg P-256|ML-DSA-65|Ed25519]
      [--domain DOMAIN] [--agent SOCKET [--agent-id ID]] [--acme-directory URL --webroot DIR]
      [--cert-dir DIR] -o PLAN.json
  ace-migrate apply PLAN.json [--acme-directory URL] [--acme-email EMAIL] [--acme-ca PEM]
      [--webroot DIR] [--nsupdate SERVER[:PORT] --tsig-key FILE --zone ZONE] [--log FILE] [--dry-run]

inventory lists certificates and private keys in files, in the files nginx
names (includes followed), and on live endpoints (openssl s_client), with
findings: quantum-vulnerable, chrome-p256-ca, p256-server-key, expires-soon,
key-file-exposed, key-file-on-disk; endpoints also report X25519MLKEM768.
plan makes one entry per nginx key file: an ACE key (default P-256, the one
public CAs and browsers accept; ML-DSA-65 is for internal services) at an
unused index, and a certificate source: self-signed where the current one
is, ACME with --acme-directory for P-256 keys, and otherwise a CSR. The plan
is JSON and may be edited.
apply obtains each certificate, switches ssl_certificate and
ssl_certificate_key, runs nginx -t, reloads, and checks that the endpoint
serves the ACE key; a failure restores the configuration and the next entry
follows. The log (default PLAN.result.json) makes a second run skip verified
entries; a CSR entry completes on a later run once its certificate is at
new_certificate. --nsupdate publishes TLSA 3 1 1 records with TSIG. Old key
files are never deleted; the log lists those no configuration names.
Programs: ACE, OPENSSL, NGINX, NSUPDATE, or each on PATH. ace needs
ACE_PROVIDER and the credential (ACE_PASSPHRASE or ACE_CRED_SOURCE); so does
nginx -t for ace://sa= keys."
    );
}

/// Options that take a value, and flags; repeats collect.
struct Args {
    values: Vec<(String, String)>,
    flags: Vec<String>,
    positional: Vec<String>,
}

impl Args {
    fn parse(args: impl Iterator<Item = String>, valued: &[&str], flags: &[&str]) -> Result<Self, u8> {
        let mut out = Args { values: Vec::new(), flags: Vec::new(), positional: Vec::new() };
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            if valued.contains(&arg.as_str()) {
                let value = args.next().ok_or_else(|| fail(2, &format!("{arg} needs a value")))?;
                out.values.push((arg, value));
            } else if flags.contains(&arg.as_str()) {
                out.flags.push(arg);
            } else if arg.starts_with('-') {
                return Err(fail(2, &format!("unknown option {arg}")));
            } else {
                out.positional.push(arg);
            }
        }
        Ok(out)
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.values.iter().filter(|(k, _)| k == name).map(|(_, v)| v.clone()).collect()
    }

    fn one(&self, name: &str) -> Result<Option<String>, u8> {
        match self.all(name).as_slice() {
            [] => Ok(None),
            [value] => Ok(Some(value.clone())),
            _ => Err(fail(2, &format!("{name} is given more than once"))),
        }
    }

    fn required(&self, name: &str) -> Result<String, u8> {
        self.one(name)?.ok_or_else(|| fail(2, &format!("{name} is required")))
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
}

fn fail(code: u8, message: &str) -> u8 {
    eprintln!("ace-migrate: {message}");
    code
}

fn write_output(path: &str, text: &str) -> Result<(), u8> {
    std::fs::write(path, text).map_err(|err| fail(1, &format!("{path}: {err}")))
}

fn cmd_inventory(args: impl Iterator<Item = String>) -> Result<(), u8> {
    let args = Args::parse(args, &["--path", "--nginx-conf", "--endpoint", "--format", "-o"], &[])?;
    if !args.positional.is_empty() {
        return Err(fail(2, "inventory takes no positional arguments"));
    }
    let out = args.required("-o")?;
    let format = args.one("--format")?.unwrap_or_else(|| "json".into());
    let sources = inventory::Sources {
        paths: args.all("--path").into_iter().map(PathBuf::from).collect(),
        nginx: args.all("--nginx-conf").into_iter().map(PathBuf::from).collect(),
        endpoints: args.all("--endpoint"),
    };
    if sources.paths.is_empty() && sources.nginx.is_empty() && sources.endpoints.is_empty() {
        return Err(fail(2, "inventory needs --path, --nginx-conf or --endpoint"));
    }
    let inv = inventory::build(&sources);
    let text = match format.as_str() {
        "json" => serde_json::to_string_pretty(&inv).map_err(|err| fail(1, &err.to_string()))? + "\n",
        "md" => inventory::markdown(&inv),
        _ => return Err(fail(2, "--format is json or md")),
    };
    for err in &inv.errors {
        eprintln!("ace-migrate: {err}");
    }
    write_output(&out, &text)
}

fn cmd_plan(args: impl Iterator<Item = String>) -> Result<(), u8> {
    let args = Args::parse(
        args,
        &["--inventory", "--artifact", "--alg", "--domain", "--agent", "--agent-id", "--acme-directory", "--webroot", "--cert-dir", "-o"],
        &[],
    )?;
    if !args.positional.is_empty() {
        return Err(fail(2, "plan takes no positional arguments"));
    }
    let out = args.required("-o")?;
    let path = args.required("--inventory")?;
    let text = std::fs::read_to_string(&path).map_err(|err| fail(1, &format!("{path}: {err}")))?;
    let inv: inventory::Inventory = serde_json::from_str(&text).map_err(|err| fail(1, &format!("{path}: {err}")))?;
    let alg = args.one("--alg")?.unwrap_or_else(|| "P-256".into());
    if !plan::ALGORITHMS.contains(&alg.as_str()) {
        return Err(fail(2, "--alg is P-256, ML-DSA-65 or Ed25519"));
    }
    // The URI and ace both name the artifact by its absolute path.
    let artifact = args.required("--artifact")?;
    let artifact = match std::fs::canonicalize(&artifact) {
        Ok(path) => path.display().to_string(),
        Err(_) if Path::new(&artifact).is_absolute() => artifact,
        Err(_) => return Err(fail(1, &format!("{artifact}: not found; give the absolute path it has on the server"))),
    };
    let acme = match (args.one("--acme-directory")?, args.one("--webroot")?) {
        (Some(directory), Some(webroot)) => Some((directory, webroot)),
        (None, None) => None,
        _ => return Err(fail(2, "--acme-directory and --webroot go together")),
    };
    let agent = match (args.one("--agent")?, args.one("--agent-id")?) {
        (Some(socket), id) => Some((socket, id.unwrap_or_else(|| "default".into()))),
        (None, None) => None,
        (None, Some(_)) => return Err(fail(2, "--agent-id needs --agent")),
    };
    let opts = plan::Options {
        artifact,
        alg,
        domain: args.one("--domain")?.unwrap_or_else(|| "tls-server".into()),
        agent,
        acme,
        cert_dir: args.one("--cert-dir")?,
    };
    let plan = plan::build(&inv, &opts).map_err(|err| fail(1, &err))?;
    for entry in &plan.entries {
        println!("{}: {} -> {}", entry.id, entry.key.value, entry.key_uri);
    }
    let text = serde_json::to_string_pretty(&plan).map_err(|err| fail(1, &err.to_string()))? + "\n";
    write_output(&out, &text)
}

fn cmd_apply(args: impl Iterator<Item = String>) -> Result<(), u8> {
    let args = Args::parse(
        args,
        &["--acme-directory", "--acme-email", "--acme-ca", "--webroot", "--nsupdate", "--tsig-key", "--zone", "--log"],
        &["--dry-run"],
    )?;
    let [plan] = args.positional.as_slice() else {
        return Err(fail(2, "apply takes one PLAN.json"));
    };
    let dns = match (args.one("--nsupdate")?, args.one("--tsig-key")?, args.one("--zone")?) {
        (Some(server), Some(tsig_key), Some(zone)) => Some(apply::Dns { server, tsig_key, zone }),
        (None, None, None) => None,
        _ => return Err(fail(2, "--nsupdate, --tsig-key and --zone go together")),
    };
    let plan = PathBuf::from(plan);
    // Backups are named in the log by absolute path, to be found from anywhere.
    let log = args.one("--log")?.map_or_else(|| apply::default_log(&plan), PathBuf::from);
    let log = std::path::absolute(&log).map_err(|err| fail(1, &format!("{}: {err}", log.display())))?;
    let opts = apply::Options {
        log,
        plan,
        acme_directory: args.one("--acme-directory")?,
        acme_email: args.one("--acme-email")?,
        acme_ca: args.one("--acme-ca")?,
        webroot: args.one("--webroot")?,
        dns,
        dry_run: args.flag("--dry-run"),
    };
    match apply::run(&opts) {
        Ok(true) => Ok(()),
        Ok(false) => Err(1),
        Err(err) => Err(fail(1, &err)),
    }
}
