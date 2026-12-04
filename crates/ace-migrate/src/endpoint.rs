// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! Live TLS endpoints through `openssl s_client`: the chain a server sends,
//! and whether it negotiates X25519MLKEM768.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::scan::{self, Chain};

const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Endpoint {
    pub endpoint: String,
    pub chain: Option<Chain>,
    /// Whether a TLS 1.3 handshake offering only X25519MLKEM768 succeeds.
    pub x25519mlkem768: Option<bool>,
    pub error: Option<String>,
}

pub fn openssl() -> String {
    std::env::var("OPENSSL").unwrap_or_else(|_| "openssl".to_string())
}

/// s_client's standard output, after the handshake and an immediate close.
fn s_client(connect: &str, server_name: Option<&str>, extra: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(openssl());
    cmd.args(["s_client", "-connect", connect]);
    if let Some(name) = server_name {
        cmd.args(["-servername", name]);
    }
    cmd.args(extra).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|err| format!("cannot run {}: {err}", openssl()))?;
    let mut stdout = child.stdout.take().expect("piped");
    let reader = std::thread::spawn(move || {
        let mut out = String::new();
        let _ = stdout.read_to_string(&mut out);
        out
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < TIMEOUT => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{connect}: no answer within {}s", TIMEOUT.as_secs()));
            }
        }
    }
    reader.join().map_err(|_| "s_client output lost".to_string())
}

/// The certificates the server sends, leaf first, as DER.
pub fn fetch_chain(connect: &str, server_name: Option<&str>) -> Result<Vec<Vec<u8>>, String> {
    let out = s_client(connect, server_name, &["-showcerts"])?;
    let certs = scan::parse_bytes(out.as_bytes()).certificates;
    if certs.is_empty() {
        return Err(format!("{connect}: no certificate (handshake failed)"));
    }
    Ok(certs)
}

pub fn negotiates_x25519mlkem768(connect: &str, server_name: Option<&str>) -> Result<bool, String> {
    let out = s_client(connect, server_name, &["-tls1_3", "-groups", "X25519MLKEM768"])?;
    Ok(out.lines().any(|line| {
        (line.starts_with("Negotiated TLS1.3 group:") || line.starts_with("Server Temp Key:"))
            && line.contains("X25519MLKEM768")
    }))
}

/// The name to send as SNI: the host of HOST:PORT unless it is an address.
pub fn host_name(endpoint: &str) -> Option<&str> {
    let host = endpoint.rsplit_once(':').map_or(endpoint, |(host, _)| host);
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    (bare.parse::<std::net::IpAddr>().is_err() && !bare.is_empty()).then_some(host)
}

pub fn inspect(endpoint: &str, now: i64) -> Endpoint {
    let sni = host_name(endpoint);
    let chain = fetch_chain(endpoint, sni).and_then(|ders| scan::chain(endpoint, &ders, now, true));
    let (chain, error) = match chain {
        Ok(chain) => (Some(chain), None),
        Err(err) => (None, Some(err)),
    };
    let x25519mlkem768 = chain.as_ref().and_then(|_| negotiates_x25519mlkem768(endpoint, sni).ok());
    Endpoint { endpoint: endpoint.to_string(), chain, x25519mlkem768, error }
}

#[cfg(test)]
mod tests {
    use super::host_name;

    #[test]
    fn sni_is_sent_for_names_only() {
        assert_eq!(host_name("www.example.test:443"), Some("www.example.test"));
        assert_eq!(host_name("127.0.0.1:8443"), None);
        assert_eq!(host_name("[::1]:443"), None);
    }
}
