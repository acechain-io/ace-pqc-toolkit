// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! A certificate from an ACME CA for a CSR that `ace issue` made, with
//! http-01 answered from a webroot. The account key is new each time: the
//! account holds nothing worth keeping across runs.

use std::path::{Path, PathBuf};

use instant_acme::{Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy};

pub struct Acme<'a> {
    pub directory: &'a str,
    pub email: Option<&'a str>,
    /// A root for the ACME server's own TLS certificate, for private CAs.
    pub ca: Option<&'a str>,
}

/// The certificate chain in PEM, leaf first.
fn token_ok(token: &str) -> bool {
    (1..=256).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn obtain(acme: &Acme, names: &[String], webroot: &Path, csr_der: &[u8]) -> Result<String, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("ACME: {err}"))?;
    let mut tokens = Vec::new();
    let result = runtime.block_on(order(acme, names, webroot, csr_der, &mut tokens));
    // Challenge responses are public, but leave nothing behind.
    for token in tokens {
        let _ = std::fs::remove_file(token);
    }
    result.map_err(|err| format!("ACME: {err}"))
}

async fn order(
    acme: &Acme<'_>,
    names: &[String],
    webroot: &Path,
    csr_der: &[u8],
    tokens: &mut Vec<PathBuf>,
) -> Result<String, String> {
    let builder = match acme.ca {
        Some(ca) => Account::builder_with_root(ca),
        None => Account::builder(),
    }
    .map_err(|err| err.to_string())?;
    let contact = acme.email.map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let new_account = NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false };
    let (account, _) = builder
        .create(&new_account, acme.directory.to_string(), None)
        .await
        .map_err(|err| format!("account: {err}"))?;
    let identifiers: Vec<Identifier> = names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await.map_err(|err| format!("order: {err}"))?;

    let dir = webroot.join(".well-known/acme-challenge");
    std::fs::create_dir_all(&dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    let mut authorizations = order.authorizations();
    while let Some(authz) = authorizations.next().await {
        let mut authz = authz.map_err(|err| format!("authorization: {err}"))?;
        match authz.status {
            AuthorizationStatus::Pending => {}
            AuthorizationStatus::Valid => continue,
            status => return Err(format!("authorization is {status:?}")),
        }
        let mut challenge = authz.challenge(ChallengeType::Http01).ok_or("the CA offers no http-01 challenge")?;
        // The token names a file under the webroot: only base64url (RFC 8555
        // section 8.1), never a path that a CA could point elsewhere.
        if !token_ok(&challenge.token) {
            return Err("the CA sent a challenge token that is not base64url".into());
        }
        let path = dir.join(&challenge.token);
        std::fs::write(&path, challenge.key_authorization().as_str()).map_err(|err| format!("{}: {err}", path.display()))?;
        tokens.push(path);
        challenge.set_ready().await.map_err(|err| format!("challenge: {err}"))?;
    }
    let status = order.poll_ready(&RetryPolicy::default()).await.map_err(|err| format!("validation: {err}"))?;
    if status != OrderStatus::Ready {
        return Err(format!("order is {status:?}, not ready; is {} served at /.well-known/acme-challenge/?", webroot.display()));
    }
    order.finalize_csr(csr_der).await.map_err(|err| format!("finalize: {err}"))?;
    order.poll_certificate(&RetryPolicy::default()).await.map_err(|err| format!("certificate: {err}"))
}

#[cfg(test)]
mod tests {
    use super::token_ok;

    #[test]
    fn only_base64url_tokens_name_challenge_files() {
        assert!(token_ok("LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"));
        for bad in ["", "/etc/passwd", "../x", "a/b", "a.b", "a b", "a\\b", "%2e%2e"] {
            assert!(!token_ok(bad), "{bad}");
        }
        assert!(!token_ok(&"a".repeat(257)));
    }
}
