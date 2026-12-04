// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! nginx configuration: the server blocks, their names, listen addresses,
//! certificates and keys, with `include` followed; and in-place rewriting
//! of one directive's argument.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Includes nested deeper than this are a loop.
const MAX_DEPTH: usize = 16;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Word(Word),
    Semi,
    Open,
    Close,
}

#[derive(Clone, Debug, PartialEq)]
struct Word {
    text: String,
    /// Byte range in the file, quotes included.
    start: usize,
    end: usize,
    line: usize,
}

#[derive(Clone, Debug)]
struct Directive {
    name: String,
    args: Vec<String>,
    file: PathBuf,
    line: usize,
    block: Option<Vec<Directive>>,
}

/// Where a certificate or key directive is, and what it names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reference {
    /// The argument as written.
    pub raw: String,
    /// A path made absolute against the configuration prefix, or the
    /// argument itself for URIs, engine keys and variables.
    pub value: String,
    pub config: String,
    pub line: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Server {
    pub root_config: String,
    pub config: String,
    pub line: usize,
    pub server_names: Vec<String>,
    pub listen: Vec<String>,
    pub certificates: Vec<Reference>,
    pub keys: Vec<Reference>,
}

impl Reference {
    /// A key nginx reads from a file, which is what is replaced.
    pub fn is_file(&self) -> bool {
        !(self.raw.contains("://") || self.raw.starts_with("engine:") || self.raw.starts_with("data:") || self.raw.contains('$'))
    }
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let bytes = src.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    let mut line = 1;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b';' => {
                toks.push(Tok::Semi);
                i += 1;
            }
            b'{' => {
                toks.push(Tok::Open);
                i += 1;
            }
            b'}' => {
                toks.push(Tok::Close);
                i += 1;
            }
            b'"' | b'\'' => {
                let (start, start_line) = (i, line);
                let mut text = Vec::new();
                i += 1;
                loop {
                    let Some(&b) = bytes.get(i) else {
                        return Err(format!("line {start_line}: unterminated quote"));
                    };
                    i += 1;
                    match b {
                        b'\\' if i < bytes.len() => {
                            // nginx keeps the backslash except before a quote
                            // or another backslash.
                            let next = bytes[i];
                            if next != c && next != b'\\' {
                                text.push(b);
                            }
                            text.push(next);
                            i += 1;
                        }
                        _ if b == c => break,
                        b'\n' => {
                            line += 1;
                            text.push(b);
                        }
                        _ => text.push(b),
                    }
                }
                let text = String::from_utf8(text).map_err(|_| format!("line {start_line}: not UTF-8"))?;
                toks.push(Tok::Word(Word { text, start, end: i, line: start_line }));
            }
            _ => {
                let start = i;
                // `${name}` is a variable, not a block.
                let mut in_var = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if in_var {
                        in_var = b != b'}';
                    } else if b == b'{' && i > start && bytes[i - 1] == b'$' {
                        in_var = true;
                    } else if b == b'\\' && i + 1 < bytes.len() {
                        // As in nginx: a backslash keeps the next byte in the word.
                        i += 1;
                    } else if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{') {
                        // nginx does not end an unquoted word at '}'.
                        break;
                    }
                    i += 1;
                }
                toks.push(Tok::Word(Word { text: src[start..i].to_string(), start, end: i, line }));
            }
        }
    }
    Ok(toks)
}

struct Parser<'a> {
    prefix: &'a Path,
    depth: usize,
}

impl Parser<'_> {
    fn file(&mut self, path: &Path) -> Result<Vec<Directive>, String> {
        if self.depth > MAX_DEPTH {
            return Err(format!("{}: includes nested too deep", path.display()));
        }
        let src = std::fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?;
        let toks = tokenize(&src).map_err(|err| format!("{}: {err}", path.display()))?;
        let mut pos = 0;
        self.depth += 1;
        let directives = self.block(path, &toks, &mut pos, false);
        self.depth -= 1;
        directives
    }

    fn block(&mut self, path: &Path, toks: &[Tok], pos: &mut usize, nested: bool) -> Result<Vec<Directive>, String> {
        let mut out = Vec::new();
        let mut words: Vec<Word> = Vec::new();
        let at = |words: &[Word]| format!("{}:{}", path.display(), words.first().map_or(0, |w| w.line));
        while let Some(tok) = toks.get(*pos) {
            *pos += 1;
            match tok {
                Tok::Word(word) => words.push(word.clone()),
                Tok::Semi => {
                    if words.is_empty() {
                        continue;
                    }
                    let directive = self.directive(path, std::mem::take(&mut words), None);
                    if directive.name == "include" {
                        for arg in &directive.args {
                            let line = directive.line;
                            out.extend(self.include(arg).map_err(|err| format!("{}:{line}: {err}", path.display()))?);
                        }
                    } else {
                        out.push(directive);
                    }
                }
                Tok::Open => {
                    if words.is_empty() {
                        return Err(format!("{}: block without a name", path.display()));
                    }
                    let inner = self.block(path, toks, pos, true)?;
                    out.push(self.directive(path, std::mem::take(&mut words), Some(inner)));
                }
                Tok::Close => {
                    if !nested || !words.is_empty() {
                        return Err(format!("{}: unexpected '}}'", at(&words)));
                    }
                    return Ok(out);
                }
            }
        }
        if nested || !words.is_empty() {
            return Err(format!("{}: unexpected end of file", path.display()));
        }
        Ok(out)
    }

    fn directive(&self, path: &Path, words: Vec<Word>, block: Option<Vec<Directive>>) -> Directive {
        Directive {
            name: words[0].text.clone(),
            line: words[0].line,
            args: words[1..].iter().map(|w| w.text.clone()).collect(),
            file: path.to_path_buf(),
            block,
        }
    }

    /// Relative include patterns are relative to the prefix, the directory
    /// of the main configuration file, as nginx resolves them.
    fn include(&mut self, pattern: &str) -> Result<Vec<Directive>, String> {
        let full = absolute(self.prefix, pattern);
        // nginx expands includes with glob(3), whose * skips dot files.
        let options = glob::MatchOptions { require_literal_leading_dot: true, ..glob::MatchOptions::new() };
        let mut paths: Vec<PathBuf> = glob::glob_with(&full, options)
            .map_err(|err| format!("include {pattern}: {err}"))?
            .filter_map(Result::ok)
            .collect();
        paths.sort();
        if paths.is_empty() && !pattern.contains(['*', '?', '[']) {
            return Err(format!("include {pattern}: no such file"));
        }
        let mut out = Vec::new();
        for path in paths {
            out.extend(self.file(&path)?);
        }
        Ok(out)
    }
}

fn absolute(prefix: &Path, value: &str) -> String {
    if value.starts_with('/') {
        value.to_string()
    } else {
        prefix.join(value).display().to_string()
    }
}

fn reference(prefix: &Path, directive: &Directive) -> Option<Reference> {
    let raw = directive.args.first()?.clone();
    let mut reference = Reference {
        value: raw.clone(),
        raw,
        config: directive.file.display().to_string(),
        line: directive.line,
    };
    if reference.is_file() {
        reference.value = absolute(prefix, &reference.raw);
    }
    Some(reference)
}

fn references(prefix: &Path, block: &[Directive], name: &str) -> Vec<Reference> {
    block.iter().filter(|d| d.name == name).filter_map(|d| reference(prefix, d)).collect()
}

/// Every key file the configuration names, in any context and any
/// `*_certificate_key` directive (ssl_, proxy_ssl_, grpc_ssl_, mail, ...).
pub fn key_files(root_config: &Path) -> Result<Vec<String>, String> {
    fn walk(prefix: &Path, block: &[Directive], out: &mut Vec<String>) {
        for directive in block {
            if directive.name.ends_with("certificate_key") {
                if let Some(r) = reference(prefix, directive).filter(Reference::is_file) {
                    out.push(r.value);
                }
            }
            if let Some(inner) = &directive.block {
                walk(prefix, inner, out);
            }
        }
    }
    let prefix = root_config.parent().unwrap_or(Path::new("/"));
    let top = Parser { prefix, depth: 0 }.file(root_config)?;
    let mut out = Vec::new();
    walk(prefix, &top, &mut out);
    Ok(out)
}

/// Every server block under `http` and `stream`, with certificates and keys
/// inherited from the enclosing block when the server sets none.
pub fn servers(root_config: &Path) -> Result<Vec<Server>, String> {
    let prefix = root_config.parent().unwrap_or(Path::new("/"));
    let mut parser = Parser { prefix, depth: 0 };
    let top = parser.file(root_config)?;
    let mut out = Vec::new();
    for context in top.iter().filter(|d| d.name == "http" || d.name == "stream") {
        let Some(block) = &context.block else { continue };
        let outer_certs = references(prefix, block, "ssl_certificate");
        let outer_keys = references(prefix, block, "ssl_certificate_key");
        for server in block.iter().filter(|d| d.name == "server") {
            let Some(inner) = &server.block else { continue };
            let mut certificates = references(prefix, inner, "ssl_certificate");
            let mut keys = references(prefix, inner, "ssl_certificate_key");
            if certificates.is_empty() && keys.is_empty() {
                certificates = outer_certs.clone();
                keys = outer_keys.clone();
            }
            out.push(Server {
                root_config: root_config.display().to_string(),
                config: server.file.display().to_string(),
                line: server.line,
                server_names: inner.iter().filter(|d| d.name == "server_name").flat_map(|d| d.args.clone()).collect(),
                listen: inner.iter().filter(|d| d.name == "listen").map(|d| d.args.join(" ")).collect(),
                certificates,
                keys,
            });
        }
    }
    Ok(out)
}

/// The file with the directive `name` at `line` changed from `old` to `new`.
/// The directive must still say `old`, so that a configuration changed
/// since the plan is not overwritten.
pub fn rewrite(src: &str, edits: &[(&str, usize, &str, &str)]) -> Result<String, String> {
    let toks = tokenize(src)?;
    let mut spans = Vec::new();
    for &(name, line, old, new) in edits {
        if new.contains(['"', '\\', '$']) || new.chars().any(char::is_control) {
            return Err(format!("{new}: cannot be written as an nginx argument"));
        }
        let found = toks.windows(3).enumerate().find_map(|(i, w)| match w {
            [Tok::Word(n), Tok::Word(arg), Tok::Semi]
                if n.text == name
                    && n.line == line
                    && arg.text == old
                    && (i == 0 || !matches!(toks[i - 1], Tok::Word(_))) =>
            {
                Some((arg.start, arg.end))
            }
            _ => None,
        });
        let span = found.ok_or_else(|| format!("line {line}: no `{name} {old};` (changed since the plan?)"))?;
        spans.push((span, format!("\"{new}\"")));
    }
    // From the end, so that earlier offsets stay valid.
    spans.sort_by_key(|span| std::cmp::Reverse(span.0 .0));
    let mut out = src.to_string();
    for ((start, end), text) in spans {
        out.replace_range(start..end, &text);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ace-migrate-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("conf.d")).unwrap();
        dir
    }

    /// Every kind of key directive, in every context, counts as a reference.
    #[test]
    fn key_files_are_found_in_every_context() {
        let dir = tempdir("keyfiles");
        std::fs::create_dir_all(dir.join("conf.d")).unwrap();
        std::fs::write(
            dir.join("nginx.conf"),
            "http {\n  include conf.d/*.conf;\n  server { proxy_ssl_certificate_key /k/proxy.key; grpc_ssl_certificate_key /k/grpc.key; }\n}\n\
             mail { ssl_certificate_key /k/mail.key; }\nstream { server { ssl_certificate_key /k/stream.key; } }\n",
        )
        .unwrap();
        std::fs::write(dir.join("conf.d/a.conf"), "server { ssl_certificate_key /k/a.key; }\n").unwrap();
        // nginx's glob(3) skips dot files, and so must the parser.
        std::fs::write(dir.join("conf.d/.hidden.conf"), "server { ssl_certificate_key /k/hidden.key; }\n").unwrap();
        let mut keys = key_files(&dir.join("nginx.conf")).unwrap();
        keys.sort();
        assert_eq!(keys, ["/k/a.key", "/k/grpc.key", "/k/mail.key", "/k/proxy.key", "/k/stream.key"]);
    }

    /// nginx keeps '}' and backslash-escaped bytes inside an unquoted word.
    #[test]
    fn unquoted_words_follow_nginx() {
        let words = |src: &str| -> Vec<String> {
            tokenize(src).unwrap().into_iter().filter_map(|t| match t {
                Tok::Word(w) => Some(w.text),
                _ => None,
            }).collect()
        };
        assert_eq!(words("return 200 a}b;"), ["return", "200", "a}b"]);
        assert_eq!(words("set $x a\\ b\\;c;"), ["set", "$x", "a\\ b\\;c"]);
        assert_eq!(words("set $x ${y}z;"), ["set", "$x", "${y}z"]);
    }

    #[test]
    fn tokens_keep_quotes_comments_and_variables_apart() {
        let toks = tokenize("a \"b c\" 'd\\'e' f${x}g; # z ;\n{ }").unwrap();
        let words: Vec<&str> = toks
            .iter()
            .filter_map(|t| match t {
                Tok::Word(w) => Some(w.text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(words, ["a", "b c", "d'e", "f${x}g"]);
        assert_eq!(toks.iter().filter(|t| **t == Tok::Semi).count(), 1);
        assert!(tokenize("a \"b;").is_err());
    }

    #[test]
    fn servers_follow_includes_and_inherit_certificates() {
        let dir = tempdir("servers");
        std::fs::write(
            dir.join("nginx.conf"),
            "events {}\nhttp {\n    ssl_certificate shared.crt;\n    ssl_certificate_key shared.key;\n    include conf.d/*.conf;\n    server { listen 8080; server_name plain.test; }\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("conf.d/a.conf"),
            "server {\n  listen 443 ssl;\n  server_name a.test www.a.test;\n  ssl_certificate /etc/a.crt;\n  ssl_certificate_key \"/etc/a.key\";\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("conf.d/b.conf"),
            "server {\n  listen [::]:8443 ssl;\n  server_name b.test;\n  ssl_certificate b.crt;\n  ssl_certificate_key \"ace://sa=/s.sa?alg=P-256&domain=tls-server&index=0\";\n}\n",
        )
        .unwrap();
        let servers = servers(&dir.join("nginx.conf")).unwrap();
        assert_eq!(servers.len(), 3);
        let a = &servers[0];
        assert_eq!(a.server_names, ["a.test", "www.a.test"]);
        assert_eq!(a.listen, ["443 ssl"]);
        assert_eq!(a.config, dir.join("conf.d/a.conf").display().to_string());
        assert_eq!(a.keys[0], Reference {
            raw: "/etc/a.key".into(),
            value: "/etc/a.key".into(),
            config: a.config.clone(),
            line: 5,
        });
        let b = &servers[1];
        assert_eq!(b.certificates[0].value, dir.join("b.crt").display().to_string());
        assert!(!b.keys[0].is_file());
        let plain = &servers[2];
        assert_eq!(plain.keys[0].value, dir.join("shared.key").display().to_string());
        assert_eq!(plain.keys[0].line, 4);
        assert!(plain.keys[0].config.ends_with("nginx.conf"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_missing_include_and_a_loop_are_errors() {
        let dir = tempdir("errors");
        std::fs::write(dir.join("nginx.conf"), "http { include missing.conf; }\n").unwrap();
        assert!(servers(&dir.join("nginx.conf")).unwrap_err().contains("missing.conf"));
        std::fs::write(dir.join("nginx.conf"), "include nginx.conf;\n").unwrap();
        assert!(servers(&dir.join("nginx.conf")).unwrap_err().contains("too deep"));
        std::fs::write(dir.join("nginx.conf"), "http { server { listen 1;\n").unwrap();
        assert!(servers(&dir.join("nginx.conf")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rewrite_changes_only_the_argument() {
        let src = "server {\n    ssl_certificate /old.crt; # keep\n    ssl_certificate_key   '/old.key';\n}\n";
        let out = rewrite(
            src,
            &[
                ("ssl_certificate_key", 3, "/old.key", "ace://sa=/s.sa?alg=P-256&domain=tls-server&index=0"),
                ("ssl_certificate", 2, "/old.crt", "/new.crt"),
            ],
        )
        .unwrap();
        assert_eq!(
            out,
            "server {\n    ssl_certificate \"/new.crt\"; # keep\n    ssl_certificate_key   \"ace://sa=/s.sa?alg=P-256&domain=tls-server&index=0\";\n}\n"
        );
        // Already rewritten, or edited by hand since the plan.
        assert!(rewrite(&out, &[("ssl_certificate", 2, "/old.crt", "/new.crt")]).is_err());
        assert!(rewrite(src, &[("ssl_certificate", 3, "/old.crt", "/new.crt")]).is_err());
        assert!(rewrite(src, &[("ssl_certificate", 2, "/old.crt", "/a$b")]).is_err());
    }
}
