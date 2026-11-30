//! Portable commit profile. The normative rules are `spec/v0.2/SPEC.md`.

use crate::commit_x509::{open_bundle, BundleCheck};
use crate::compact::{
    verify_compact, BIT_BARE, BIT_BUDGET, BIT_EXPIRED, BIT_FRESH, BIT_ONE_SEAL, BIT_PARSED,
    BIT_SEAL, BIT_STALE, BIT_TIMES, BIT_TRUST,
};
use crate::decode_ac1;
use crate::sha256;

const TRAILER_KEY: &str = "Agent-Certificate-Portable";
const STRUCTURE: u32 = BIT_PARSED | BIT_BUDGET | BIT_ONE_SEAL | BIT_BARE | BIT_TIMES | BIT_TRUST;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyResult {
    pub accepted: bool,
    pub code: &'static str,
    pub mode: &'static str,
}

pub enum Trust {
    Ed25519 {
        public_key: String,
    },
    Keyless {
        fulcio_root_pem: String,
        certificate_identity: String,
        certificate_oidc_issuer: String,
    },
    None,
}

pub struct KeylessSignature {
    pub key_id: String,
    pub sig: String,
}

pub struct KeylessBundle {
    pub media_type: String,
    pub payload_b64: String,
    pub payload_type: String,
    pub signatures: Vec<KeylessSignature>,
    pub certificate_chain: Vec<String>,
}

pub struct CommitInput {
    pub now_ms: u64,
    pub message: String,
    pub diff: String,
    pub bundle: Option<KeylessBundle>,
    pub trust: Trust,
}

enum Trailer {
    Absent,
    One(String),
    Malformed,
}

pub fn verify_commit(input: &CommitInput) -> VerifyResult {
    let trailer = read_trailer(&input.message);
    let has_bundle = input.bundle.is_some();
    match trailer {
        Trailer::Malformed => failure("malformed", "ed25519"),
        Trailer::One(_) if has_bundle => failure("malformed", "none"),
        Trailer::Absent if !has_bundle => failure("human_only", "none"),
        Trailer::One(token) => verify_ed25519(input, &token),
        Trailer::Absent => verify_keyless(input),
    }
}

fn verify_ed25519(input: &CommitInput, token: &str) -> VerifyResult {
    let Trust::Ed25519 { public_key } = &input.trust else {
        return failure("malformed", "ed25519");
    };
    let Some(key) = parse_key(public_key) else {
        let status = verify_compact(token, input.now_ms, &[]);
        if status & STRUCTURE != STRUCTURE {
            return failure("malformed", "ed25519");
        }
        return failure("bad_signature", "ed25519");
    };
    let status = verify_compact(token, input.now_ms, &key);
    if status & STRUCTURE != STRUCTURE {
        return failure("malformed", "ed25519");
    }
    if status & BIT_SEAL == 0 {
        return failure("bad_signature", "ed25519");
    }
    if status & BIT_EXPIRED != 0 {
        return failure("expired", "ed25519");
    }
    if status & BIT_STALE != 0 {
        return failure("stale", "ed25519");
    }
    if status & BIT_FRESH == 0 {
        return failure("malformed", "ed25519");
    }
    let Some(subject) = subject_of(token) else {
        return failure("malformed", "ed25519");
    };
    if subject.as_slice() != commit_subject(input.diff.as_bytes()).as_slice() {
        return failure("tampered", "ed25519");
    }
    failure("verified", "ed25519")
}

fn verify_keyless(input: &CommitInput) -> VerifyResult {
    let Trust::Keyless {
        fulcio_root_pem,
        certificate_identity,
        certificate_oidc_issuer,
    } = &input.trust
    else {
        return failure("malformed", "keyless");
    };
    let Some(bundle) = &input.bundle else {
        return failure("malformed", "keyless");
    };
    let Some(signature) = bundle.signatures.first() else {
        return failure("invalid_certificate", "keyless");
    };
    if bundle.signatures.len() != 1 {
        return failure("invalid_certificate", "keyless");
    }
    let payload = match open_bundle(&BundleCheck {
        media_type: &bundle.media_type,
        payload_b64: &bundle.payload_b64,
        payload_type: &bundle.payload_type,
        key_id: &signature.key_id,
        sig_b64: &signature.sig,
        chain: &bundle.certificate_chain,
        now_ms: input.now_ms,
        root_pem: fulcio_root_pem,
        identity: certificate_identity,
        issuer: certificate_oidc_issuer,
    }) {
        Ok(payload) => payload,
        Err(code) => return failure(code, "keyless"),
    };
    if payload.as_slice() != canonical_payload(input.diff.as_bytes()).as_slice() {
        return failure("tampered", "keyless");
    }
    failure("verified", "keyless")
}

fn failure(code: &'static str, mode: &'static str) -> VerifyResult {
    VerifyResult {
        accepted: code == "verified",
        code,
        mode,
    }
}

fn parse_key(hex: &str) -> Option<Vec<u8>> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    let key = crate::from_hex(hex)?;
    if key.len() == 32 {
        Some(key)
    } else {
        None
    }
}

fn subject_of(token: &str) -> Option<Vec<u8>> {
    let bytes = decode_ac1(token)?;
    let value = crate::cbor::decode(&bytes).ok()?;
    let crate::cbor::Cbor::Map(entries) = value else {
        return None;
    };
    for (key, item) in entries {
        if key == 2 {
            let crate::cbor::Cbor::Bytes(raw) = item else {
                return None;
            };
            return Some(raw);
        }
    }
    None
}

fn commit_subject(diff: &[u8]) -> [u8; 32] {
    sha256(&[b"agent-cert:portable:commit\0", &canonical_payload(diff)])
}

fn canonical_payload(diff: &[u8]) -> Vec<u8> {
    let fingerprint = crate::to_hex(&patch_fingerprint(diff));
    let mut paths = changed_paths(diff);
    paths.sort();
    let test_files = u8::from(paths.iter().any(|path| is_test_file(path)));
    let mut json = String::from("{\"diffFingerprint\":\"");
    json.push_str(&fingerprint);
    json.push_str("\",\"paths\":[");
    for (index, path) in paths.iter().enumerate() {
        if index > 0 {
            json.push(',');
        }
        json.push_str(&json_string(path));
    }
    json.push_str("],\"testFiles\":");
    json.push(if test_files == 1 { '1' } else { '0' });
    json.push_str(",\"v\":1}");
    json.into_bytes()
}

fn json_string(path: &[u8]) -> String {
    let mut out = String::from("\"");
    for &byte in path {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x09 => out.push_str("\\t"),
            0x0a => out.push_str("\\n"),
            0x0c => out.push_str("\\f"),
            0x0d => out.push_str("\\r"),
            0x00..=0x1f => out.push_str(&format!("\\u{byte:04x}")),
            _ => out.push(char::from(byte)),
        }
    }
    out.push('"');
    out
}

fn read_trailer(message: &str) -> Trailer {
    let mut values = Vec::new();
    for line in trailer_lines(message) {
        let Some((key, value)) = split_trailer(&line) else {
            continue;
        };
        if key == TRAILER_KEY {
            values.push(value.to_string());
        }
    }
    match values.as_slice() {
        [] => Trailer::Absent,
        [token] if token_ok(token) => Trailer::One(token.clone()),
        _ => Trailer::Malformed,
    }
}

fn token_ok(value: &str) -> bool {
    decode_ac1(value).is_some()
}

fn trailer_lines(message: &str) -> Vec<String> {
    let trimmed = message.replace("\r\n", "\n");
    let trimmed = trimmed.trim_end_matches('\n');
    if trimmed.is_empty() {
        return Vec::new();
    }
    let lines: Vec<&str> = trimmed.split('\n').collect();
    let mut index = lines.len();
    let mut block = Vec::new();
    while index > 0 {
        let line = lines[index - 1];
        if line.is_empty() {
            break;
        }
        if split_trailer(line).is_some() || line.starts_with(' ') || line.starts_with('\t') {
            block.push(line.to_string());
            index -= 1;
            continue;
        }
        break;
    }
    block.reverse();
    if !block.iter().any(|line| split_trailer(line).is_some()) {
        return Vec::new();
    }
    block
}

fn split_trailer(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut key_end = 0;
    while key_end < bytes.len() {
        let byte = bytes[key_end];
        if byte.is_ascii_alphanumeric() || byte == b'-' {
            key_end += 1;
            continue;
        }
        break;
    }
    if key_end == 0 || bytes.get(key_end) != Some(&b':') {
        return None;
    }
    let mut value_start = key_end + 1;
    if bytes.get(value_start) != Some(&b' ') && bytes.get(value_start) != Some(&b'\t') {
        return None;
    }
    while value_start < bytes.len() && (bytes[value_start] == b' ' || bytes[value_start] == b'\t') {
        value_start += 1;
    }
    Some((&line[..key_end], &line[value_start..]))
}

fn patch_fingerprint(diff: &[u8]) -> [u8; 32] {
    let files = split_files(diff);
    let mut paths = Vec::new();
    let mut hashes = Vec::new();
    for file in &files {
        if let Some(path) = path_of(file) {
            paths.push(path);
        }
        hashes.push(sha256(&[&canonicalize(file)]));
    }
    paths.sort();
    hashes.sort();
    let mut prefix = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        if index > 0 {
            prefix.push(b'\n');
        }
        prefix.extend(path);
    }
    prefix.push(b'\n');
    let mut parts: Vec<&[u8]> = Vec::with_capacity(hashes.len() + 1);
    parts.push(&prefix);
    for hash in &hashes {
        parts.push(hash);
    }
    sha256(&parts)
}

fn changed_paths(diff: &[u8]) -> Vec<Vec<u8>> {
    let mut paths = Vec::new();
    for file in split_files(diff) {
        if let Some(path) = path_of(&file) {
            paths.push(path);
        }
    }
    paths
}

fn split_files(diff: &[u8]) -> Vec<Vec<u8>> {
    let lines = split_lines(diff);
    let mut files: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut current = None;
    for line in lines {
        if line.starts_with(b"diff --git ") {
            files.push(Vec::new());
            current = Some(files.len() - 1);
        }
        if let Some(index) = current {
            files[index].push(line);
        }
    }
    files.into_iter().map(|lines| join_lines(&lines)).collect()
}

fn split_lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let mut start = 0;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' {
            lines.push(bytes[start..index].to_vec());
            start = index + 1;
        }
    }
    lines.push(bytes[start..].to_vec());
    lines
}

fn join_lines(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            out.push(b'\n');
        }
        out.extend(line);
    }
    out
}

fn canonicalize(file: &[u8]) -> Vec<u8> {
    let lines = split_lines(file);
    let mut kept = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if index + 1 == lines.len() && line.is_empty() {
            continue;
        }
        if line.starts_with(b"index ") {
            continue;
        }
        kept.push(rewrite_hunk(line));
    }
    let mut out = join_lines(&kept);
    out.push(b'\n');
    out
}

fn rewrite_hunk(line: &[u8]) -> Vec<u8> {
    if let Some(rest) = hunk_rest(line) {
        let mut out = b"@@ -0,0 +0,0 @@".to_vec();
        out.extend(rest);
        return out;
    }
    line.to_vec()
}

fn hunk_rest(line: &[u8]) -> Option<&[u8]> {
    let rest = line.strip_prefix(b"@@ -")?;
    let rest = skip_digits(rest)?;
    let rest = skip_optional_count(rest)?;
    let rest = rest.strip_prefix(b" +")?;
    let rest = skip_digits(rest)?;
    let rest = skip_optional_count(rest)?;
    rest.strip_prefix(b" @@")
}

fn skip_digits(input: &[u8]) -> Option<&[u8]> {
    if !input.first()?.is_ascii_digit() {
        return None;
    }
    let mut index = 1;
    while index < input.len() && input[index].is_ascii_digit() {
        index += 1;
    }
    Some(&input[index..])
}

fn skip_optional_count(input: &[u8]) -> Option<&[u8]> {
    if input.first() == Some(&b',') {
        return skip_digits(&input[1..]);
    }
    Some(input)
}

fn path_of(file: &[u8]) -> Option<Vec<u8>> {
    let line = file.split(|byte| *byte == b'\n').next()?;
    let rest = line.strip_prefix(b"diff --git ")?;
    if !rest.starts_with(b"a/") {
        return None;
    }
    let index = rest.windows(3).rposition(|window| window == b" b/")?;
    if index < 2 {
        return None;
    }
    Some(rest[index + 3..].to_vec())
}

fn is_test_file(path: &[u8]) -> bool {
    let parts: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
    let base = parts.last().copied().unwrap_or(b"");
    let directories = [
        b"test".as_slice(),
        b"tests",
        b"__tests__",
        b"spec",
        b"specs",
    ];
    for part in &parts[..parts.len().saturating_sub(1)] {
        if directories.contains(part) {
            return true;
        }
    }
    contains(base, b".test.")
        || contains(base, b".spec.")
        || contains(base, b"_test.")
        || base.starts_with(b"test_")
        || base.starts_with(b"spec_")
        || base.ends_with(b"_test")
        || base.ends_with(b".test")
        || base.ends_with(b".spec")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}
