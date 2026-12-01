//! Offline verification of MergeSeal v1.1 tokens.
//! Amounts, scores, and timestamps are integers. This crate does not use
//! floating-point arithmetic.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

mod b64;
mod biscuit;
mod cbor;
mod commit;
mod commit_x509;
mod compact;
mod didkey;
mod ed25519;
mod intoto;
mod issue;
mod merkle;
mod verify;

pub use b64::{base64url_decode_strict, base64url_encode};
pub use biscuit::{to_biscuit_facts, BiscuitFactError, VerifiedChecks};
pub use cbor::{canonical_cbor, Cbor};
pub use commit::{
    verify_commit, CommitInput, KeylessBundle, KeylessSignature, Trust, VerifyResult,
};
pub use compact::{
    compact_passes, verify_compact, verify_compact_as_of_issuance, verify_compact_line, BIT_BARE,
    BIT_BUDGET, BIT_EXPIRED,
    BIT_FRESH, BIT_ONE_SEAL, BIT_PARSED, BIT_SEAL, BIT_STALE, BIT_TIMES, BIT_TRUST, PASS_MASK,
};
pub use didkey::{
    format_did_key, parse_did_key, parse_ed25519_public_key, parse_verifier_key, DID_KEY_LENGTH,
    DID_KEY_PREFIX,
};
pub use ed25519::inspect_ed25519;
pub use intoto::{to_in_toto_statement, ReceiptParts, VerifiedReceipt};
pub use issue::{delegate_token, issue_token, release_chain, release_single, BenchKeys, Released};
pub use merkle::{membership_of_proof, prove_non_inclusion_hex, revocation_root_hex};
pub use verify::{
    action_allowed, cert_blocks_action, commit_digest, verify_action_proof, verify_token,
    ActionKind, Issuer, IssuerKey, Outcome, RequestState, VerifyOpts,
};

pub fn decode_ac1(token: &str) -> Option<Vec<u8>> {
    let payload = token.strip_prefix("ac1.")?;
    if payload.is_empty() {
        return None;
    }
    base64url_decode_strict(payload)
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let raw = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    let mut index = 0;
    while index < raw.len() {
        let hi = hex_val(*raw.get(index)?)?;
        let lo = hex_val(*raw.get(index + 1)?)?;
        out.push((hi << 4) | lo);
        index += 2;
    }
    Some(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub(crate) fn fixed32(bytes: &[u8]) -> Option<[u8; 32]> {
    bytes.try_into().ok()
}

pub(crate) fn fixed64(bytes: &[u8]) -> Option<[u8; 64]> {
    bytes.try_into().ok()
}
