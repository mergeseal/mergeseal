//! Compact native certificate (version 2): core plus one Ed25519 seal.
//! The status word is the bit-parity surface shared with the WASM build.

use crate::cbor::{decode, encode, Cbor};
use crate::decode_ac1;
use crate::didkey::parse_verifier_key;
use crate::ed25519::verify_strict;

const DST_ED25519: &[u8] = b"agent-cert:native:ed25519\0";
const BUDGET: usize = 192;
const MAX_CERT: usize = 4096;
const SUBJECT: usize = 32;
const KID: usize = 32;
const SIG: usize = 64;

pub const BIT_PARSED: u32 = 1 << 0;
pub const BIT_BUDGET: u32 = 1 << 1;
pub const BIT_ONE_SEAL: u32 = 1 << 2;
pub const BIT_BARE: u32 = 1 << 3;
pub const BIT_TRUST: u32 = 1 << 4;
pub const BIT_SEAL: u32 = 1 << 5;
pub const BIT_FRESH: u32 = 1 << 6;
pub const BIT_STALE: u32 = 1 << 7;
pub const BIT_EXPIRED: u32 = 1 << 8;
pub const BIT_TIMES: u32 = 1 << 9;

pub const PASS_MASK: u32 = BIT_PARSED
    | BIT_BUDGET
    | BIT_ONE_SEAL
    | BIT_BARE
    | BIT_TRUST
    | BIT_SEAL
    | BIT_FRESH
    | BIT_TIMES;

pub fn compact_passes(status: u32) -> bool {
    status & PASS_MASK == PASS_MASK && status & (BIT_STALE | BIT_EXPIRED) == 0
}

/// Verify one `ac1.` token. `public_key` is the raw 32-byte seal key.
/// The returned word is identical for the native and WASM builds.
pub fn verify_compact(token: &str, now_ms: u64, public_key: &[u8]) -> u32 {
    let Some(bytes) = decode_ac1(token) else {
        return 0;
    };
    verify_bytes(&bytes, now_ms, public_key)
}

/// Freshness and expiry use the certificate's `issued_at_ms`.
/// The signature check is the same as `verify_compact`.
pub fn verify_compact_as_of_issuance(token: &str, public_key: &[u8]) -> u32 {
    let Some(bytes) = decode_ac1(token) else {
        return 0;
    };
    let Some(issued) = issued_ms(&bytes) else {
        return 0;
    };
    verify_bytes(&bytes, issued, public_key)
}

fn issued_ms(bytes: &[u8]) -> Option<u64> {
    let value = decode(bytes).ok()?;
    let Cbor::Map(entries) = value else {
        return None;
    };
    let core = lookup(&entries, 3)?;
    core_times(core).map(|(issued, _, _)| issued)
}

/// One line: `token now_ms public_key`.
/// `public_key` is hex or `did:key:z6Mk...`.
pub fn verify_compact_line(line: &str) -> u32 {
    let line = line.trim();
    if line.is_empty() {
        return 0;
    }
    let mut parts = line.split_whitespace();
    let Some(token) = parts.next() else {
        return 0;
    };
    let Some(now_text) = parts.next() else {
        return 0;
    };
    let Some(key_text) = parts.next() else {
        return 0;
    };
    if parts.next().is_some() {
        return 0;
    }
    let Some(now_ms) = parse_u64(now_text) else {
        return 0;
    };
    let Some(public_key) = parse_verifier_key(key_text) else {
        return 0;
    };
    verify_compact(token, now_ms, &public_key)
}

fn verify_bytes(bytes: &[u8], now_ms: u64, public_key: &[u8]) -> u32 {
    if bytes.is_empty() || bytes.len() > MAX_CERT {
        return 0;
    }
    let Ok(value) = decode(bytes) else {
        return 0;
    };
    let Ok(encoded) = encode(&value) else {
        return 0;
    };
    if encoded != bytes {
        return 0;
    }
    let Cbor::Map(entries) = &value else {
        return 0;
    };
    if !known_keys(entries, &[1, 2, 3, 4, 5, 6], &[1, 2, 3]) {
        return 0;
    }
    if as_u64(lookup(entries, 1)) != Some(2) {
        return 0;
    }
    if as_bytes(lookup(entries, 2), SUBJECT).is_none() {
        return 0;
    }
    let Some(core) = lookup(entries, 3) else {
        return 0;
    };
    let Some((_issued, fresh, expires)) = core_times(core) else {
        return 0;
    };
    if claims_bad(lookup(entries, 5)) || undo_bad(lookup(entries, 6)) {
        return 0;
    }
    let Some(seals) = seals_of(lookup(entries, 4)) else {
        return 0;
    };

    let mut status = BIT_PARSED | BIT_TIMES;
    if bytes.len() <= BUDGET {
        status |= BIT_BUDGET;
    }
    if lookup(entries, 5).is_none() && lookup(entries, 6).is_none() {
        status |= BIT_BARE;
    }
    if seals.len() == 1 {
        status |= BIT_ONE_SEAL;
    }
    if seals
        .iter()
        .any(|seal| seal.covers.contains(&2) && seal.covers.contains(&3))
    {
        status |= BIT_TRUST;
    }
    if let Some(seal) = seals.first().filter(|_| seals.len() == 1) {
        if seal_ok(entries, seal, public_key) {
            status |= BIT_SEAL;
        }
    }
    if now_ms >= expires {
        status |= BIT_EXPIRED;
    } else if now_ms >= fresh {
        status |= BIT_STALE;
    } else {
        status |= BIT_FRESH;
    }
    status
}

struct Seal {
    kid: Vec<u8>,
    covers: Vec<u64>,
    sig: Vec<u8>,
}

fn seal_ok(entries: &[(u64, Cbor)], seal: &Seal, public_key: &[u8]) -> bool {
    if public_key.len() != KID || seal.kid.as_slice() != public_key {
        return false;
    }
    let Some(message) = signing_message(entries, &seal.covers) else {
        return false;
    };
    verify_strict(public_key, &message, &seal.sig)
}

fn signing_message(entries: &[(u64, Cbor)], covers: &[u64]) -> Option<Vec<u8>> {
    let mut covered = Vec::with_capacity(covers.len());
    for key in covers {
        let value = lookup(entries, *key)?.clone();
        covered.push((*key, value));
    }
    let encoded = encode(&Cbor::Map(covered)).ok()?;
    let mut message = Vec::with_capacity(DST_ED25519.len() + encoded.len());
    message.extend_from_slice(DST_ED25519);
    message.extend_from_slice(&encoded);
    Some(message)
}

fn core_times(core: &Cbor) -> Option<(u64, u64, u64)> {
    let Cbor::Map(entries) = core else {
        return None;
    };
    if !known_keys(entries, &[1, 2, 3, 4, 5], &[1, 2, 3, 5]) {
        return None;
    }
    let issued = as_u64(lookup(entries, 1))?;
    let fresh = as_u64(lookup(entries, 2))?;
    let expires = as_u64(lookup(entries, 3))?;
    let tier = match lookup(entries, 4) {
        None => 0,
        Some(value) => as_u64(Some(value))?,
    };
    let caps = as_u64(lookup(entries, 5))?;
    if tier > 7 || issued > fresh || fresh > expires || issued >= expires {
        return None;
    }
    let _caps = caps;
    Some((issued, fresh, expires))
}

fn claims_bad(value: Option<&Cbor>) -> bool {
    let Some(value) = value else {
        return false;
    };
    let Cbor::Map(entries) = value else {
        return true;
    };
    if entries.is_empty() {
        return true;
    }
    for (_, commitment) in entries {
        if as_bytes(Some(commitment), 32).is_none() {
            return true;
        }
    }
    false
}

fn undo_bad(value: Option<&Cbor>) -> bool {
    let Some(value) = value else {
        return false;
    };
    let Cbor::Map(entries) = value else {
        return true;
    };
    if !known_keys(entries, &[1, 2, 3], &[1, 2, 3]) {
        return true;
    }
    if as_bytes(lookup(entries, 1), 16).is_none() {
        return true;
    }
    let Some(reason) = as_u64(lookup(entries, 2)) else {
        return true;
    };
    if !(1..=3).contains(&reason) || as_u64(lookup(entries, 3)).is_none() {
        return true;
    }
    false
}

fn seals_of(value: Option<&Cbor>) -> Option<Vec<Seal>> {
    let Some(value) = value else {
        return Some(Vec::new());
    };
    let Cbor::Array(items) = value else {
        return None;
    };
    if items.is_empty() {
        return None;
    }
    let mut seals = Vec::with_capacity(items.len());
    for item in items {
        seals.push(one_seal(item)?);
    }
    Some(seals)
}

fn one_seal(value: &Cbor) -> Option<Seal> {
    let Cbor::Map(entries) = value else {
        return None;
    };
    if !known_keys(entries, &[1, 2, 3, 4], &[1, 2, 3, 4]) {
        return None;
    }
    if as_u64(lookup(entries, 1)) != Some(1) {
        return None;
    }
    let kid = as_bytes(lookup(entries, 2), KID)?.to_vec();
    let sig = as_bytes(lookup(entries, 4), SIG)?.to_vec();
    let covers = covers_of(lookup(entries, 3))?;
    Some(Seal { kid, covers, sig })
}

fn covers_of(value: Option<&Cbor>) -> Option<Vec<u64>> {
    let Cbor::Array(items) = value? else {
        return None;
    };
    if items.is_empty() {
        return None;
    }
    let mut covers = Vec::with_capacity(items.len());
    for item in items {
        let key = as_u64(Some(item))?;
        if key != 1 && key != 2 && key != 3 && key != 5 && key != 6 {
            return None;
        }
        covers.push(key);
    }
    covers.sort_unstable();
    if covers.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    Some(covers)
}

fn known_keys(entries: &[(u64, Cbor)], known: &[u64], required: &[u64]) -> bool {
    for (key, _) in entries {
        if !known.contains(key) {
            return false;
        }
    }
    required.iter().all(|key| lookup(entries, *key).is_some())
}

fn lookup(entries: &[(u64, Cbor)], key: u64) -> Option<&Cbor> {
    entries
        .iter()
        .find(|(candidate, _)| *candidate == key)
        .map(|(_, value)| value)
}

fn as_u64(value: Option<&Cbor>) -> Option<u64> {
    match value {
        Some(Cbor::Int(integer)) if *integer >= 0 && *integer <= i128::from(u64::MAX) => {
            Some(*integer as u64)
        }
        _ => None,
    }
}

fn as_bytes(value: Option<&Cbor>, len: usize) -> Option<&[u8]> {
    match value {
        Some(Cbor::Bytes(bytes)) if bytes.len() == len => Some(bytes),
        _ => None,
    }
}

fn parse_u64(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > 20 {
        return None;
    }
    let mut value: u64 = 0;
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(byte - b'0');
        value = value.checked_mul(10)?.checked_add(digit)?;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::{compact_passes, verify_compact, verify_compact_line, BUDGET};
    use crate::cbor::{encode, Cbor};
    use crate::to_hex;
    use ed25519_dalek::{Signer, SigningKey};

    fn issued() -> (String, [u8; 32]) {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let public_key = key.verifying_key().to_bytes();
        let subject = Cbor::Bytes(vec![0x21; 32]);
        let core = Cbor::Map(vec![
            (1, Cbor::Int(1_700_000_000_000)),
            (2, Cbor::Int(1_800_000_000_000)),
            (3, Cbor::Int(1_900_000_000_000)),
            (4, Cbor::Int(1)),
            (5, Cbor::Int(1)),
        ]);
        let covered = Cbor::Map(vec![(2, subject.clone()), (3, core.clone())]);
        let covered_bytes = encode(&covered).expect("covered");
        let mut message = b"agent-cert:native:ed25519\0".to_vec();
        message.extend_from_slice(&covered_bytes);
        let signature = key.sign(&message).to_bytes();
        let seal = Cbor::Map(vec![
            (1, Cbor::Int(1)),
            (2, Cbor::Bytes(public_key.to_vec())),
            (3, Cbor::Array(vec![Cbor::Int(2), Cbor::Int(3)])),
            (4, Cbor::Bytes(signature.to_vec())),
        ]);
        let cert = Cbor::Map(vec![
            (1, Cbor::Int(2)),
            (2, subject),
            (3, core),
            (4, Cbor::Array(vec![seal])),
        ]);
        let bytes = encode(&cert).expect("cert");
        assert!(bytes.len() <= BUDGET);
        let token = format!("ac1.{}", crate::base64url_encode(&bytes));
        (token, public_key)
    }

    #[test]
    fn native_seal_accepts_and_rejects() {
        let (token, public_key) = issued();
        let fresh = verify_compact(&token, 1_700_000_000_000, &public_key);
        assert!(compact_passes(fresh));
        let stale = verify_compact(&token, 1_800_000_000_000, &public_key);
        assert!(!compact_passes(stale));
        let expired = verify_compact(&token, 1_900_000_000_000, &public_key);
        assert!(!compact_passes(expired));
        let wrong = verify_compact(&token, 1_700_000_000_000, &[7u8; 32]);
        assert!(!compact_passes(wrong));
        let line = format!("{token} 1700000000000 {}", to_hex(&public_key));
        assert_eq!(verify_compact_line(&line), fresh);
        let did = crate::format_did_key(&public_key);
        let did_line = format!("{token} 1700000000000 {did}");
        assert_eq!(verify_compact_line(&did_line), fresh);
        assert_eq!(
            verify_compact_line(&format!("{token} 1700000000000 did:key:z6Mk")),
            0
        );
        assert_eq!(verify_compact_line("not-a-token 1 aa"), 0);
    }

    #[test]
    fn omitted_tier_and_unsorted_covers_verify() {
        let key = SigningKey::from_bytes(&[4u8; 32]);
        let public_key = key.verifying_key().to_bytes();
        let subject = Cbor::Bytes(vec![0x44; 32]);
        let core = Cbor::Map(vec![
            (1, Cbor::Int(1_700_000_000_000)),
            (2, Cbor::Int(1_800_000_000_000)),
            (3, Cbor::Int(1_900_000_000_000)),
            (5, Cbor::Int(1)),
        ]);
        let covered = Cbor::Map(vec![(2, subject.clone()), (3, core.clone())]);
        let covered_bytes = encode(&covered).expect("covered");
        let mut message = b"agent-cert:native:ed25519\0".to_vec();
        message.extend_from_slice(&covered_bytes);
        let signature = key.sign(&message).to_bytes();
        let seal = Cbor::Map(vec![
            (1, Cbor::Int(1)),
            (2, Cbor::Bytes(public_key.to_vec())),
            (3, Cbor::Array(vec![Cbor::Int(3), Cbor::Int(2)])),
            (4, Cbor::Bytes(signature.to_vec())),
        ]);
        let cert = Cbor::Map(vec![
            (1, Cbor::Int(2)),
            (2, subject),
            (3, core),
            (4, Cbor::Array(vec![seal])),
        ]);
        let bytes = encode(&cert).expect("cert");
        let token = format!("ac1.{}", crate::base64url_encode(&bytes));
        assert!(compact_passes(verify_compact(
            &token,
            1_700_000_000_000,
            &public_key
        )));
    }

    #[test]
    fn as_of_issuance_accepts_a_seal_that_is_now_stale() {
        let (token, public_key) = issued();
        let stale = verify_compact(&token, 1_800_000_000_000, &public_key);
        assert!(!compact_passes(stale));
        assert!(compact_passes(super::verify_compact_as_of_issuance(
            &token, &public_key
        )));
    }
}
