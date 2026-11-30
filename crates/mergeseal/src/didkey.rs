//! Ed25519 `did:key` (multibase `z`, base58btc, multicodec `0xed 0x01`).
//! A valid key is `did:key:z6Mk` plus the rest of a 56-character identifier.
//! The check is length, prefix, alphabet, codec, and a canonical re-encode.

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const DID_KEY_MARK: &str = "did:key:z";
pub const DID_KEY_PREFIX: &str = "did:key:z6Mk";
pub const DID_KEY_LENGTH: usize = 56;
const BODY_LENGTH: usize = DID_KEY_LENGTH - DID_KEY_MARK.len();

pub fn format_did_key(public_key: &[u8; 32]) -> String {
    let mut prefixed = [0u8; 34];
    prefixed[0] = 0xed;
    prefixed[1] = 0x01;
    prefixed[2..].copy_from_slice(public_key);
    format!("{DID_KEY_MARK}{}", encode_base58(&prefixed))
}

pub fn parse_did_key(text: &str) -> Option<[u8; 32]> {
    if text.len() != DID_KEY_LENGTH || !text.starts_with(DID_KEY_PREFIX) {
        return None;
    }
    let body = text.get(DID_KEY_MARK.len()..)?;
    if body.len() != BODY_LENGTH || !body.bytes().all(|byte| base58_value(byte).is_some()) {
        return None;
    }
    let decoded = decode_base58(body)?;
    if decoded.len() != 34 || decoded.first() != Some(&0xed) || decoded.get(1) != Some(&0x01) {
        return None;
    }
    if encode_base58(&decoded) != body {
        return None;
    }
    decoded.get(2..)?.try_into().ok()
}

/// Trust-root form: 64 hex characters or a strict Ed25519 did:key.
pub fn parse_ed25519_public_key(text: &str) -> Option<[u8; 32]> {
    if text.starts_with("did:key:") {
        return parse_did_key(text);
    }
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = crate::from_hex(&text.to_ascii_lowercase())?;
    bytes.as_slice().try_into().ok()
}

/// Verifier form used by the compact line: did:key, or hex of any even length.
/// A string that starts with `did:key:` is only accepted as a did:key.
pub fn parse_verifier_key(text: &str) -> Option<Vec<u8>> {
    if text.starts_with("did:key:") {
        return parse_did_key(text).map(|key| key.to_vec());
    }
    crate::from_hex(&text.to_ascii_lowercase())
}

fn base58_value(byte: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|symbol| *symbol == byte)
        .and_then(|index| u8::try_from(index).ok())
}

fn encode_base58(bytes: &[u8]) -> String {
    let mut zeros = 0usize;
    while zeros < bytes.len() && bytes.get(zeros) == Some(&0) {
        zeros += 1;
    }
    let mut digits = vec![0u8];
    for &byte in bytes.iter().skip(zeros) {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) * 256;
            *digit = u8::try_from(carry % 58).unwrap_or(0);
            carry /= 58;
        }
        while carry > 0 {
            digits.push(u8::try_from(carry % 58).unwrap_or(0));
            carry /= 58;
        }
    }
    let mut out = String::new();
    for _ in 0..zeros {
        out.push('1');
    }
    for digit in digits.iter().rev() {
        let symbol = ALPHABET.get(usize::from(*digit)).copied().unwrap_or(b'1');
        out.push(symbol as char);
    }
    out
}

fn decode_base58(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() {
        return None;
    }
    let raw = text.as_bytes();
    let mut zeros = 0usize;
    while zeros < raw.len() && raw.get(zeros) == Some(&b'1') {
        zeros += 1;
    }
    let mut bytes = vec![0u8];
    for &symbol in raw.iter().skip(zeros) {
        let mut carry = u32::from(base58_value(symbol)?);
        for byte in &mut bytes {
            carry += u32::from(*byte) * 58;
            *byte = u8::try_from(carry & 0xff).unwrap_or(0);
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push(u8::try_from(carry & 0xff).unwrap_or(0));
            carry >>= 8;
        }
    }
    while bytes.len() > 1 && bytes.last() == Some(&0) {
        bytes.pop();
    }
    let mut out = vec![0u8; zeros + bytes.len()];
    for (index, byte) in bytes.iter().enumerate() {
        let pos = out.len() - 1 - index;
        if let Some(slot) = out.get_mut(pos) {
            *slot = *byte;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{
        format_did_key, parse_did_key, parse_ed25519_public_key, parse_verifier_key,
        DID_KEY_LENGTH, DID_KEY_PREFIX,
    };

    const KNOWN_HEX: &str = "2e6fcce36701dc791488e0d0b1745cc1e33a4c1c9fcc41c63bd343dbbe0970e6";
    const KNOWN_DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    fn known_key() -> [u8; 32] {
        parse_ed25519_public_key(KNOWN_HEX).expect("known hex")
    }

    #[test]
    fn known_vector_round_trips() {
        let key = known_key();
        assert_eq!(format_did_key(&key), KNOWN_DID);
        assert_eq!(parse_did_key(KNOWN_DID), Some(key));
        assert_eq!(KNOWN_DID.len(), DID_KEY_LENGTH);
        assert!(KNOWN_DID.starts_with(DID_KEY_PREFIX));
        assert_eq!(parse_ed25519_public_key(KNOWN_DID), Some(key));
        assert_eq!(
            parse_ed25519_public_key(&KNOWN_HEX.to_ascii_uppercase()),
            Some(key)
        );
    }

    #[test]
    fn extremes_keep_the_ed25519_prefix() {
        for key in [
            [0u8; 32],
            [0xff; 32],
            core::array::from_fn(|index| (index as u8).wrapping_add(1)),
        ] {
            let text = format_did_key(&key);
            assert_eq!(text.len(), DID_KEY_LENGTH);
            assert!(text.starts_with(DID_KEY_PREFIX));
            assert_eq!(parse_did_key(&text), Some(key));
        }
    }

    #[test]
    fn rejects_the_same_bad_identifiers() {
        let rejected = [
            "",
            "did:key:z6Mk",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK0",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2do",
            "DID:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:key:Z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:key:z6mkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2do0",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doO",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doI",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2dol",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK ",
            " did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:key:z6LShaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            KNOWN_HEX,
        ];
        for text in rejected {
            assert_eq!(parse_did_key(text), None, "{text}");
            assert_eq!(
                parse_verifier_key(text).filter(|_| text.starts_with("did:key:")),
                None
            );
        }
        assert_eq!(parse_ed25519_public_key(KNOWN_HEX), Some(known_key()));
        assert_eq!(parse_verifier_key("aa"), Some(vec![0xaa]));
        assert_eq!(parse_verifier_key(KNOWN_DID), Some(known_key().to_vec()));
    }
}
