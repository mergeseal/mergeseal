//! in-toto Statement v1 for a receipt whose compact seal already verified.
//! The predicate timestamp is the seal's issuance time as RFC 3339.
//! This module does not call Fulcio or Rekor and does not build a DSSE envelope.
//!
//! Copyright 2026 MergeSeal
//! MergeSeal <team@mergeseal.dev>

pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const PREDICATE_TYPE: &str = "https://mergeseal.dev/receipt/v1";
const MAX_COMPACT_BYTES: u64 = 192;
const MAX_TIER: u32 = 7;
const MAX_SAFE: u64 = (1_u64 << 53) - 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptParts {
    pub name: String,
    pub digest_sha256: String,
    pub tier: u32,
    pub test_count: u64,
    pub secrets_clean: bool,
    pub human_cosigned: bool,
    pub issuer_id: String,
    pub key_id: String,
    pub timestamp: String,
    pub compact_bytes: u64,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReceipt {
    name: String,
    digest_sha256: String,
    tier: u32,
    test_count: u64,
    secrets_clean: bool,
    human_cosigned: bool,
    issuer_id: String,
    key_id: String,
    timestamp: String,
    compact_bytes: u64,
    token: String,
}

impl VerifiedReceipt {
    /// Builds a receipt from parts that already passed verification.
    /// Invalid parts, including a compact length above 192, are refused.
    pub fn new(parts: ReceiptParts) -> Option<Self> {
        let receipt = Self {
            name: parts.name,
            digest_sha256: parts.digest_sha256,
            tier: parts.tier,
            test_count: parts.test_count,
            secrets_clean: parts.secrets_clean,
            human_cosigned: parts.human_cosigned,
            issuer_id: parts.issuer_id,
            key_id: parts.key_id,
            timestamp: parts.timestamp,
            compact_bytes: parts.compact_bytes,
            token: parts.token,
        };
        if !receipt.valid() {
            return None;
        }
        Some(receipt)
    }

    fn valid(&self) -> bool {
        !self.name.is_empty()
            && !self.issuer_id.is_empty()
            && !self.key_id.is_empty()
            && self.token.starts_with("ac1.")
            && self.digest_sha256.len() == 64
            && self
                .digest_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            && self.tier <= MAX_TIER
            && self.test_count <= MAX_SAFE
            && canonical_timestamp(&self.timestamp).is_some()
            && self.compact_bytes >= 1
            && self.compact_bytes <= MAX_COMPACT_BYTES
    }
}

pub fn to_in_toto_statement(receipt: &VerifiedReceipt) -> String {
    let timestamp = canonical_timestamp(&receipt.timestamp).expect("validated receipt timestamp");
    format!(
        "{{\"_type\":{statement},\"subject\":[{{\"name\":{name},\"digest\":{{\"sha256\":{digest}}}}}],\"predicateType\":{predicate_type},\"predicate\":{{\"tier\":{tier},\"testCount\":{test_count},\"secretsClean\":{secrets},\"humanCosigned\":{human},\"issuerId\":{issuer},\"keyId\":{key},\"timestamp\":{timestamp},\"compactBytes\":{bytes},\"token\":{token}}}}}",
        statement = json_string(STATEMENT_TYPE),
        name = json_string(&receipt.name),
        digest = json_string(&receipt.digest_sha256),
        predicate_type = json_string(PREDICATE_TYPE),
        tier = receipt.tier,
        test_count = receipt.test_count,
        secrets = bit(receipt.secrets_clean),
        human = bit(receipt.human_cosigned),
        issuer = json_string(&receipt.issuer_id),
        key = json_string(&receipt.key_id),
        timestamp = json_string(&timestamp),
        bytes = receipt.compact_bytes,
        token = json_string(&receipt.token),
    )
}

fn canonical_timestamp(value: &str) -> Option<String> {
    let ms = if decimal_millis(value) {
        value.parse::<u64>().ok()?
    } else {
        parse_rfc3339_ms(value)?
    };
    let rendered = rfc3339_from_unix_ms(ms)?;
    if !decimal_millis(value) && rendered != value {
        return None;
    }
    if parse_rfc3339_ms(&rendered)? != ms {
        return None;
    }
    Some(rendered)
}

fn decimal_millis(value: &str) -> bool {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    if value.len() > 1 && value.starts_with('0') {
        return false;
    }
    value.parse::<u64>().is_ok()
}

fn rfc3339_from_unix_ms(ms: u64) -> Option<String> {
    let secs = ms / 1000;
    let millis = (ms % 1000) as u32;
    let days = secs / 86_400;
    let sod = (secs % 86_400) as u32;
    let days_i = i64::try_from(days).ok()?;
    let (year, month, day) = civil_from_days(days_i);
    if !(0..=9999).contains(&year) {
        return None;
    }
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    ))
}

fn parse_rfc3339_ms(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.len() != 24 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
        || bytes[23] != b'Z'
    {
        return None;
    }
    let year = parse_digits(&bytes[0..4])?;
    let month = parse_digits(&bytes[5..7])?;
    let day = parse_digits(&bytes[8..10])?;
    let hour = parse_digits(&bytes[11..13])?;
    let minute = parse_digits(&bytes[14..16])?;
    let second = parse_digits(&bytes[17..19])?;
    let millis = parse_digits(&bytes[20..23])?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    let secs = u64::try_from(days)
        .ok()?
        .checked_mul(86_400)?
        .checked_add(u64::from(hour) * 3600 + u64::from(minute) * 60 + u64::from(second))?;
    secs.checked_mul(1000)?.checked_add(u64::from(millis))
}

fn parse_digits(bytes: &[u8]) -> Option<u32> {
    let mut value = 0u32;
    if bytes.is_empty() {
        return None;
    }
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    Some(value)
}

/// Howard Hinnant's `civil_from_days`. `z` is days since 1970-01-01.
fn civil_from_days(mut z: i64) -> (i64, u32, u32) {
    z += 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (
        year,
        u32::try_from(m).unwrap_or(0),
        u32::try_from(d).unwrap_or(0),
    )
}

/// Howard Hinnant's `days_from_civil`. Returns days since 1970-01-01.
fn days_from_civil(year: u32, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || day == 0 || day > 31 {
        return None;
    }
    let year_i = i64::from(year);
    let y = year_i - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = u64::try_from(y - era * 400).ok()?;
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * u64::from(shifted) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + i64::try_from(doe).ok()? - 719_468)
}

fn bit(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for symbol in value.chars() {
        match symbol {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (u32::from(other)) < 0x20 || other == '\u{2028}' || other == '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(other)));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::{to_in_toto_statement, ReceiptParts, VerifiedReceipt};

    #[allow(clippy::too_many_arguments)]
    fn parts(
        compact_bytes: u64,
        name: &str,
        key_id: &str,
        timestamp: &str,
        digest: &str,
        token: &str,
        secrets_clean: bool,
        human_cosigned: bool,
    ) -> ReceiptParts {
        ReceiptParts {
            name: name.to_string(),
            digest_sha256: digest.to_string(),
            tier: 1,
            test_count: 3,
            secrets_clean,
            human_cosigned,
            issuer_id: "org".to_string(),
            key_id: key_id.to_string(),
            timestamp: timestamp.to_string(),
            compact_bytes,
            token: token.to_string(),
        }
    }

    fn sample() -> VerifiedReceipt {
        VerifiedReceipt::new(parts(
            128,
            "pkg",
            "ed-1",
            "1700000000000",
            &"11".repeat(32),
            "ac1.abc",
            true,
            false,
        ))
        .expect("receipt")
    }

    #[test]
    fn statement_matches_the_v1_shape() {
        let json = to_in_toto_statement(&sample());
        assert_eq!(
            json,
            concat!(
                r#"{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"pkg","digest":{"sha256":""#,
                "1111111111111111111111111111111111111111111111111111111111111111",
                r#""}}],"predicateType":"https://mergeseal.dev/receipt/v1","predicate":{"tier":1,"testCount":3,"secretsClean":true,"humanCosigned":false,"issuerId":"org","keyId":"ed-1","timestamp":"2023-11-14T22:13:20.000Z","compactBytes":128,"token":"ac1.abc"}}"#
            )
        );
    }

    #[test]
    fn timestamp_is_rfc3339() {
        let rfc3339 = VerifiedReceipt::new(parts(
            128,
            "pkg",
            "ed-1",
            "2023-11-14T22:13:20.000Z",
            &"11".repeat(32),
            "ac1.abc",
            true,
            false,
        ))
        .expect("receipt");
        assert!(
            to_in_toto_statement(&rfc3339).contains("\"timestamp\":\"2023-11-14T22:13:20.000Z\"")
        );
        let leap = VerifiedReceipt::new(parts(
            128,
            "pkg",
            "ed-1",
            "1709164800000",
            &"11".repeat(32),
            "ac1.abc",
            true,
            false,
        ))
        .expect("receipt");
        assert!(to_in_toto_statement(&leap).contains("\"timestamp\":\"2024-02-29T00:00:00.000Z\""));
        assert!(VerifiedReceipt::new(parts(
            128,
            "pkg",
            "ed-1",
            "2023-11-14T22:13:20Z",
            &"11".repeat(32),
            "ac1.abc",
            true,
            false,
        ))
        .is_none());
        assert!(VerifiedReceipt::new(parts(
            128,
            "pkg",
            "ed-1",
            "2023-02-31T00:00:00.000Z",
            &"11".repeat(32),
            "ac1.abc",
            true,
            false,
        ))
        .is_none());
    }

    #[test]
    fn refuses_a_receipt_over_the_compact_budget() {
        assert!(VerifiedReceipt::new(parts(
            193,
            "pkg",
            "ed-1",
            "1700000000000",
            &"11".repeat(32),
            "ac1.abc",
            true,
            false,
        ))
        .is_none());
    }

    #[test]
    fn escapes_predicate_strings() {
        let mut fields = parts(
            1,
            "a\"b",
            "k\\id",
            "0",
            &"ab".repeat(32),
            "ac1.x",
            false,
            true,
        );
        fields.tier = 0;
        fields.test_count = 0;
        let receipt = VerifiedReceipt::new(fields).expect("receipt");
        let json = to_in_toto_statement(&receipt);
        assert!(json.contains(r#""name":"a\"b""#));
        assert!(json.contains(r#""keyId":"k\\id""#));
    }
}
