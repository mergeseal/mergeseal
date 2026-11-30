//! in-toto Statement v1 for a receipt whose compact seal already verified.
//! This module does not call Fulcio or Rekor and does not build a DSSE envelope.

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
            && timestamp_ok(&self.timestamp)
            && self.compact_bytes >= 1
            && self.compact_bytes <= MAX_COMPACT_BYTES
    }
}

pub fn to_in_toto_statement(receipt: &VerifiedReceipt) -> String {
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
        timestamp = json_string(&receipt.timestamp),
        bytes = receipt.compact_bytes,
        token = json_string(&receipt.token),
    )
}

fn timestamp_ok(value: &str) -> bool {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    if value.len() > 1 && value.starts_with('0') {
        return false;
    }
    value.parse::<u64>().is_ok()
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
                r#""}}],"predicateType":"https://mergeseal.dev/receipt/v1","predicate":{"tier":1,"testCount":3,"secretsClean":true,"humanCosigned":false,"issuerId":"org","keyId":"ed-1","timestamp":"1700000000000","compactBytes":128,"token":"ac1.abc"}}"#
            )
        );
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
