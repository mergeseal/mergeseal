//! Biscuit Datalog facts for a result that has already verified.
//! `to_biscuit_facts` takes `VerifiedChecks` only. A failed check is not that type.
//! String terms are escaped so a key id cannot close the fact.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedChecks {
    tests_passed: bool,
    secrets_clean: bool,
    human_cosigned: bool,
    issuer_id: String,
    key_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BiscuitFactError;

impl VerifiedChecks {
    /// Record checks from a verification that already succeeded.
    pub fn new(
        tests_passed: bool,
        secrets_clean: bool,
        human_cosigned: bool,
        issuer_id: impl Into<String>,
        key_id: impl Into<String>,
    ) -> Self {
        Self {
            tests_passed,
            secrets_clean,
            human_cosigned,
            issuer_id: issuer_id.into(),
            key_id: key_id.into(),
        }
    }
}

pub fn to_biscuit_facts(result: &VerifiedChecks) -> Result<String, BiscuitFactError> {
    let issuer = quote(&result.issuer_id)?;
    let key = quote(&result.key_id)?;
    Ok(format!(
        "mergeseal_verified(true);\nmergeseal_tests_passed({});\nmergeseal_secrets_clean({});\nmergeseal_human_cosigned({});\nmergeseal_issuer({issuer}, {key});",
        bit(result.tests_passed),
        bit(result.secrets_clean),
        bit(result.human_cosigned),
    ))
}

fn bit(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

fn quote(value: &str) -> Result<String, BiscuitFactError> {
    Ok(format!("\"{}\"", escape_datalog(value)?))
}

fn escape_datalog(value: &str) -> Result<String, BiscuitFactError> {
    let mut out = String::new();
    for symbol in value.chars() {
        match symbol {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => {
                let code = u32::from(other);
                if code < 0x20 || code == 0x7f {
                    return Err(BiscuitFactError);
                }
                out.push(other);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{to_biscuit_facts, VerifiedChecks};

    #[test]
    fn emits_escaped_facts_for_a_verified_result() {
        let facts = to_biscuit_facts(&VerifiedChecks::new(true, false, true, "org", "ed-1"))
            .expect("facts");
        assert_eq!(
            facts,
            "mergeseal_verified(true);\nmergeseal_tests_passed(true);\nmergeseal_secrets_clean(false);\nmergeseal_human_cosigned(true);\nmergeseal_issuer(\"org\", \"ed-1\");"
        );
    }

    #[test]
    fn escapes_quotes_and_slashes() {
        let facts = to_biscuit_facts(&VerifiedChecks::new(
            false,
            true,
            false,
            "a\"b\\c",
            "line\nnext",
        ))
        .expect("facts");
        assert!(facts.contains("mergeseal_issuer(\"a\\\"b\\\\c\", \"line\\nnext\");"));
        assert!(facts.contains("mergeseal_tests_passed(false);"));
        assert!(facts.starts_with("mergeseal_verified(true);"));
    }

    #[test]
    fn rejects_a_control_character() {
        let broken = VerifiedChecks::new(true, true, true, "org", "bad\u{0001}");
        assert!(to_biscuit_facts(&broken).is_err());
    }
}
