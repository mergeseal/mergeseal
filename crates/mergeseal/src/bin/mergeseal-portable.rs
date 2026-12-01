//! Host-neutral compact-certificate verifier.
//! Exit 0 accepts, exit 1 rejects, exit 2 is usage.
//! `status` prints one native status word per input line for the WASM parity check.

use std::env;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use mergeseal::{
    compact_passes, parse_verifier_key, verify_compact, verify_compact_as_of_issuance,
    verify_compact_line,
};

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("verify") => verify(args.collect()),
        Some("status") => status(),
        Some("help") | Some("--help") => {
            let _ = writeln!(io::stdout(), "{}", help());
            ExitCode::SUCCESS
        }
        _ => {
            let _ = writeln!(io::stderr(), "{}", help());
            ExitCode::from(2)
        }
    }
}

fn verify(args: Vec<String>) -> ExitCode {
    let token = flag(&args, "--token").or_else(|| positional(&args));
    let now = flag(&args, "--now");
    let key = flag(&args, "--public-key");
    let (Some(token), Some(now), Some(key)) = (token, now, key) else {
        let _ = writeln!(io::stderr(), "{}", help());
        return ExitCode::from(2);
    };
    let Some(now_ms) = parse_u64(now) else {
        let _ = writeln!(io::stderr(), "mergeseal-portable: --now must be a u64");
        return ExitCode::from(2);
    };
    let Some(public_key) = parse_verifier_key(key) else {
        let _ = writeln!(
            io::stderr(),
            "mergeseal-portable: --public-key must be hex or did:key"
        );
        return ExitCode::from(2);
    };
    let as_of = args.iter().any(|arg| arg == "--as-of-issuance");
    let status = if as_of {
        verify_compact_as_of_issuance(token, &public_key)
    } else {
        verify_compact(token, now_ms, &public_key)
    };
    if compact_passes(status) {
        let _ = writeln!(io::stdout(), "ok {status}");
        ExitCode::SUCCESS
    } else {
        let _ = writeln!(io::stdout(), "reject {status}");
        ExitCode::from(1)
    }
}

fn status() -> ExitCode {
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        let _ = writeln!(io::stderr(), "mergeseal-portable: cannot read stdin");
        return ExitCode::from(2);
    }
    for line in input.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let word = verify_compact_line(line);
        let _ = writeln!(io::stdout(), "{word}");
    }
    ExitCode::SUCCESS
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .map(String::as_str)
}

fn positional(args: &[String]) -> Option<&str> {
    let mut skip_value = false;
    for arg in args {
        if skip_value {
            skip_value = false;
            continue;
        }
        if arg == "--as-of-issuance" {
            continue;
        }
        if arg == "--token" || arg == "--now" || arg == "--public-key" {
            skip_value = true;
            continue;
        }
        if !arg.starts_with("--") {
            return Some(arg);
        }
    }
    None
}

fn parse_u64(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn help() -> &'static str {
    "mergeseal-portable verify --token TOKEN --now MS --public-key KEY [--as-of-issuance]\nmergeseal-portable status < lines of: TOKEN NOW KEY\nKEY is 32-byte hex or did:key:z6Mk...\n--as-of-issuance checks freshness at issued_at_ms. --now is still required."
}

#[cfg(test)]
mod tests {
    use super::positional;

    #[test]
    fn positional_does_not_take_flag_values() {
        let now_first = ["--now", "1700", "--public-key", "abcd", "ac1.token"].map(String::from);
        assert_eq!(positional(&now_first), Some("ac1.token"));
        let key_first = ["--public-key", "abcd", "--now", "1700", "ac1.token"].map(String::from);
        assert_eq!(positional(&key_first), Some("ac1.token"));
    }
}
